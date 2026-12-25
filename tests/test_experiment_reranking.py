"""Offline-only; unittest and pytest discover these tests without ML dependencies."""
from copy import deepcopy
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch, Mock

from experiments.reranking.core import rerank
from experiments.reranking.scorers import CrossEncoderScorer, DeterministicScorer
from experiments.reranking.evaluate import load_queries, load_qrels, metrics, evaluate

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "experiments" / "reranking" / "fixtures"


def candidates():
    return [
        {"document_id": "d1", "text": "first", "original_rank": 1, "original_score": 0.9,
         "metadata": {"source": "not sent to model"}},
        {"document_id": "d2", "text": "second", "original_rank": 2, "original_score": 0.7},
        {"document_id": "d3", "text": "third", "original_rank": 3},
    ]


def order(result):
    return [candidate["document_id"] for candidate in result.candidates]


class TestRerank(unittest.TestCase):
    def test_disabled_no_import_or_model(self):
        code = ("import sys; from experiments.reranking import rerank, CrossEncoderScorer;"
                "r=rerank('q', [{'text':'a','document_id':'x','original_rank':1}], 1,"
                "scorer=CrossEncoderScorer()); assert r.status=='disabled';"
                "assert 'torch' not in sys.modules and 'sentence_transformers' not in sys.modules")
        subprocess.run([sys.executable, "-c", code], cwd=ROOT, check=True)
        scorer = Mock()
        result = rerank("q", candidates(), 2, scorer=scorer)
        self.assertEqual(order(result), ["d1", "d2"])
        self.assertEqual(result.status, "disabled")
        self.assertTrue(all(doc["rerank_score"] is None for doc in result.candidates))
        scorer.assert_not_called()

    def test_stable_and_immutable(self):
        original = candidates()
        snapshot = deepcopy(original)
        scorer = DeterministicScorer({("q", "first"): -1, ("q", "second"): 2, ("q", "third"): 2})
        result = rerank("q", original, 9, True, scorer=scorer)
        self.assertEqual(order(result), ["d2", "d3", "d1"])
        self.assertEqual(set(order(result)), {doc["document_id"] for doc in original})
        self.assertEqual([x["final_rank"] for x in result.candidates], [1, 2, 3])
        self.assertEqual([x["original_rank"] for x in result.candidates], [2, 3, 1])
        self.assertEqual([x["rerank_score"] for x in result.candidates], [2.0, 2.0, -1.0])
        self.assertEqual(result.candidates[-1]["original_score"], 0.9)
        result.candidates[-1]["metadata"]["source"] = "modified output"
        self.assertEqual(original, snapshot)
        self.assertEqual(result.scorer_kind, "deterministic_fixture")

    def test_batch_and_text_only(self):
        scorer = Mock(return_value=[0, 2, 1])
        scorer.kind = "test"
        result = rerank("prompt", candidates(), 2, True, scorer=scorer)
        scorer.assert_called_once_with([("prompt", "first"), ("prompt", "second"), ("prompt", "third")])
        self.assertEqual(order(result), ["d2", "d3"])

    def test_empty_zero_and_boundaries(self):
        scorer = Mock()
        self.assertEqual(rerank("q", [], 4, True, scorer=scorer).status, "empty_pool")
        self.assertEqual(rerank("q", candidates(), 0, True, scorer=scorer).status, "zero_top_k")
        self.assertEqual(rerank("q", candidates(), 0).candidates, [])
        self.assertEqual(len(rerank("q", candidates(), 100).candidates), 3)
        for k in (-1, 1.5, True):
            with self.subTest(k=k), self.assertRaises(ValueError):
                rerank("q", [], k)
        scorer.assert_not_called()

    def test_invalid_candidate_rejected_without_fallback(self):
        invalids = []
        docs = candidates()
        docs[1]["document_id"] = docs[0]["document_id"]
        invalids.append(docs)
        docs = candidates()
        docs[2]["original_rank"] = 2
        invalids.append(docs)
        docs = candidates()
        docs[0]["text"] = None
        invalids.append(docs)
        for docs in invalids:
            with self.subTest(docs=docs), self.assertRaises(ValueError):
                rerank("q", docs, 2, True)

    def test_invalid_scores_fallback(self):
        invalids = [None, "bad", [0, 1], [1, 2, 3, 4], [1, float("nan"), 2],
                    [1, float("inf"), 2], [[1], [2], [3]], [True, 1, 2]]
        for scores in invalids:
            scorer = Mock(return_value=scores)
            scorer.kind = "test"
            with self.subTest(scores=scores):
                result = rerank("q", candidates(), 3, True, scorer=scorer)
                self.assertEqual(result.status, "fallback")
                self.assertEqual(order(result), ["d1", "d2", "d3"])
                self.assertTrue(all(doc["rerank_score"] is None for doc in result.candidates))
                self.assertTrue(result.fallback_reason)
                self.assertGreaterEqual(result.latency_ms, 0)

    def test_exception_fallback(self):
        scorer = Mock(side_effect=RuntimeError("test error"))
        scorer.kind = "test"
        result = rerank("q", candidates(), 2, True, scorer=scorer)
        self.assertEqual(result.status, "fallback")
        self.assertIn("test error", result.fallback_reason)
        self.assertEqual(order(result), ["d1", "d2"])
        self.assertEqual(rerank("q", candidates(), 2, True).status, "fallback")


class TestCrossEncoderAdapter(unittest.TestCase):
    def _check_fake_api(self, activation_parameter):
        calls = {"load": [], "predict": []}

        class Identity:
            pass

        def score(self, pairs, batch_size, show_progress_bar, convert_to_numpy,
                  apply_softmax, activation):
            calls["predict"].append((pairs, batch_size, show_progress_bar,
                                     convert_to_numpy, apply_softmax, activation))
            return [float(i - 10) for i in range(len(pairs))]

        class FakeCrossEncoder:
            def __init__(self, model_id, *, revision, device, max_length,
                         local_files_only, trust_remote_code):
                calls["load"].append((model_id, revision, device, max_length,
                                      local_files_only, trust_remote_code))
                self.model = types.SimpleNamespace(config=types.SimpleNamespace(_commit_hash="abc"))

        def legacy(self, pairs, batch_size, show_progress_bar, convert_to_numpy,
                   apply_softmax, activation_fct):
            return score(self, pairs, batch_size, show_progress_bar, convert_to_numpy,
                         apply_softmax, activation_fct)

        def modern(self, pairs, batch_size, show_progress_bar, convert_to_numpy,
                   apply_softmax, activation_fn):
            return score(self, pairs, batch_size, show_progress_bar, convert_to_numpy,
                         apply_softmax, activation_fn)

        FakeCrossEncoder.predict = legacy if activation_parameter == "activation_fct" else modern
        st = types.ModuleType("sentence_transformers")
        st.CrossEncoder = FakeCrossEncoder
        torch = types.ModuleType("torch")
        nn = types.ModuleType("torch.nn")
        nn.Identity = Identity
        torch.nn = nn

        with patch.dict(sys.modules, {"sentence_transformers": st, "torch": torch, "torch.nn": nn}):
            scorer = CrossEncoderScorer("some-model", revision="abc", device="cpu",
                                        batch_size=2, max_length=128)
            self.assertEqual(calls["load"], [])
            first = rerank("q", candidates(), 3, True, scorer=scorer)
            second = rerank("q", candidates(), 3, True, scorer=scorer)
            self.assertEqual(len(calls["load"]), 1)
            self.assertEqual(calls["load"][0], ("some-model", "abc", "cpu", 128, True, False))
            self.assertEqual(len(calls["predict"]), 2)
            self.assertEqual(calls["predict"][0][0], [("q", "first"), ("q", "second"), ("q", "third")])
            self.assertEqual(calls["predict"][0][1:5], (2, False, True, False))
            self.assertIsInstance(calls["predict"][0][5], Identity)
            self.assertEqual(first.status, "scored")
            self.assertEqual(second.scorer_kind, "cross_encoder")  # simulated ABI only
            self.assertEqual(first.candidates[0]["rerank_score"], -8)
            self.assertEqual(scorer.resolved_revision, "abc")
            self.assertGreaterEqual(scorer.load_ms, 0)

    def test_legacy_predict_api(self):
        self._check_fake_api("activation_fct")

    def test_modern_predict_api(self):
        self._check_fake_api("activation_fn")


class TestEvaluation(unittest.TestCase):
    def setUp(self):
        self.queries = load_queries(FIXTURES / "queries.jsonl")
        self.qrels = load_qrels(FIXTURES / "qrels.jsonl", {row["query_id"] for row in self.queries})

    def test_metrics_and_denominators(self):
        self.assertEqual(metrics(["x", "d"], {"d"})["mrr@5"], 0.5)
        self.assertEqual(metrics(["d", "x"], {"d"})["mrr@5"], 1.0)
        self.assertEqual(metrics(["x"], {"d"})["recall@5"], 0.0)
        self.assertEqual(metrics(["d"], {"d", "missing"})["recall@5"], 0.5)
        self.assertEqual(metrics(["x"], set())["mrr@5"], 0.0)
        self.assertEqual(metrics(["x"] * 5 + ["d"], {"d"})["mrr@5"], 0.0)
        self.assertEqual(metrics(["x"] * 5 + ["d"], {"d"})["first_relevant_rank"], 6)
        self.assertTrue(metrics(["x"] * 5 + ["d"], {"d"})["relevant_in_pool"])

    def test_cli_fixture_report(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "report.json"
            command = [sys.executable, "-m", "experiments.reranking",
                       "--queries", str(FIXTURES / "queries.jsonl"),
                       "--qrels", str(FIXTURES / "qrels.jsonl"),
                       "--scorer", "fixture", "--fixture-scores",
                       str(FIXTURES / "fixture_scores.jsonl"), "--output", str(path)]
            completed = subprocess.run(command, cwd=ROOT, check=True,
                                       capture_output=True, text=True, encoding="utf-8")
            report = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(report, json.loads(completed.stdout))
            self.assertEqual(report["n_labelled"], 4)
            self.assertEqual(report["n_unlabelled"], 1)
            self.assertEqual(report["actual_pool_sizes"], {"min": 2, "max": 3})
            self.assertEqual(report["labelled_without_relevant_in_pool"], 1)
            rows = {r["query_id"]: r for r in report["rows"]}
            self.assertEqual(rows["q01"]["baseline"]["mrr@5"], 0.5)
            self.assertEqual(rows["q01"]["reranked"]["mrr@5"], 1.0)
            self.assertEqual(rows["q02"]["reranked"]["mrr@5"], 0.0)
            self.assertEqual(rows["q03"]["baseline"]["mrr@5"], 1.0)
            self.assertEqual(rows["q03"]["reranked"]["mrr@5"], 0.5)
            self.assertIsNone(rows["q05"]["baseline"])
            self.assertTrue(all(row["same_pool"] for row in rows.values()))
            self.assertEqual(report["all_labelled_operational"]["n_queries"], 4)
            self.assertEqual(report["experiment_kind"], "deterministic_fixture")

    def test_fallback_is_not_success(self):
        scorer = Mock(side_effect=RuntimeError("test failure"))
        scorer.kind = "test"
        report = evaluate(self.queries, self.qrels, scorer)
        self.assertEqual(report["status_counts"], {"fallback": 5})
        self.assertIsNone(report["successful_labelled_only"])
        self.assertEqual(report["all_labelled_operational"]["baseline"],
                         report["all_labelled_operational"]["reranked"])
        self.assertEqual(report["all_labelled_operational"]["n_queries"], 4)
        self.assertEqual(report["scored_query_latency_ms"]["n_successful_queries"], 0)

    def test_pool_cap_is_real_and_empty_pool_still_labelled(self):
        queries = [
            {"query_id": "a", "query": "q", "candidates": candidates()},
            {"query_id": "b", "query": "q", "candidates": []},
        ]
        qrels = {"a": {"d3"}, "b": {"a"}}
        scorer = Mock(return_value=[1, 2])
        scorer.kind = "test"
        result = evaluate(queries, qrels, scorer, pool_size=2)
        scorer.assert_called_once_with([("q", "first"), ("q", "second")])
        self.assertEqual(result["n_labelled"], 2)
        self.assertEqual(result["labelled_without_relevant_in_pool"], 2)
        self.assertEqual(result["status_counts"], {"scored": 1, "empty_pool": 1})

    def test_duplicate_query_and_qrel_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "input.jsonl"
            row = self.queries[0]
            path.write_text(json.dumps(row) + "\n" + json.dumps(row), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate query_id"):
                load_queries(path)
            qrel = {"query_id": "q01", "relevant_document_ids": ["d1"]}
            path.write_text(json.dumps(qrel) + "\n" + json.dumps(qrel), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate qrels"):
                load_qrels(path, {"q01"})


if __name__ == "__main__":
    unittest.main()
