"""Честная оценка dual-retrieval по стабильным document/function ID.

Основные метрики: Recall@1/3/5, MRR@5 и nDCG@5. Совпадение CWE остаётся
диагностикой и не считается релевантностью документа.
"""

from __future__ import annotations

import argparse
import json
import math
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from csec.decider import EXPLOIT_SCORE_THRESHOLD, FP_SCORE_THRESHOLD, decide_from_hits
from evals.router_contract import normalize_label
from evals.experiment_tracking import VERIFIED, DECISIONS, verified_fragment, decision_metrics, latency_metrics

CASES_PATH = Path(__file__).resolve().parent / "cases.jsonl"
RESULTS_PATH = Path(__file__).resolve().parent / "results.jsonl"
DEFAULT_CUTOFFS = (1, 3, 5)


def _git_commit() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except Exception:
        return "unknown"


def load_cases(path: Path = CASES_PATH) -> list[dict]:
    if not path.exists():
        raise SystemExit(f"Нет eval-набора: {path}. Сначала: python evals/build_cases.py")
    cases = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    for case in cases:
        case.setdefault("relevant_document_ids", [])
        case.setdefault("relevant_function_ids", [])
    return cases


def _payload(hit: Any) -> dict:
    return getattr(hit, "payload", None) or {}


def hit_matches_cwe(hit: Any, expected_cwe: str) -> bool:
    """Диагностическое совпадение категории, не retrieval relevance."""
    expected = normalize_label(expected_cwe)
    return expected is not None and normalize_label(_payload(hit).get("cwe")) == expected


def hit_relevance_id(hit: Any, case: dict) -> str | None:
    """Вернуть ID релевантного документа/функции для hit или None."""
    payload = _payload(hit)
    document_id = payload.get("document_id")
    function_id = payload.get("function_id")
    relevant_documents = set(case.get("relevant_document_ids") or [])
    relevant_functions = set(case.get("relevant_function_ids") or [])
    if relevant_documents and document_id in relevant_documents:
        return f"document:{document_id}"
    if not relevant_documents and relevant_functions and function_id in relevant_functions:
        return f"function:{function_id}"
    return None


def relevant_target_count(case: dict) -> int:
    documents = set(case.get("relevant_document_ids") or [])
    if documents:
        return len(documents)
    return len(set(case.get("relevant_function_ids") or []))


def relevance_at_ranks(hits: Iterable[Any], case: dict, k: int) -> list[int]:
    """Бинарная релевантность top-k без повторного учёта чанков одного документа."""
    relevance: list[int] = []
    seen_relevant: set[str] = set()
    for hit in list(hits)[:k]:
        identity = hit_relevance_id(hit, case)
        if identity is not None and identity not in seen_relevant:
            relevance.append(1)
            seen_relevant.add(identity)
        else:
            relevance.append(0)
    relevance.extend([0] * (k - len(relevance)))
    return relevance


def recall_at_k(hits: Iterable[Any], case: dict, k: int) -> float | None:
    total = relevant_target_count(case)
    if total == 0:
        return None
    return sum(relevance_at_ranks(hits, case, k)) / total


def reciprocal_rank_at_k(hits: Iterable[Any], case: dict, k: int) -> float | None:
    if relevant_target_count(case) == 0:
        return None
    for rank, rel in enumerate(relevance_at_ranks(hits, case, k), start=1):
        if rel:
            return 1.0 / rank
    return 0.0


def ndcg_at_k(hits: Iterable[Any], case: dict, k: int) -> float | None:
    total = relevant_target_count(case)
    if total == 0:
        return None
    relevance = relevance_at_ranks(hits, case, k)
    dcg = sum(rel / math.log2(rank + 1) for rank, rel in enumerate(relevance, start=1))
    ideal_count = min(total, k)
    idcg = sum(1.0 / math.log2(rank + 1) for rank in range(1, ideal_count + 1))
    return dcg / idcg if idcg else 0.0


def _mean(values: list[float]) -> float | None:
    return sum(values) / len(values) if values else None


def _empty_retriever_bucket(cutoffs: tuple[int, ...]) -> dict:
    return {
        "n_annotated": 0,
        "n_unannotated": 0,
        "recall": {k: [] for k in cutoffs},
        "rr": {k: [] for k in cutoffs},
        "ndcg": {k: [] for k in cutoffs},
        "top1_scores": [],
        "cwe_hits": [],
        "latencies": [],
        "n_errors": 0,
        "n_no_known_relevance": 0,
        "n_unknown_target": 0,
    }


def _add_retrieval_result(bucket, hits, case, cutoffs, elapsed_ms, success, accepted):
    bucket["latencies"].append(elapsed_ms)
    bucket["n_errors"] += int(not success)
    if not accepted:
        bucket["n_unannotated"] += 1
        return
    if relevant_target_count(case) == 0:
        bucket["n_no_known_relevance"] += 1
        return
    bucket["n_annotated"] += 1
    max_k = max(cutoffs)
    for k in cutoffs:
        bucket["recall"][k].append(recall_at_k(hits, case, k))
        bucket["rr"][k].append(reciprocal_rank_at_k(hits, case, k))
        bucket["ndcg"][k].append(ndcg_at_k(hits, case, k))
    if hits:
        bucket["top1_scores"].append(float(hits[0].score))
    bucket["cwe_hits"].append(float(any(hit_matches_cwe(hit, case.get("expected_cwe")) for hit in hits[:max_k])))


def _bucket_metrics(prefix, bucket, cutoffs):
    max_k = max(cutoffs)
    result = {
        f"{prefix}_n_annotated": bucket["n_annotated"],
        f"{prefix}_n_unannotated": bucket["n_unannotated"],
        f"{prefix}_n_no_known_relevance": bucket["n_no_known_relevance"],
        f"{prefix}_n_unknown_target":bucket["n_unknown_target"],
        f"{prefix}_n_errors": bucket["n_errors"],
        f"{prefix}_mean_top1_cosine": _mean(bucket["top1_scores"]),
        f"{prefix}_cwe_hit_rate_at_{max_k}": _mean(bucket["cwe_hits"]),
    }
    for k in cutoffs:
        result[f"{prefix}_recall_at_{k}"] = _mean(bucket["recall"][k])
        result[f"{prefix}_mrr_at_{k}"] = _mean(bucket["rr"][k])
        result[f"{prefix}_ndcg_at_{k}"] = _mean(bucket["ndcg"][k])
    result.update({f"{prefix}_{key}":v for key,v in latency_metrics(bucket["latencies"]).items()})
    return result


def retrieval_channel(case):
    if case.get("qrels_channel") in {"scanner","critic"} and case.get("qrels_status") in VERIFIED:
        return case["qrels_channel"]
    if verified_fragment(case) or not case.get("annotation_status"):
        return {"vulnerable":"scanner","false_positive":"critic"}.get(case.get("expected_decision"))
    return None

def unique_document_hits(hits):
    """Collapse chunks into one rank per document, preserving retrieved order."""
    seen=set()
    out=[]
    for hit in hits:
        doc_id=_payload(hit).get("document_id")
        if not doc_id:
            raise ValueError("Retrieved hit missing document_id")
        if doc_id not in seen:
            if not math.isfinite(float(hit.score)):
                raise ValueError("Retrieved non-finite score")
            seen.add(doc_id)
            out.append(hit)
    return out


def _retrieve(fn, code, **kwargs):
    started=time.perf_counter()
    try:
        raw=list(fn(code,**kwargs))
        hits=unique_document_hits(raw)
        return raw,hits,(time.perf_counter()-started)*1000,None
    except Exception as exc:
        return [],[],(time.perf_counter()-started)*1000,f"{type(exc).__name__}: {exc}"


def _candidate_pool(hits):
    return [{"document_id":_payload(hit)["document_id"],"text":_payload(hit).get("code") or "",
             "original_rank":rank,"original_score":float(hit.score)}
            for rank,hit in enumerate(hits,1)]



def valid_saved_filter(response):
    if not isinstance(response, dict) or "cwe_filter" not in response:
        return False
    value = response["cwe_filter"]
    action = response.get("action")
    if action in {"no_match", "low_confidence", "parse_error"}:
        return value is None
    if action in {"single_match", "multi_label"}:
        label = normalize_label(value)
        return label is not None and label != "unknown" and label == normalize_label(response.get("primary_cwe"))
    return False


def load_saved_router(path):
    if path is None:
        return {}
    result = {}
    for obj in [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]:
        for item in obj.get("details", [obj]):
            if item["id"] in result:
                raise ValueError(f"Duplicate saved Router case {item['id']}")
            result[item["id"]] = item.get("router_result")
    return result


def evaluate(
    cases: list[dict],
    cutoffs: tuple[int, ...] = DEFAULT_CUTOFFS,
    use_cwe_filter: bool = True,
    *, filter_mode: str | None = None, saved_router: dict | None = None,
    search_functions=None, pool_size: int | None = None,
) -> dict:
    """Оценить Scanner на vulnerable, Critic на false-positive и общий Decider."""
    cutoffs = tuple(sorted(set(cutoffs)))
    if not cutoffs or cutoffs[0] < 1:
        raise ValueError("cutoffs must contain positive integers")
    max_k = max(cutoffs)
    mode = filter_mode or ("oracle" if use_cwe_filter else "none")
    if mode not in {"oracle", "none", "predicted"}:
        raise ValueError(f"Unknown filter mode: {mode}")
    if mode == "predicted":
        saved_router = saved_router or {}
        invalid = [case["id"] for case in cases if not valid_saved_filter(saved_router.get(case["id"]))]
        if invalid or not cases:
            return {"filter_mode": mode, "status": "unavailable",
                    "missing_or_invalid_router_ids": invalid, "metrics": {}, "details": []}
    if search_functions is None:
        from csec.search import search_exploits, search_false_positives
    else:
        search_exploits, search_false_positives = search_functions

    if len({case["id"] for case in cases}) != len(cases):
        raise ValueError("Duplicate case IDs")
    pool_size = max_k if pool_size is None else pool_size
    if pool_size < max_k:
        raise ValueError("pool_size cannot be below maximum cutoff")
    # Primary quality metrics score only evidence-backed qrels. Older smoke
    # qrels and explicit unreviewed labels remain in diagnostic tracks.
    buckets={k:{scope:_empty_retriever_bucket(cutoffs) for scope in ("all",*sorted(VERIFIED),"legacy")}
             for k in ("scanner","critic")}
    predictions={}
    details=[]
    for case in cases:
        code = case["code"]
        expected_cwe = case.get("expected_cwe")
        expected_decision = case.get("expected_decision")
        cwe_arg = expected_cwe if mode == "oracle" else None
        if mode == "predicted":
            cwe_arg = saved_router[case["id"]]["cwe_filter"]
        raw_ex,exploit_hits,ex_ms,ex_error = _retrieve(search_exploits,code,cwe=cwe_arg,limit=pool_size)
        raw_fp,fp_hits,fp_ms,fp_error = _retrieve(search_false_positives,code,limit=pool_size)
        scope=case.get("qrels_status") or "legacy"
        accepted=scope in VERIFIED
        expected_channel=retrieval_channel(case)
        for channel,hits,elapsed,error in (("scanner",exploit_hits,ex_ms,ex_error),("critic",fp_hits,fp_ms,fp_error)):
            score_case=expected_channel==channel
            bucket=buckets[channel]["all"]
            if score_case:
                _add_retrieval_result(bucket,hits,case,cutoffs,elapsed,error is None,accepted)
                if scope in buckets[channel] and scope!="all":
                    _add_retrieval_result(buckets[channel][scope],hits,case,cutoffs,elapsed,error is None,True)
            else:
                bucket["latencies"].append(elapsed);bucket["n_errors"]+=int(error is not None)
                bucket["n_unknown_target"]+=int(expected_channel is None)
        predicted = ("error" if ex_error or fp_error else
                     decide_from_hits(raw_ex[:max_k], raw_fp[:max_k]))
        predictions[case["id"]]=predicted
        details.append({
            "id":case["id"],"expected_cwe":expected_cwe,"expected_decision":expected_decision,
            "annotation_status":case.get("annotation_status"),"qrels_status":scope,"qrels_channel":expected_channel,
            "scanner_filter":cwe_arg,"predicted_decision":predicted,
            "scanner_error":ex_error,"critic_error":fp_error,
            "scanner_latency_ms":ex_ms,"critic_latency_ms":fp_ms,
            "scanner_top1":float(exploit_hits[0].score) if exploit_hits else None,
            "critic_top1":float(fp_hits[0].score) if fp_hits else None,
            "scanner_relevant_ranks": relevance_at_ranks(exploit_hits,case,max_k) if accepted else None,
            "critic_relevant_ranks": relevance_at_ranks(fp_hits,case,max_k) if accepted else None,
            "scanner_candidate_count":len(exploit_hits),"critic_candidate_count":len(fp_hits),
            "scanner_raw_chunk_count":len(raw_ex),"critic_raw_chunk_count":len(raw_fp),
            "scanner_candidates":_candidate_pool(exploit_hits),"critic_candidates":_candidate_pool(fp_hits),
        })
    labels=decision_metrics(cases,predictions)
    verified_cases=[c for c in cases if verified_fragment(c) and c.get("expected_decision") in DECISIONS]
    resolved=[c for c in verified_cases if predictions[c["id"]] in DECISIONS]
    correct=sum(predictions[c["id"]]==c["expected_decision"] for c in verified_cases)
    metrics={
        "n_cases":len(cases),"decision_n":len(verified_cases),"decision_accuracy":correct/len(verified_cases) if verified_cases else None,
        "resolved_n":len(resolved),"resolved_accuracy":correct/len(resolved) if resolved else None,
        "inconclusive_rate":sum(v=="inconclusive" for v in predictions.values())/len(cases) if cases else None,
        "decision_error_rate":sum(v=="error" for v in predictions.values())/len(cases) if cases else None,
        "qrels_status_counts":dict(Counter(c.get("qrels_status") or "legacy" for c in cases)),
        "decision_by_evidence":labels,
    }
    for channel,by_scope in buckets.items():
        metrics.update(_bucket_metrics(channel,by_scope["all"],cutoffs))
        metrics[f"{channel}_by_evidence"]={scope:_bucket_metrics(channel,bucket,cutoffs)
            for scope,bucket in by_scope.items() if scope!="all" and bucket["latencies"]}
    return {"filter_mode":mode,"status":"completed_with_errors" if any(v=="error" for v in predictions.values()) else "completed",
            "pool_size_chunks":pool_size,"rank_unit":"unique_document",
            "metrics":metrics,"details":details}


def log_jsonl(record: dict, path: Path = RESULTS_PATH) -> None:
    path.parent.mkdir(exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def log_mlflow(record: dict) -> None:
    """Записать плоские параметры и метрики одного режима в MLflow."""
    import os

    os.environ.setdefault("MLFLOW_ALLOW_FILE_STORE", "true")
    try:
        import mlflow
    except ImportError:
        print("MLflow не установлен - tracking пропущен.")
        return

    mlflow.set_tracking_uri((ROOT / "mlruns").resolve().as_uri())
    mlflow.set_experiment("csec-rag-mvp")
    with mlflow.start_run(run_name=record["run_name"]):
        for key, value in record["params"].items():
            mlflow.log_param(key, value)
        for key, value in record["metrics"].items():
            if isinstance(value, (int, float)) and value is not None:
                mlflow.log_metric(key, float(value))
        mlflow.log_dict(record, "eval_record.json")


def _parse_cutoffs(raw: str) -> tuple[int, ...]:
    return tuple(sorted({int(value.strip()) for value in raw.split(",") if value.strip()}))


def main() -> None:
    parser = argparse.ArgumentParser(description="Document-level retrieval eval for dual-RAG")
    parser.add_argument("--cutoffs", default="1,3,5", help="Например: 1,3,5")
    parser.add_argument(
        "--mode", choices=("both", "with_filter", "without_filter", "oracle", "none", "predicted", "all"), default="both",
        help="Считать Scanner с CWE-фильтром, без фильтра или оба режима.",
    )
    parser.add_argument("--no-mlflow", action="store_true")
    parser.add_argument("--cases", type=Path, default=CASES_PATH)
    parser.add_argument("--saved-router", type=Path)
    args = parser.parse_args()

    cutoffs = _parse_cutoffs(args.cutoffs)
    cases = load_cases(args.cases)
    print(f"cases: {len(cases)} from {args.cases}")
    saved_router = load_saved_router(args.saved_router)
    modes = []
    if args.mode in {"both", "all", "oracle", "with_filter"}:
        modes.append("oracle")
    if args.mode in {"both", "all", "none", "without_filter"}:
        modes.append("none")
    if args.mode in {"all", "predicted"}:
        modes.append("predicted")
    for mode_name in modes:
        result = evaluate(cases, cutoffs=cutoffs, filter_mode=mode_name, saved_router=saved_router)
        if result["status"] == "unavailable":
            print(json.dumps(result, ensure_ascii=False))
            log_jsonl({"component": "retrieval_v2", **result})
            continue
        from csec.config import DATASET_PATH, EMBEDDING_MODEL, EXPLOIT_SPLITTER, FP_SPLITTER, MVP_MAX_SAMPLES
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "component": "retrieval_v2",
            "git_commit": _git_commit(),
            "run_name": f"retrieval_eval_{mode_name}",
            "params": {
                "embedding_model": EMBEDDING_MODEL,
                "dataset": DATASET_PATH.name,
                "exploit_chunk": f"{EXPLOIT_SPLITTER._chunk_size}/{EXPLOIT_SPLITTER._chunk_overlap}",
                "fp_chunk": f"{FP_SPLITTER._chunk_size}/{FP_SPLITTER._chunk_overlap}",
                "mvp_max_samples": MVP_MAX_SAMPLES,
                "cutoffs": ",".join(map(str, cutoffs)),
                "scanner_filter_mode": mode_name,
                "scanner_cwe_filter": mode_name != "none",
                "relevance": "document_id_or_function_id",
                "fp_score_threshold": FP_SCORE_THRESHOLD,
                "exploit_score_threshold": EXPLOIT_SCORE_THRESHOLD,
            },
            "metrics": result["metrics"],
            "details": result["details"],
        }
        log_jsonl(record)
        print(f"\n[{mode_name}]\n{json.dumps(result['metrics'], ensure_ascii=False, indent=2)}")
        if not args.no_mlflow:
            log_mlflow(record)

    print(f"\nappended -> {RESULTS_PATH}")


if __name__ == "__main__":
    main()
