"""Compare the original and reranked order of a saved candidate pool."""
import argparse
import json
from pathlib import Path
from time import perf_counter

from .core import rerank
from .evaluate import load_qrels, load_queries, read_jsonl, evaluate
from .scorers import CrossEncoderScorer, DeterministicScorer, DEFAULT_MODEL


def load_fixture_scores(path):
    scores = {}
    for row in read_jsonl(path):
        pair = (row["query"], row["text"])
        if pair in scores:
            raise ValueError("duplicate score fixture pair")
        scores[pair] = row["score"]
    return scores


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--queries", required=True, type=Path)
    parser.add_argument("--qrels", required=True, type=Path)
    parser.add_argument("--scorer", required=True, choices=["fixture", "cross-encoder"],
                        help="fixture is test-only; cross-encoder is an actual model")
    parser.add_argument("--fixture-scores", type=Path)
    parser.add_argument("--pool-size", type=int, default=20)
    parser.add_argument("--model-id", default=DEFAULT_MODEL)
    parser.add_argument("--revision", help="prefer an immutable HF commit hash")
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--max-length", type=int, default=256)
    parser.add_argument("--allow-download", action="store_true",
                        help="explicitly allow downloading model weights")
    parser.add_argument("--validation-kind", choices=["demo", "independent-validation"],
                        default="demo",
                        help="user-provided declaration, not audited by this module")
    parser.add_argument("--output", type=Path, help="write JSON report; stdout always shows report")
    args = parser.parse_args()
    if args.pool_size <= 0:
        parser.error("--pool-size must be positive")
    if args.scorer == "fixture" and args.fixture_scores is None:
        parser.error("--fixture-scores required with fixture scorer")
    if args.scorer == "cross-encoder" and args.fixture_scores is not None:
        parser.error("--fixture-scores not accepted with cross-encoder")
    queries = load_queries(args.queries)
    qrels = load_qrels(args.qrels, {row["query_id"] for row in queries})
    model_info = None
    load_status = "not_applicable"
    load_reason = None
    warmup_ms = None
    warmup_status = "not_applicable"
    warmup_reason = None
    if args.scorer == "fixture":
        scorer = DeterministicScorer(load_fixture_scores(args.fixture_scores))
    else:
        scorer = CrossEncoderScorer(args.model_id, revision=args.revision, device=args.device,
                                   batch_size=args.batch_size, max_length=args.max_length,
                                   local_files_only=not args.allow_download)
        example = next((query for query in queries if query["candidates"]), None)
        if example is not None:
            try:
                scorer.load()
                load_status = "loaded"
            except Exception as exc:
                load_status = "failed"
                load_reason = f"{type(exc).__name__}: {exc}"
            if load_status == "loaded":
                started = perf_counter()
                pool = example["candidates"][:args.pool_size]
                warmup = rerank(example["query"], pool, len(pool), True, scorer=scorer)
                warmup_ms = (perf_counter() - started) * 1000
                warmup_status = warmup.status
                warmup_reason = warmup.fallback_reason
            else:
                warmup_status = "skipped"
        else:
            load_status = warmup_status = "skipped_no_candidates"
        model_info = {
            "model_id": args.model_id, "requested_revision": args.revision,
            "effective_revision": scorer.revision, "resolved_revision": scorer.resolved_revision,
            "sentence_transformers_version": scorer.package_version,
            "device": args.device, "batch_size": args.batch_size,
            "max_length": args.max_length, "local_files_only": not args.allow_download,
            "load_status": load_status, "load_error": load_reason,
            "load_ms": scorer.load_ms,
            "warmup_status": warmup_status, "warmup_error": warmup_reason, "warmup_ms": warmup_ms,
        }
    report = evaluate(queries, qrels, scorer, pool_size=args.pool_size)
    report["model"] = model_info
    report["validation_kind"] = args.validation_kind
    report["timing_note"] = (
        "Successful query latency measured after a separate warmup"
        if warmup_status == "scored" else
        "A model warmup was not successful/applicable; timing is not a warmed model benchmark"
    )
    report["quality_note"] = (
        "Fixture scores test code only; no model quality claim"
        if args.scorer == "fixture" else
        "Demo only; no independent model quality claim"
        if args.validation_kind == "demo" else
        "Validation independence is declared by caller and not audited here; "
        "use operational aggregate and review fallback and dataset quality before conclusions"
    )
    report["latency_note"] = "Small samples do not establish device performance; p50/p95 are descriptive."
    serialized = json.dumps(report, ensure_ascii=True, indent=2, allow_nan=False)
    if args.output is not None:
        args.output.write_text(serialized + "\n", encoding="utf-8")
    print(serialized)
    return int(args.scorer == "cross-encoder"
               and (load_status != "loaded" or warmup_status != "scored"
                    or report["status_counts"].get("fallback", 0) > 0))


if __name__ == "__main__":
    raise SystemExit(main())
