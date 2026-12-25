"""Paired offline evaluation. Only this module loads relevance labels."""
from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from statistics import mean
from math import log2
from typing import Any
from .core import _nonempty_string, validate_candidates, rerank

K = 5


def read_jsonl(path: str | Path) -> list[dict]:
    rows = []
    with Path(path).open(encoding="utf-8-sig") as file:
        for line_num, line in enumerate(file, start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_num}: {exc}") from exc
            if not isinstance(row, dict):
                raise ValueError(f"{path}:{line_num}: row must be an object")
            rows.append(row)
    return rows


def load_queries(path: str | Path) -> list[dict]:
    queries = read_jsonl(path)
    seen = set()
    for row in queries:
        query_id = row.get("query_id")
        _nonempty_string(query_id, "query_id")
        if query_id in seen:
            raise ValueError(f"duplicate query_id: {query_id}")
        seen.add(query_id)
        if not isinstance(row.get("query"), str):
            raise ValueError(f"{query_id}: query must be a string")
        if not isinstance(row.get("candidates"), list):
            raise ValueError(f"{query_id}: candidates must be a list")
        validate_candidates(row["candidates"])
    return queries


def load_qrels(path: str | Path, query_ids: set[str]) -> dict[str, set[str]]:
    qrels = {}
    for row in read_jsonl(path):
        query_id = row.get("query_id")
        _nonempty_string(query_id, "query_id")
        if query_id not in query_ids:
            raise ValueError(f"unknown qrels query_id: {query_id}")
        if query_id in qrels:
            raise ValueError(f"duplicate qrels query_id: {query_id}")
        relevant = row.get("relevant_document_ids")
        if not isinstance(relevant, list):
            raise ValueError(f"{query_id}: relevant_document_ids must be a list")
        for document_id in relevant:
            _nonempty_string(document_id, "relevant_document_id")
        if len(set(relevant)) != len(relevant):
            raise ValueError(f"{query_id}: duplicate relevant_document_ids")
        qrels[query_id] = set(relevant)
    return qrels


def metrics(order: Sequence[str], relevant: set[str], k: int = K) -> dict[str, Any]:
    """Binary relevance. Empty qrels and zero hits are scored zero, not dropped."""
    first_rank = next((i for i, doc_id in enumerate(order, 1) if doc_id in relevant), None)
    hits_at_k = [int(doc_id in relevant) for doc_id in order[:k]]
    dcg = sum(hit / log2(i + 2) for i, hit in enumerate(hits_at_k))
    idcg = sum(1 / log2(i + 2) for i in range(min(k, len(relevant))))
    return {
        "first_relevant_rank": first_rank,
        f"mrr@{k}": 1 / first_rank if first_rank is not None and first_rank <= k else 0.0,
        f"ndcg@{k}": dcg / idcg if idcg else 0.0,
        f"recall@{k}": sum(hits_at_k) / len(relevant) if relevant else 0.0,
        "relevant_in_pool": any(doc_id in relevant for doc_id in order),
        "relevant_count_in_pool": len(set(order) & relevant),
    }


def _percentile(samples: Sequence[float], percentile: float) -> float | None:
    if not samples:
        return None
    values = sorted(samples)
    index = (len(values) - 1) * percentile / 100
    lower = int(index)
    upper = min(lower + 1, len(values) - 1)
    return values[lower] + (values[upper] - values[lower]) * (index - lower)


def _aggregate(rows: list[dict]) -> dict | None:
    if not rows:
        return None
    keys = [f"mrr@{K}", f"ndcg@{K}", f"recall@{K}"]
    baseline = {key: mean(row["baseline"][key] for row in rows) for key in keys}
    reranked = {key: mean(row["reranked"][key] for row in rows) for key in keys}
    return {
        "n_queries": len(rows), "baseline": baseline, "reranked": reranked,
        "delta": {key: reranked[key] - baseline[key] for key in keys},
    }


def evaluate(queries: list[dict], qrels: dict[str, set[str]], scorer, *,
             pool_size: int = 20) -> dict:
    """Score paired orders with identical pools. No qrels passed to scorer."""
    if type(pool_size) is not int or pool_size <= 0:
        raise ValueError("pool_size must be positive")
    kind = getattr(scorer, "kind", "custom")
    rows = []
    timings = []
    statuses: dict[str, int] = {}
    for query in queries:
        qid = query["query_id"]
        # Validate even truncated-away rows.
        validate_candidates(query["candidates"])
        pool = query["candidates"][:pool_size]
        before = rerank(query["query"], pool, len(pool))
        after = rerank(query["query"], pool, len(pool), True, scorer=scorer)
        original_order = [candidate["document_id"] for candidate in before.candidates]
        new_order = [candidate["document_id"] for candidate in after.candidates]
        same_pool = len(original_order) == len(new_order) and set(original_order) == set(new_order)
        if not same_pool:
            raise RuntimeError(f"{qid}: the full candidate pool changed")
        row = {
            "query_id": qid, "input_candidates": len(query["candidates"]),
            "pool_size": len(pool), "baseline_order": original_order,
            "reranked_order": new_order, "same_pool": same_pool,
            "status": after.status, "fallback_reason": after.fallback_reason,
            "scorer_kind": after.scorer_kind, "query_latency_ms": after.latency_ms,
            "reranked_candidates": [
                {key: candidate[key] for key in ("document_id", "original_rank",
                                               "rerank_score", "final_rank")}
                for candidate in after.candidates
            ],
            "labelled": qid in qrels, "baseline": None, "reranked": None,
        }
        if qid in qrels:
            relevant = qrels[qid]
            row["relevant_count"] = len(relevant)
            row["baseline"] = metrics(original_order, relevant)
            row["reranked"] = metrics(new_order, relevant)
        rows.append(row)
        statuses[after.status] = statuses.get(after.status, 0) + 1
        if after.status == "scored":
            timings.append(after.latency_ms)
    labelled = [row for row in rows if row["labelled"]]
    successful = [row for row in labelled if row["status"] == "scored"]
    pool_sizes = [row["pool_size"] for row in rows]
    return {
        "experiment_kind": kind, "n_queries": len(rows),
        "n_labelled": len(labelled), "n_unlabelled": len(rows) - len(labelled),
        "labelled_empty_qrels": sum(row["relevant_count"] == 0 for row in labelled),
        "labelled_without_relevant_in_pool": sum(not row["baseline"]["relevant_in_pool"] for row in labelled),
        "labelled_with_relevant_in_pool": sum(row["baseline"]["relevant_in_pool"] for row in labelled),
        "config": {"max_pool_size": pool_size, "metric_cutoff": K},
        "actual_pool_sizes": {"min": min(pool_sizes, default=0), "max": max(pool_sizes, default=0)},
        "status_counts": statuses,
        # Operational aggregate includes fallback order, zero-hit queries, empty pools.
        "all_labelled_operational": _aggregate(labelled),
        # Diagnostic subset excludes fallback/empty; never substitute for overall.
        "successful_labelled_only": _aggregate(successful),
        "scored_query_latency_ms": {
            "n_successful_queries": len(timings),
            "p50": _percentile(timings, 50),
            "p95": _percentile(timings, 95),
        },
        "rows": rows,
    }
