"""Pure-stdlib reranking contract: model inputs are only (query, text) pairs."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass
from math import isfinite
from numbers import Real
from time import perf_counter
from typing import Protocol, Any

Pair = tuple[str, str]


class Scorer(Protocol):
    kind: str

    def __call__(self, pairs: Sequence[Pair]) -> Sequence[float]: ...


@dataclass
class RerankResult:
    candidates: list[dict[str, Any]]
    status: str
    fallback_reason: str | None
    latency_ms: float
    scorer_kind: str | None


def _nonempty_string(value: Any, label: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty string")


def validate_candidates(candidates: Sequence[Mapping[str, Any]]) -> None:
    seen: set[str] = set()
    for rank, candidate in enumerate(candidates, start=1):
        if not isinstance(candidate, Mapping):
            raise ValueError(f"candidate {rank} must be an object")
        document_id = candidate.get("document_id")
        _nonempty_string(document_id, f"candidate {rank} document_id")
        if document_id in seen:
            raise ValueError(f"duplicate document_id: {document_id}")
        seen.add(document_id)
        if not isinstance(candidate.get("text"), str):
            raise ValueError(f"candidate {rank} text must be a string")
        original_rank = candidate.get("original_rank")
        if type(original_rank) is not int or original_rank != rank:
            raise ValueError(f"candidate {document_id}: original_rank must equal {rank}")
        if "original_score" in candidate:
            score = candidate["original_score"]
            if isinstance(score, bool) or not isinstance(score, Real) or not isfinite(score):
                raise ValueError(f"candidate {document_id}: original_score must be finite")


def validate_scores(scores: Any, expected_count: int) -> list[float]:
    """Accept a flat vector of finite scalars, never flatten class logits."""
    if hasattr(scores, "tolist"):
        scores = scores.tolist()
    if isinstance(scores, (str, bytes, Mapping)):
        raise ValueError("scores must be a one-dimensional sequence")
    try:
        values = list(scores)
    except TypeError as exc:
        raise ValueError("scores must be a one-dimensional sequence") from exc
    if len(values) != expected_count:
        raise ValueError(f"expected {expected_count} scores, got {len(values)}")
    if any(isinstance(v, bool) or not isinstance(v, Real) or not isfinite(v) for v in values):
        raise ValueError("scores must be flat, finite real scalars")
    return [float(v) for v in values]


def _output(candidates, scores, order, top_k):
    result = []
    for final_rank, index in enumerate(order[:top_k], start=1):
        candidate = deepcopy(dict(candidates[index]))
        candidate["rerank_score"] = None if scores is None else scores[index]
        candidate["final_rank"] = final_rank
        result.append(candidate)
    return result


def rerank(query: str, candidates: Sequence[Mapping[str, Any]], top_k: int,
           enabled: bool = False, *, scorer: Scorer | None = None) -> RerankResult:
    """Copied candidates and status; malformed inputs raise.

    Scorer failure falls back to original order. Consumers must inspect status:
    a fallback isn't a successful model run. Disabled and empty/zero requests do
    not call or load the scorer. Stable sort preserves original order on ties.
    """
    started = perf_counter()
    if not isinstance(query, str):
        raise ValueError("query must be a string")
    if type(top_k) is not int or top_k < 0:
        raise ValueError("top_k must be a non-negative integer")
    if type(enabled) is not bool:
        raise ValueError("enabled must be boolean")
    if isinstance(candidates, (str, bytes)) or not isinstance(candidates, Sequence):
        raise ValueError("candidates must be an ordered sequence")
    validate_candidates(candidates)
    natural_order = list(range(len(candidates)))
    scores = None
    order = natural_order
    kind = None
    reason = None
    if not enabled:
        status = "disabled"
    elif not candidates:
        status = "empty_pool"
    elif top_k == 0:
        status = "zero_top_k"
    else:
        status = "scored"
        try:
            if scorer is None:
                raise ValueError("enabled but no scorer provided")
            kind = getattr(scorer, "kind", "custom")
            pairs = [(query, candidate["text"]) for candidate in candidates]
            scores = validate_scores(scorer(pairs), len(candidates))
            order = sorted(natural_order, key=lambda i: -scores[i])
        except Exception as exc:
            status = "fallback"
            reason = f"{type(exc).__name__}: {exc}"
            scores = None
    output = _output(candidates, scores, order, top_k)
    return RerankResult(output, status, reason, (perf_counter() - started) * 1000, kind)
