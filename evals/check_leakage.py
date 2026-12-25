"""Проверить пересечения eval-запросов с индексируемым корпусом.

Проверяются четыре уровня: нормализованный exact duplicate, near duplicate по
token shingles, та же функция и то же семейство Juliet (project_id).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evals.juliet_audit import normalized_code_for_id

CASES_PATH = Path(__file__).resolve().parent / "cases.jsonl"
REPORT_PATH = Path(__file__).resolve().parent / "local_juliet" / "leakage_report.json"
TOKEN_RE = re.compile(r"[A-Za-z_]\w*|0x[0-9A-Fa-f]+|\d+|==|!=|<=|>=|&&|\|\||[-+*/%&|^<>]=?")


def normalized_code_hash(code: str) -> str:
    """Хэш кода после унификации пробелов; комментарии намеренно сохраняются."""
    compact = " ".join(normalized_code_for_id(code).split())
    return hashlib.sha256(compact.encode("utf-8")).hexdigest()


def token_shingles(code: str, width: int = 5) -> set[tuple[str, ...]]:
    tokens = TOKEN_RE.findall(code)
    if len(tokens) < width:
        return {tuple(tokens)} if tokens else set()
    return {tuple(tokens[i : i + width]) for i in range(len(tokens) - width + 1)}


def jaccard(left: set, right: set) -> float:
    if not left and not right:
        return 1.0
    union = left | right
    return len(left & right) / len(union) if union else 0.0


def load_cases(path: Path = CASES_PATH) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def analyze_leakage(cases: list[dict], near_threshold: float = 0.85, *,
                    strict_families: bool = False, corpus: list[dict] | None = None) -> dict:
    if not 0 < near_threshold <= 1:
        raise ValueError("near_threshold must be in (0, 1]")
    if corpus is None:
        from evals.juliet_audit import join_rows, read_jsonl
        corpus, _ = join_rows(read_jsonl(ROOT / "data/dataset.jsonl"),
                              read_jsonl(ROOT / "data/metadata_balanced.jsonl"))
    corpus_prepared = []
    exact_index: dict[str, list[dict]] = {}
    function_ids: set[str] = set()
    project_ids: set[str] = set()
    filenames: dict[str, set[str]] = {}
    document_ids: set[str] = set()

    for row in corpus:
        code_hash = normalized_code_hash(row["code"])
        shingles = token_shingles(row["code"])
        prepared = {"row": row, "hash": code_hash, "shingles": shingles}
        corpus_prepared.append(prepared)
        exact_index.setdefault(code_hash, []).append(row)
        function_ids.add(row["function_id"])
        project_ids.add(row["project_id"])
        document_ids.add(row["document_id"])
        if row.get("filename"):
            filenames.setdefault(row["filename"], set()).add(row["function_id"])

    details = []
    for case in cases:
        case_hash = normalized_code_hash(case["code"])
        exact_rows = exact_index.get(case_hash, [])
        case_shingles = token_shingles(case["code"])
        best_score = 0.0
        best_row = None
        if not exact_rows:
            for prepared in corpus_prepared:
                score = jaccard(case_shingles, prepared["shingles"])
                if score > best_score:
                    best_score = score
                    best_row = prepared["row"]
        else:
            best_score = 1.0
            best_row = exact_rows[0]

        relevant_functions = set(case.get("relevant_function_ids") or [])
        relevant_documents = set(case.get("relevant_document_ids") or [])
        source_function = case.get("query_source_function_id")
        if not source_function and case.get("query_origin") == "corpus_sample":
            matches = filenames.get(case.get("filename"), set())
            if len(matches) == 1:
                source_function = next(iter(matches))
        case_project = case.get("project_id")
        detail = {
            "id": case["id"],
            "exact_duplicate": bool(exact_rows),
            "exact_matches": [row["document_id"] for row in exact_rows[:5]],
            "near_duplicate": best_score >= near_threshold,
            "best_jaccard": round(best_score, 4),
            "best_document_id": best_row.get("document_id") if best_row else None,
            "same_function": bool(source_function and source_function in function_ids),
            "query_source_function_id": source_function,
            "source_function_known": bool(source_function),
            "relevant_ids_present": bool(relevant_functions or relevant_documents)
                and relevant_functions <= function_ids and relevant_documents <= document_ids,
            "missing_relevant_function_ids": sorted(relevant_functions - function_ids),
            "missing_relevant_document_ids": sorted(relevant_documents - document_ids),
            "same_project": bool(case_project and case_project in project_ids),
            "project_known": bool(case_project),
            "query_origin": case.get("query_origin", "unknown"),
        }
        details.append(detail)

    summary = {
        "n_cases": len(cases),
        "corpus_documents": len(corpus),
        "near_threshold": near_threshold,
        "strict_families": strict_families,
        "corpus_view": "static rows; live index not verified",
        "exact_duplicate_cases": sum(item["exact_duplicate"] for item in details),
        "near_duplicate_cases": sum(item["near_duplicate"] for item in details),
        "same_function_cases": sum(item["same_function"] for item in details),
        "same_project_cases": sum(item["same_project"] for item in details),
        "unknown_source_function_cases": sum(not item["source_function_known"] for item in details),
        "queries_without_project_id": sum(not case.get("project_id") for case in cases),
        "qrels_covered_cases_static": sum(item["relevant_ids_present"] for item in details),
        "clean_cases": sum(
            not (item["exact_duplicate"] or item["near_duplicate"] or item["same_function"]
                 or (strict_families and (item["same_project"] or not item["source_function_known"]
                      or not item["project_known"])))
            for item in details
        ),
    }
    return {"summary": summary, "details": details}


def main() -> None:
    parser = argparse.ArgumentParser(description="Проверка leakage между corpus и eval")
    parser.add_argument("--cases", type=Path, default=CASES_PATH)
    parser.add_argument("--output", type=Path, default=REPORT_PATH)
    parser.add_argument("--near-threshold", type=float, default=0.85)
    parser.add_argument("--fail-on-leakage", action="store_true")
    parser.add_argument("--strict-families", action="store_true", help="Fail on same-family or missing source identity.")
    args = parser.parse_args()

    report = analyze_leakage(load_cases(args.cases), args.near_threshold, strict_families=args.strict_families)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report["summary"], ensure_ascii=False, indent=2))
    print(f"report -> {args.output}")
    if (args.fail_on_leakage or args.strict_families) and report["summary"]["clean_cases"] != report["summary"]["n_cases"]:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
