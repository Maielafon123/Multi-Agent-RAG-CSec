"""Verify Juliet fragment provenance and source annotations against official NIST v1.3.

This never executes testcase programs, rewrites source labels or claims expert review.
Positive source-location evidence is not proof of standalone fragment vulnerability.
Negative source annotations are not proof of safety outside the documented test scope.
"""
from __future__ import annotations

import argparse
import bisect
import collections
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys
import xml.etree.ElementTree as ET
import zipfile

from evals.juliet_audit import join_rows, read_jsonl

VERSION = "juliet-source-evidence-v1"
ROOT = Path(__file__).resolve().parents[1]
NIST_URL = "https://samate.nist.gov/SARD/test-suites/112"
ARCHIVE_URL = "https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-c-cplusplus-v1-3.zip"
NIST_SHA256 = "ada9d7e1c323d283446df3f55bdee0d00bda1fed786785fe98764d58688f38eb"
CWE_RE = re.compile(r"\bCWE[-_]?([0-9]+)\b", re.I)
# Comments are removed from the comparison, but their line locations are retained.
# String/character literals stay opaque and unchanged; this is lexical alignment,
# not a C/C++ parser or a static vulnerability proof.
TOKEN = re.compile(r'''(?P<comment>//[^\n]*|/\*[\s\S]*?\*/)|(?P<literal>(?:u8|u|U|L)?"(?:\\[\s\S]|[^"\\])*"|(?:u|U|L)?'(?:\\[\s\S]|[^'\\])*')|(?P<identifier>[A-Za-z_]\w*)|(?P<number>(?:\d|\.\d)[\w.]*|\d+)|(?P<symbol>\S)''')
ANNOTATION = re.compile(r"\b(POTENTIAL\s+FLAW|POTENTIAL\s+FIX|FLAW|FIX|INCIDENTAL)\s*:", re.I)
RAW_STR = re.compile(r'\b(?:u8|u|U|L)?R"')


def digest_bytes(data):
    return hashlib.sha256(data).hexdigest()


def digest_path(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def lex(code):
    """Return token values with line positions and comment annotation events."""
    # Fail closed for raw C++ strings or comments which are not recognized by the
    # simple lexer. The official suite is expected to use ordinary C literals.
    if RAW_STR.search(code):
        raise ValueError("unsupported raw string")
    breaks = [m.start() for m in re.finditer("\n", code)]
    tokens, annotations = [], []
    for match in TOKEN.finditer(code):
        line = 1 + bisect.bisect_left(breaks, match.start())
        end = 1 + bisect.bisect_left(breaks, max(match.start(), match.end() - 1))
        value = match.group()
        if match.lastgroup == "comment":
            for tag in ANNOTATION.finditer(value):
                tag_line = 1 + bisect.bisect_left(breaks, match.start() + tag.start())
                annotations.append({"tag": " ".join(tag.group(1).upper().split()), "line": tag_line,
                                    "annotation_sha256": digest_bytes(" ".join(value.split()).encode())})
        else:
            tokens.append((value, line, end))
    return tokens, annotations


def is_function_body(tokens, expected_name):
    """Structural completeness only, not a language parser."""
    vals = [v for v, _, _ in tokens]
    try:
        body = vals.index("{")
    except ValueError:
        return False
    if not any(vals[i:i + 2] == [expected_name, "("] for i in range(body)):
        return False
    depth = 0
    for i, value in enumerate(vals[body:], body):
        if value == "{":
            depth += 1
        elif value == "}":
            depth -= 1
            if depth == 0:
                return i == len(vals) - 1
            if depth < 0:
                return False
    return False


def locate_fragment(source, fragment, name):
    src_tokens, comments = lex(source)
    frag_tokens, _ = lex(fragment)
    if not frag_tokens or not is_function_body(frag_tokens, name):
        return {"match_status": "fragment_not_complete_function"}
    target = [x[0] for x in frag_tokens]
    vals = [x[0] for x in src_tokens]
    hits = []
    for i, value in enumerate(vals):
        if value == target[0] and vals[i:i + len(target)] == target:
            hits.append(i)
            if len(hits) > 1:
                return {"match_status": "ambiguous_token_match"}
    if not hits:
        return {"match_status": "no_exact_token_match"}
    start = hits[0]
    line_start = src_tokens[start][1]
    line_end = src_tokens[start + len(target) - 1][2]
    line_map = collections.defaultdict(set)
    for src, frag in zip(src_tokens[start:start + len(target)], frag_tokens):
        line_map[src[1]].add(frag[1])
    return {"match_status": "exact_unique_token_span", "line_start": line_start,
            "line_end": line_end, "fragment_token_sha256": digest_bytes("\x1f".join(target).encode()),
            "source_comments": [e for e in comments if line_start <= e["line"] <= line_end],
            "source_to_fragment_lines": {line:sorted(lines) for line, lines in line_map.items()}}


def parse_manifest(data):
    result = {}
    for case_number, test in enumerate(ET.fromstring(data).findall("testcase"), 1):
        files = test.findall("file")
        case_flaws = []
        for file in files:
            flaws = []
            for flaw in file.findall("flaw"):
                m = CWE_RE.search(flaw.get("name", ""))
                if m is None:
                    continue
                flaws.append({"line": int(flaw.attrib["line"]), "cwe": "CWE-" + str(int(m.group(1)))})
            case_flaws.extend(flaws)
            path = file.attrib["path"].replace("\\", "/")
            if path in result:
                raise ValueError(f"non-unique manifest path {path}")
            result[path] = {"testcase_ordinal": case_number, "flaws": flaws, "n_case_files": len(files)}
        for file in files:
            path = file.attrib["path"].replace("\\", "/")
            result[path]["testcase_flaw_cwes"] = sorted({f["cwe"] for f in case_flaws})
    return result


def grade(row, source, source_provenance, manifest_item):
    family_cwe = "CWE-" + str(int(row["cwe"].removeprefix("CWE")))
    candidate_decision = {"bad": "vulnerable", "good": "false_positive"}[row["kind"]]
    out = {"id": row["id"], "document_id": row["document_id"], "function_id": row["function_id"],
           "source_file": row["source_file"], "family_cwe": family_cwe, "candidate_cwe": family_cwe,
           "candidate_decision": candidate_decision, "expected_router_cwe": None, "expected_decision": None,
           "annotation_status": "needs_review", "fragment_targets_verified": False,
           "source_annotation_decision": None, "source_annotation_router_cwe": None,
           "label_scope": "unconfirmed_fragment", "expert_confirmed": False,
           "evidence": dict(source_provenance), "schema_version": VERSION}
    if source is None or manifest_item is None:
        out["annotation_reason"] = "official_source_or_manifest_missing"
        return out
    try:
        location = locate_fragment(source, row["code"], row["function_name"])
    except ValueError as exc:
        out["annotation_reason"] = "source_lexer_unsupported"
        out["evidence"]["match_status"] = str(exc)
        return out
    line_map = location.pop("source_to_fragment_lines", {})
    out["evidence"].update(location)
    out["evidence"].update({k: manifest_item[k] for k in ("testcase_ordinal", "n_case_files", "testcase_flaw_cwes")})
    if location["match_status"] != "exact_unique_token_span":
        out["annotation_reason"] = location["match_status"]
        return out
    lo, hi = location["line_start"], location["line_end"]
    in_range = [f for f in manifest_item["flaws"] if lo <= f["line"] <= hi]
    out["evidence"]["manifest_flaws_in_span"] = in_range
    out["evidence"]["manifest_flaw_fragment_lines"] = sorted({n for f in in_range for n in line_map.get(f["line"], [])})
    out["evidence"]["manifest_flaws_elsewhere_in_file"] = [f for f in manifest_item["flaws"] if f not in in_range]
    tags = {x["tag"] for x in location["source_comments"]}
    case_cwes = set(manifest_item["testcase_flaw_cwes"])
    if case_cwes != {family_cwe}:
        out["annotation_reason"] = "official_testcase_cwe_mismatch_or_ambiguous"
        return out
    in_cwes = {f["cwe"] for f in in_range}
    if in_range and in_cwes != {family_cwe}:
        out["annotation_reason"] = "manifest_flaw_cwe_mismatch_or_ambiguous"
        return out
    if in_range:
        # The official manifest locates the designated weakness in this source
        # span, independently of local metadata and names. But the path may
        # rely on parameters or caller state; never silently equate it with a
        # verified decision for an isolated model fragment.
        out.update(source_annotation_decision="vulnerable", source_annotation_router_cwe=family_cwe,
                   label_scope="official_testcase_flaw_location")
        if candidate_decision != "vulnerable":
            out["annotation_reason"] = "metadata_conflicts_with_official_flaw_location"
            return out
        out.update(annotation_status="source_annotation_verified", annotation_reason="unique_source_span_and_manifest_flaw;fragment_dataflow_requires_review")
        return out
    if "FIX" in tags or "POTENTIAL FIX" in tags:
        # Fix annotations prove source authors intended a fixed path or source,
        # not unconditional safety. Mixed potential-flaw markers are common.
        out.update(source_annotation_decision="false_positive", source_annotation_router_cwe="unknown",
                   label_scope="official_testcase_fix_annotation")
        if candidate_decision != "false_positive":
            out["annotation_reason"] = "metadata_conflicts_with_official_fix_annotation"
            return out
        if "FLAW" in tags or "POTENTIAL FLAW" in tags:
            out.update(annotation_status="source_annotation_candidate", annotation_reason="mixed_fix_and_potential_flaw_annotations;fragment_context_requires_review")
        else:
            out.update(annotation_status="source_annotation_verified", annotation_reason="unique_source_span_and_fix_without_manifest_flaw;fragment_safety_requires_review")
        return out
    out.update(annotation_status="source_annotation_candidate", annotation_reason="unique_source_span_without_designated_flaw_or_fix;context_requires_review")
    return out


def analyze(archive, rows, archive_sha):
    if archive_sha != NIST_SHA256:
        raise ValueError("archive SHA-256 differs from official NIST Juliet v1.3")
    results = []
    with zipfile.ZipFile(archive) as z:
        names = collections.Counter(z.namelist())
        if names["C/manifest.xml"] != 1:
            raise ValueError("Missing or non-unique C/manifest.xml")
        manifest_bytes = z.read("C/manifest.xml")
        manifest = parse_manifest(manifest_bytes)
        manifest_sha = digest_bytes(manifest_bytes)
        cache = {}
        for row in rows:
            rel = row["source_file"].replace("\\", "/")
            if rel.startswith("/") or ".." in PurePosixPath(rel).parts or not rel.startswith("testcases/"):
                raise ValueError("Unexpected source_file path")
            member = "C/" + rel
            if member not in cache:
                source_bytes = z.read(member) if names[member] == 1 else None
                cache[member] = (source_bytes.decode("utf-8", errors="strict") if source_bytes is not None else None,
                                 digest_bytes(source_bytes) if source_bytes is not None else None)
            source, source_sha = cache[member]
            prov = {"source_provider": "NIST SARD Juliet C/C++ v1.3 suite 112", "source_license": "public domain / CC0-1.0",
                    "archive_sha256": archive_sha, "manifest_sha256": manifest_sha,
                    "archive_member": member, "source_sha256": source_sha}
            results.append(grade(row, source, prov, manifest.get(PurePosixPath(rel).name)))
    return results


def write_jsonl(path, rows):
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")


def report(rows):
    by_cwe = collections.defaultdict(collections.Counter)
    for row in rows:
        by_cwe[row["family_cwe"]][row["annotation_status"]] += 1
    return {"version": VERSION, "n_rows": len(rows), "archive_sha256": NIST_SHA256, "nist_source": NIST_URL,
            "annotation_status": dict(collections.Counter(r["annotation_status"] for r in rows)),
            "match_status": dict(collections.Counter(r["evidence"].get("match_status", "missing") for r in rows)),
            "source_annotation_decision": dict(collections.Counter(str(r["source_annotation_decision"]) for r in rows)),
            "annotation_reasons": dict(collections.Counter(r["annotation_reason"] for r in rows)),
            "by_cwe": {k: dict(v) for k, v in sorted(by_cwe.items())},
            "fragment_targets_verified": sum(r["fragment_targets_verified"] for r in rows),
            "expert_confirmed": sum(r["expert_confirmed"] for r in rows),
            "limitations": ["Exact lexical source match excluding comments/whitespace; not semantic equivalence proof.",
                            "Official testcase manifest flaw locations and FIX comments are upstream evidence, not expert validation of isolated fragments.",
                            "Missing manifest flaw is not evidence that a fragment is safe. No qrels inferred."]}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--nist-archive", type=Path, required=True)
    p.add_argument("--dataset", type=Path, default=ROOT / "data/dataset.jsonl")
    p.add_argument("--metadata", type=Path, default=ROOT / "data/metadata_balanced.jsonl")
    p.add_argument("--output-dir", type=Path, required=True)
    args = p.parse_args(argv)
    outputs = [args.output_dir / n for n in ("labels.jsonl", "label_report.json", "label_review_queue.jsonl")]
    if any(x.resolve() in {args.dataset.resolve(), args.metadata.resolve(), args.nist_archive.resolve()} for x in outputs):
        p.error("Output cannot overwrite input")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    archive_sha = digest_path(args.nist_archive)
    rows, _ = join_rows(read_jsonl(args.dataset), read_jsonl(args.metadata))
    labels = analyze(args.nist_archive, rows, archive_sha)
    write_jsonl(outputs[0], labels)
    result = report(labels)
    result.update(dataset_sha256=digest_path(args.dataset), metadata_sha256=digest_path(args.metadata),
                  labels_sha256=digest_path(outputs[0]))
    outputs[1].write_text(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    # Only unresolved fragment targets, with source evidence preserved. Because
    # no fragment target has been proven by this pass, don't hide overlaps.
    write_jsonl(outputs[2], (r for r in labels if not r["fragment_targets_verified"]))
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, UnicodeError, ET.ParseError, zipfile.BadZipFile) as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(2)
