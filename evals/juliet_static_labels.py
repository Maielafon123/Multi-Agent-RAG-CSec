"""Optional independent compile-only GCC corroboration of narrow CWE-476 labels.

Only warnings at official flaw lines with a confined, definite diagnostic path
in BOTH the full original source and the same isolated stored fragment are
accepted. No testcase binary is built or executed. Analyzer silence is not a
negative label; other CWEs and unsupported C++/platform cases are not inferred.
"""
from __future__ import annotations

import argparse
import collections
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import tempfile
import zipfile

from evals.juliet_audit import join_rows, read_jsonl
from evals.juliet_labels import ROOT, NIST_SHA256, digest_path, digest_bytes, report, write_jsonl

OPTION = "-Wanalyzer-null-dereference"
PREFIX = '#include "std_testcase.h"\n'


def confined_warning(diagnostic, source_path, line_start, line_end, target_lines):
    """Strictly require a definite matching warning and local path events."""
    if diagnostic.get("kind") != "warning" or diagnostic.get("option") != OPTION:
        return None
    if diagnostic.get("metadata", {}).get("cwe") != 476:
        return None
    def local(loc):
        try:
            return Path(loc["file"]).resolve() == source_path.resolve() and line_start <= int(loc["line"]) <= line_end
        except (KeyError, TypeError, ValueError):
            return False
    locs = [x.get("caret", {}) for x in diagnostic.get("locations", [])]
    if len(locs) != 1 or not local(locs[0]) or locs[0]["line"] not in target_lines:
        return None
    events = diagnostic.get("path", [])
    if not events or any(not local(e.get("location", {})) or e.get("depth") != 1 or not e.get("function") for e in events):
        return None
    if len({e["function"] for e in events}) != 1:
        return None
    return {"warning_option": OPTION, "cwe": "CWE-476", "diagnostic_line": locs[0]["line"],
            "path_events": len(events), "path_depth": 1, "path_confined_to_fragment": True}


def compile_only(gcc, path, include_dir, timeout):
    cmd = [gcc, "-fanalyzer", "-fdiagnostics-format=json", "-std=gnu11", "-c", str(path),
           "-I", str(include_dir), "-o", str(path.with_suffix(".o"))]
    try:
        result = subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)
    except (subprocess.TimeoutExpired, OSError):
        return None, "compiler_unavailable_or_timeout"
    if result.returncode:
        return None, "source_not_compilable_in_this_environment"
    try:
        diagnostics = json.loads(result.stderr.decode("utf-8")) if result.stderr.strip() else []
    except (ValueError, UnicodeError):
        return None, "diagnostics_not_json"
    if not isinstance(diagnostics, list):
        return None, "diagnostics_not_list"
    return diagnostics, "compiled"


def corroborate(label, row, source, support_headers, gcc, timeout):
    evidence = label["evidence"]
    if digest_bytes(source) != evidence.get("source_sha256"):
        return {"status": "source_hash_mismatch"}
    target = {f["line"] for f in evidence["manifest_flaws_in_span"] if f["cwe"] == "CWE-476"}
    fragment_target = {n + PREFIX.count("\n") for n in evidence.get("manifest_flaw_fragment_lines", [])}
    if not target or not fragment_target:
        return {"status": "manifest_target_has_no_aligned_fragment_line"}
    with tempfile.TemporaryDirectory(prefix="juliet_static_") as d:
        p = Path(d)
        for name, data in support_headers.items():
            (p / name).write_bytes(data)
        original = p / PurePosixPath(row["source_file"]).name
        original.write_bytes(source)
        diag, state = compile_only(gcc, original, p, timeout)
        if diag is None:
            return {"status": "original_" + state}
        warnings = [w for diagnostic in diag if (w := confined_warning(diagnostic, original, evidence["line_start"], evidence["line_end"], target))]
        if not warnings:
            return {"status": "original_no_matching_definite_local_warning"}
        fragment = p / "fragment.c"
        # Exactly the stored raw fragment plus the suite's existing common
        # header. No harness, calls, fabricated inputs, or altered statements.
        prefix_lines = PREFIX.count("\n")
        code = row["code"]
        fragment.write_text(PREFIX + code + "\n", encoding="utf-8", newline="\n")
        diag, state = compile_only(gcc, fragment, p, timeout)
        if diag is None:
            return {"status": "fragment_" + state, "original_warning": warnings[0]}
        frag_warnings = [w for diagnostic in diag if (w := confined_warning(diagnostic, fragment, prefix_lines + 1,
                           prefix_lines + 1 + code.count("\n"), fragment_target))]
        if not frag_warnings:
            return {"status": "fragment_no_matching_definite_local_warning", "original_warning": warnings[0]}
        confirmed = dict(frag_warnings[0]); confirmed["diagnostic_line"] -= prefix_lines
        return {"status": "corroborated", "original_warning": warnings[0], "fragment_warning": confirmed,
                "fragment_compilation_context": "official std_testcase.h only; exact fragment body; no execution"}


def candidate(label):
    return (label.get("family_cwe") == "CWE-476" and label.get("annotation_status") == "source_annotation_verified"
            and label.get("source_annotation_decision") == "vulnerable" and label.get("source_file", "").endswith(".c"))


def annotate(label, static):
    item = dict(label)
    item["evidence"] = dict(label["evidence"], static_analysis=static)
    if static["status"] == "corroborated":
        item.update(annotation_status="automatically_verified", annotation_reason="official_flaw_location_and_independent_definite_fragment_local_gcc_warning",
                    expected_router_cwe="CWE-476", expected_decision="vulnerable", fragment_targets_verified=True,
                    label_scope="isolated_fragment_compile_only_auto_corroborated;not_expert")
    return item


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nist-archive", type=Path, required=True)
    parser.add_argument("--source-labels", type=Path, required=True)
    parser.add_argument("--dataset", type=Path, default=ROOT/"data/dataset.jsonl")
    parser.add_argument("--metadata", type=Path, default=ROOT/"data/metadata_balanced.jsonl")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--gcc", default="gcc")
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=15)
    args = parser.parse_args(argv)
    gcc = shutil.which(args.gcc)
    if not gcc:
        parser.error("GCC unavailable; use existing source-only labels, do not infer negatives")
    if not (1 <= args.workers <= 8 and 1 <= args.timeout <= 120):
        parser.error("Invalid worker count or timeout")
    if digest_path(args.nist_archive) != NIST_SHA256:
        parser.error("NIST ZIP checksum mismatch")
    outputs = [args.output_dir/n for n in ("labels.jsonl","static_label_report.json","label_review_queue.jsonl")]
    if any(x.resolve() in {args.dataset.resolve(),args.metadata.resolve(),args.nist_archive.resolve(),args.source_labels.resolve()} for x in outputs):
        parser.error("output cannot overwrite inputs")
    rows, _ = join_rows(read_jsonl(args.dataset), read_jsonl(args.metadata))
    by_id={r["id"]:r for r in rows}
    labels=[r for _,r in read_jsonl(args.source_labels)]
    if len(labels)!=len(by_id) or len({r.get("id") for r in labels})!=len(labels) or set(by_id)!={r.get("id") for r in labels}:
        parser.error("source label IDs do not cover the dataset exactly")
    if any(r.get("evidence",{}).get("archive_sha256") != NIST_SHA256 or r.get("source_file") != by_id[r["id"]]["source_file"] for r in labels):
        parser.error("source label provenance mismatches archive/dataset")
    with zipfile.ZipFile(args.nist_archive) as z:
        headers={PurePosixPath(n).name:z.read(n) for n in z.namelist() if n.startswith("C/testcasesupport/") and n.endswith(".h")}
        todo=[(r,by_id[r["id"]],z.read("C/"+r["source_file"])) for r in labels if candidate(r)]
    version=subprocess.run([gcc,"--version"],capture_output=True,check=True,text=True).stdout.splitlines()[0]
    def work(t):
        label,row,source=t
        outcome=corroborate(label,row,source,headers,gcc,args.timeout)
        outcome["tool_version"]=version
        return label["id"],outcome
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        results=dict(pool.map(work,todo))
    updated=[annotate(r,results[r["id"]]) if r["id"] in results else r for r in labels]
    args.output_dir.mkdir(parents=True,exist_ok=True)
    write_jsonl(outputs[0],updated)
    write_jsonl(outputs[2],(r for r in updated if not r["fragment_targets_verified"]))
    summary=report(updated)
    summary.update(static_analysis_tool=version,n_static_attempted=len(todo),
                   static_status_counts=dict(collections.Counter(v["status"] for v in results.values())),
                   labels_sha256=digest_path(outputs[0]), source_labels_sha256=digest_path(args.source_labels),
                   dataset_sha256=digest_path(args.dataset),metadata_sha256=digest_path(args.metadata))
    outputs[1].write_text(json.dumps(summary,ensure_ascii=False,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(summary,ensure_ascii=False,sort_keys=True,indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
