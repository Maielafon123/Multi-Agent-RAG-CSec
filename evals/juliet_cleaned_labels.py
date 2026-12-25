"""Reconfirm previously corroborated raw targets on exact eligible cleaned text.

The proof is bound to the cleaned text SHA-256 and source/raw identity. This
never promotes a target merely because an alpha-renaming was proposed.
"""
from __future__ import annotations

import argparse
import collections
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import PurePosixPath

from evals.juliet_audit import join_rows, read_jsonl
from evals.juliet_labels import ROOT, NIST_SHA256, digest_path, digest_bytes, lex, write_jsonl
from evals.juliet_static_labels import PREFIX, compile_only, confined_warning


def align_cleaned(raw, cleaned, aliases):
    """Check token-for-token change exclusively by the recorded injective aliases."""
    if not isinstance(aliases, dict) or any(not isinstance(k,str) or not isinstance(v,str) or not k.isidentifier() or not v.isidentifier() for k,v in aliases.items()):
        return None
    if len(set(aliases.values())) != len(aliases):
        return None
    raw_tokens,_=lex(raw); clean_tokens,_=lex(cleaned)
    if len(raw_tokens)!=len(clean_tokens): return None
    raw_values={v for v,_,_ in raw_tokens}
    if set(aliases.values()) & (raw_values-set(aliases)) or not set(aliases) <= raw_values:
        return None
    mapping=collections.defaultdict(set)
    for (rv,rl,_),(cv,cl,_) in zip(raw_tokens,clean_tokens):
        if aliases.get(rv,rv)!=cv: return None
        mapping[rl].add(cl)
    return mapping


def diagnostic_evidence(diagnostic, code, target_line, prefix_lines):
    tokens,_=lex(code); by_line=collections.defaultdict(list)
    for value,line,_ in tokens: by_line[line].append(value)
    def token_hash(line): return digest_bytes("\x1f".join(by_line.get(line,[])).encode())
    statement_hash=token_hash(target_line)
    events=[]
    for event in diagnostic.get("path",[]):
        line=event["location"]["line"]-prefix_lines
        events.append({"line":line,"line_token_sha256":token_hash(line),
                       "description_sha256":digest_bytes(" ".join(event.get("description","").split()).encode())})
    # The signature omits line numbers and paths; it is only a comparison
    # aid for expert/manual qrels, never an automatic relevance judgment.
    signature={"warning_statement_sha256":statement_hash,
               "path_event_evidence":[{k:v for k,v in e.items() if k!="line"} for e in events]}
    return dict(signature,warning_line=target_line,path_events=events,
                mechanism_signature_sha256=digest_bytes(json.dumps(signature,sort_keys=True,separators=(",",":")).encode()))


def recheck(raw, clean, metadata, label, gcc, headers, timeout):
    neutral_hash=digest_bytes(clean.encode()); raw_hash=digest_bytes(raw.encode())
    if neutral_hash!=metadata.get("neutral_hash") or raw_hash!=metadata.get("raw_hash"):
        return {"status":"metadata_hash_mismatch","cleaned_neutral_hash":neutral_hash}
    try: mapping=align_cleaned(raw,clean,metadata.get("neutral_aliases",{}))
    except ValueError: mapping=None
    if mapping is None:
        return {"status":"cleaned_token_projection_not_verified","cleaned_neutral_hash":neutral_hash}
    warning=label.get("evidence",{}).get("static_analysis",{}).get("fragment_warning",{})
    raw_line=warning.get("diagnostic_line"); clean_lines=set(mapping.get(raw_line,[]))
    if not clean_lines:
        return {"status":"raw_warning_line_not_aligned","cleaned_neutral_hash":neutral_hash}
    prefix_lines=PREFIX.count("\n")
    with tempfile.TemporaryDirectory(prefix="juliet_cleaned_") as d:
        p=Path(d)
        for name,data in headers.items(): (p/name).write_bytes(data)
        src=p/"cleaned_fragment.c"; src.write_text(PREFIX+clean+"\n",encoding="utf-8",newline="\n")
        diagnostics, status=compile_only(gcc,src,p,timeout)
        if diagnostics is None:
            return {"status":status,"cleaned_neutral_hash":neutral_hash}
        for diagnostic in diagnostics:
            result=confined_warning(diagnostic,src,prefix_lines+1,prefix_lines+1+clean.count("\n"),{n+prefix_lines for n in clean_lines})
            if result:
                result["diagnostic_line"]-=prefix_lines
                return {"status":"corroborated","cleaned_neutral_hash":neutral_hash,"raw_warning_line":raw_line,
                        "cleaned_warning":result,"diagnostic_evidence":diagnostic_evidence(diagnostic,clean,result["diagnostic_line"],prefix_lines)}
    return {"status":"no_matching_definite_local_warning","cleaned_neutral_hash":neutral_hash}


def enrich(label,result):
    item=dict(label)
    confirmed=(result.get("status")=="corroborated" and label.get("fragment_targets_verified") and
               label.get("annotation_status")=="automatically_verified" and label.get("expected_router_cwe")=="CWE-476" and
               label.get("expected_decision")=="vulnerable")
    item.update(cleaned_fragment_targets_verified=confirmed, cleaned_neutral_hash=result.get("cleaned_neutral_hash"),
                cleaned_expected_router_cwe=label["expected_router_cwe"] if confirmed else None,
                cleaned_expected_decision=label["expected_decision"] if confirmed else None,
                cleaned_label_evidence=result)
    return item


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--nist-archive",type=Path,required=True)
    p.add_argument("--static-labels",type=Path,required=True)
    p.add_argument("--cleaned-dir",type=Path,required=True)
    p.add_argument("--output-dir",type=Path,required=True)
    p.add_argument("--dataset",type=Path,default=ROOT/"data/dataset.jsonl")
    p.add_argument("--metadata",type=Path,default=ROOT/"data/metadata_balanced.jsonl")
    p.add_argument("--gcc",default="gcc")
    p.add_argument("--workers",type=int,default=2)
    p.add_argument("--timeout",type=int,default=15)
    args=p.parse_args(argv)
    gcc=shutil.which(args.gcc)
    if not gcc or not(1<=args.workers<=8 and 1<=args.timeout<=120):
        p.error("Valid GCC/worker/timeout settings required, no targets promoted if unavailable")
    if digest_path(args.nist_archive)!=NIST_SHA256: p.error("official source checksum mismatch")
    paths=[args.cleaned_dir/(n+".jsonl") for n in ("train","validation","test","row_metadata")]
    outputs=[args.output_dir/n for n in ("labels.jsonl","cleaned_label_report.json")]
    if set(x.resolve() for x in outputs)&set(x.resolve() for x in [*paths,args.dataset,args.metadata,args.static_labels,args.nist_archive]):
        p.error("output cannot overlap inputs")
    cleaned_input_hashes={p.name:digest_path(p) for p in paths}
    static_input_hash=digest_path(args.static_labels)
    raw_rows,_=join_rows(read_jsonl(args.dataset),read_jsonl(args.metadata))
    def by_id(rows):
        values={r["id"]:r for r in rows}
        if len(values)!=len(rows): raise ValueError("duplicate ID")
        return values
    raw=by_id(raw_rows); labels=by_id([r for _,r in read_jsonl(args.static_labels)])
    meta=by_id([r for _,r in read_jsonl(paths[3])])
    entries=[]
    for name,path in zip(("train","validation","test"),paths):
        for _,r in read_jsonl(path):
            if meta[r["id"]].get("split")!=name: raise ValueError("split metadata mismatch")
            entries.append(r)
    cleaned=by_id(entries)
    if set(raw)!=set(labels) or set(raw)!=set(meta) or not set(cleaned)<=set(raw): p.error("inconsistent source/label/split IDs")
    if any(r.get("evidence",{}).get("archive_sha256")!=NIST_SHA256 or r.get("source_file")!=raw[doc]["source_file"] for doc,r in labels.items()):
        p.error("label provenance mismatch")
    with zipfile.ZipFile(args.nist_archive) as z:
        headers={PurePosixPath(n).name:z.read(n) for n in z.namelist() if n.startswith("C/testcasesupport/") and n.endswith(".h")}
    version=subprocess.run([gcc,"--version"],capture_output=True,check=True,text=True).stdout.splitlines()[0]
    todo=[doc for doc,label in labels.items() if doc in cleaned and label.get("fragment_targets_verified") and
          label.get("annotation_status")=="automatically_verified" and label.get("expected_router_cwe")=="CWE-476" and label.get("expected_decision")=="vulnerable"]
    def check(doc):
        outcome=recheck(raw[doc]["code"],cleaned[doc]["code"],meta[doc],labels[doc],gcc,headers,args.timeout)
        outcome["analyzer_version"]=version
        return doc,outcome
    with ThreadPoolExecutor(max_workers=args.workers) as pool: results=dict(pool.map(check,todo))
    if cleaned_input_hashes!={p.name:digest_path(p) for p in paths} or static_input_hash!=digest_path(args.static_labels):
        p.error("input changed while analysis was running; rerun with a consistent snapshot")
    out=[]
    for doc,label in sorted(labels.items()):
        fallback={"status":"raw_target_unverified" if doc in cleaned else "not_eligible_cleaned_representative",
                  "cleaned_neutral_hash":digest_bytes(cleaned[doc]["code"].encode()) if doc in cleaned else None}
        out.append(enrich(label,results.get(doc,fallback)))
    args.output_dir.mkdir(parents=True,exist_ok=True); write_jsonl(outputs[0],out)
    confirmed=[r for r in out if r["cleaned_fragment_targets_verified"]]
    report={"n_rows":len(out),"raw_targets_verified":sum(r.get("fragment_targets_verified",False) for r in out),
            "n_cleaned_representatives":len(cleaned),"n_cleaned_attempted":len(todo),"n_cleaned_confirmed":len(confirmed),
            "cleaned_status_counts":dict(collections.Counter(v["status"] for v in results.values())),
            "confirmed_source_split":dict(collections.Counter(meta[r["id"]]["split"] for r in confirmed)),
            "analyzer_version":version,"source_labels_sha256":static_input_hash,
            "labels_sha256":digest_path(outputs[0]),"cleaned_inputs_sha256":cleaned_input_hashes,
            "limitations":["All automatically corroborated targets are positive CWE-476, not expert or balanced gold.",
                           "Statement/path signatures are review evidence, not automatic qrels."]}
    outputs[1].write_text(json.dumps(report,ensure_ascii=False,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(report,ensure_ascii=False,sort_keys=True,indent=2)); return 0

if __name__=="__main__": raise SystemExit(main())
