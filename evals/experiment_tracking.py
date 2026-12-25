"""Common reproducible experiment records and explicit MLflow tracking."""
from __future__ import annotations
import hashlib
import json
import math
import os
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
VERIFIED={"verified","auto_verified","automatically_verified","source_annotation_verified"}
DECISIONS={"vulnerable","false_positive"}
EVIDENCE_TRACKS=("verified","source_annotation_verified","auto_verified","automatically_verified","synthetic_contract","legacy")

def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def percentile(values,p):
    if not values:return None
    values=sorted(values)
    i=(len(values)-1)*p/100
    j=int(i); k=min(j+1,len(values)-1)
    return values[j]+(values[k]-values[j])*(i-j)

def latency_metrics(values):
    return {"latency_n":len(values),"latency_p50_ms":percentile(values,50),
            "latency_p95_ms":percentile(values,95),
            "latency_mean_ms":sum(values)/len(values) if values else None}

def evidence(case):
    return case.get("annotation_status") or "legacy"

def verified_fragment(case):
    status=case.get("annotation_status")
    if status not in VERIFIED or case.get("fragment_targets_verified") is False:
        return False
    if case.get("schema_version") and case.get("fragment_targets_verified") is not True:
        return False
    # Source-only annotation does not establish standalone-fragment truth.
    return status!="source_annotation_verified" or case.get("fragment_targets_verified") is True

def decision_metrics(cases,predictions):
    """Keep unknown labels, each evidence tier, errors and abstentions visible."""
    summary={}
    for track in EVIDENCE_TRACKS:
        rows=[c for c in cases if evidence(c)==track and c.get("expected_decision") in DECISIONS
              and (verified_fragment(c) if track in VERIFIED else True)]
        if not rows:continue
        n=len(rows)
        resolved=[c for c in rows if predictions.get(c["id"]) in DECISIONS]
        correct=sum(predictions.get(c["id"])==c["expected_decision"] for c in rows)
        states=Counter(predictions.get(c["id"]) or "missing" for c in rows)
        summary[track]={"n":n,"accuracy":correct/n,"resolved_n":len(resolved),
                        "resolved_accuracy":correct/len(resolved) if resolved else None,
                        "inconclusive_rate":states["inconclusive"]/n,
                        "error_or_missing_rate":sum(count for state,count in states.items()
                            if state not in DECISIONS|{"inconclusive"})/n,"states":dict(states)}
    return summary

def git_commit():
    try:return subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True,stderr=subprocess.DEVNULL).strip()
    except Exception:return "unknown"

def experiment_record(component, name, params, metrics, details, *, artifacts=None):
    return {"timestamp":datetime.now(timezone.utc).isoformat(),"git_commit":git_commit(),
            "component":component,"run_name":name,"params":params,"metrics":metrics,
            "details":details,"artifacts":artifacts or {}}

def flatten_numeric(obj,prefix=""):
    for key,value in obj.items():
        name=f"{prefix}.{key}" if prefix else str(key)
        if isinstance(value,dict):
            yield from flatten_numeric(value,name)
        elif isinstance(value,(int,float)) and not isinstance(value,bool) and math.isfinite(value):
            yield name,float(value)

def append_record(path,record):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("a",encoding="utf-8") as file:
        file.write(json.dumps(record,ensure_ascii=False,allow_nan=False)+"\n")

def log_mlflow(record, *, tracking_uri=None, experiment="csec-rag-experiments", module=None):
    """Return run ID and never fake tracking success."""
    os.environ.setdefault("MLFLOW_ALLOW_FILE_STORE","true")
    if module is None:
        import mlflow as module
    module.set_tracking_uri(tracking_uri or (ROOT/"mlruns").resolve().as_uri())
    module.set_experiment(experiment)
    with module.start_run(run_name=record["run_name"]) as run:
        for key,value in record["params"].items():
            if value is not None:
                rendered=str(value) if not isinstance(value,(dict,list)) else json.dumps(value,ensure_ascii=False,sort_keys=True)
                module.log_param(key,rendered[:500])
        module.log_param("git_commit",record["git_commit"])
        for key,value in flatten_numeric(record["metrics"]):
            module.log_metric(key,value)
        module.log_dict(record,"eval_record.json")
        module.log_dict({"details":record["details"]},"query_details.json")
        for path in record.get("artifacts",{}).values():
            module.log_artifact(str(path))
        return run.info.run_id
