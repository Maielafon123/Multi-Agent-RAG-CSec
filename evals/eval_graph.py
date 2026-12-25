"""Graph eval v2: separate family, Router target and decision target."""
from __future__ import annotations
import argparse
import json
import os
import sys
import time
from collections import defaultdict
from pathlib import Path

os.environ.setdefault("MLFLOW_ALLOW_FILE_STORE","true")
ROOT=Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0,str(ROOT))

from evals.router_contract import SCHEMA_VERSION,router_metrics
from evals.experiment_tracking import VERIFIED, EVIDENCE_TRACKS, verified_fragment, decision_metrics, latency_metrics
CASES_PATH=ROOT/"evals/cases.jsonl"
RESULTS_PATH=ROOT/"evals/results.jsonl"


def load_cases(path=CASES_PATH):
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def evaluate(cases,analyze=None):
    if analyze is None:
        from csec.graph import analyze_code
        analyze=analyze_code
    predictions,decisions,latencies,errors={},{},{},{}
    groups=defaultdict(list)
    for i,case in enumerate(cases,1):
        case_id=case["id"]
        if case_id in predictions:
            raise ValueError(f"Duplicate case {case_id}")
        start=time.perf_counter()
        try:
            final=analyze(case["code"])
            predictions[case_id]=final.get("router_result")
            decisions[case_id]=final.get("verdict")
            errors[case_id]=None
        except Exception as exc:
            errors[case_id]=f"{type(exc).__name__}: {exc}"
            predictions[case_id]=None
            decisions[case_id]="error"
        latencies[case_id]=time.perf_counter()-start
        groups[case.get("expected_cwe") or "missing_family"].append(case)
        print(f"[{i}/{len(cases)}] {case_id}: {decisions[case_id]}")

    def summarize(items):
        m=router_metrics(items,predictions,accepted_statuses=VERIFIED)
        details=m.pop("details")
        legacy=[x for x in items if x.get("expected_decision") in {"vulnerable","false_positive"}]
        valid=[x for x in legacy if verified_fragment(x)]
        resolved=[x for x in valid if decisions[x["id"]] in {"vulnerable","false_positive"}]
        def acc(xs):
            return sum(decisions[x["id"]]==x["expected_decision"] for x in xs)/len(xs) if xs else None
        m.update(router_n=m["n_labeled"],decision_n=len(valid),decision_accuracy=acc(valid),
                 resolved_n=len(resolved),resolved_accuracy=acc(resolved),
                 legacy_decision_n=len(legacy),legacy_decision_diagnostic=acc(legacy),
                 inconclusive_rate=sum(decisions[x["id"]]=="inconclusive" for x in items)/len(items) if items else None,
                 avg_total_latency_sec=sum(latencies[x["id"]] for x in items)/len(items) if items else None)
        m.update(latency_metrics([latencies[x["id"]]*1000 for x in items]))
        m["graph_error_rate"]=sum(errors[x["id"]] is not None for x in items)/len(items) if items else None
        m["decision_by_evidence"]=decision_metrics(items,decisions)
        m["router_by_evidence"]={}
        for track in EVIDENCE_TRACKS:
            cohort=[x for x in items if x.get("annotation_status")==track]
            if cohort:
                tm=router_metrics(cohort,predictions,accepted_statuses={track} if track in VERIFIED|{"synthetic_contract"} else set())
                tm.pop("details")
                m["router_by_evidence"][track]=tm
        return m,details

    overall,details=summarize(cases)
    return dict(component="graph_e2e_v2",schema_version=SCHEMA_VERSION,overall=overall,
                by_cwe={k:summarize(v)[0] for k,v in sorted(groups.items())},
                details=[dict(d,router_result=predictions[d["id"]],verdict=decisions[d["id"]],error=errors[d["id"]],latency_ms=latencies[d["id"]]*1000) for d in details])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cases",type=Path,default=CASES_PATH)
    p.add_argument("--results",type=Path,default=RESULTS_PATH)
    p.add_argument("--no-mlflow",action="store_true")
    args=p.parse_args()
    metrics=evaluate(load_cases(args.cases))
    print(json.dumps({k:v for k,v in metrics.items() if k!="details"},ensure_ascii=False,indent=2))
    args.results.parent.mkdir(parents=True,exist_ok=True)
    with args.results.open("a",encoding="utf-8") as f:
        f.write(json.dumps(metrics,ensure_ascii=False)+"\n")
    if args.no_mlflow:
        return
    try:
        import mlflow
        mlflow.set_experiment("csec-rag-mvp")
        with mlflow.start_run(run_name="graph-e2e-v2"):
            for key,val in metrics["overall"].items():
                if isinstance(val,(int,float)):
                    mlflow.log_metric(key,val)
            for cwe,ms in metrics["by_cwe"].items():
                for key,val in ms.items():
                    if isinstance(val,(int,float)):
                        mlflow.log_metric(f"{cwe}_{key}",val)
            mlflow.log_param("component",metrics["component"])
    except Exception as exc:
        print(f"MLflow logging unavailable: {exc}")


if __name__=="__main__":
    main()
