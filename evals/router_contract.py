"""Offline v2 Router-contract metrics: family and Router target are distinct."""
from __future__ import annotations
from collections import Counter
import argparse
import json
from pathlib import Path
import re

SCHEMA_VERSION = "csec-eval-v2"
LABELS = ("CWE-23","CWE-78","CWE-134","CWE-190","CWE-476","unknown")
ERRORS = ("missing_response","invalid_response","parse_error","ambiguous_no_match")
STATES = ("valid","low_confidence",*ERRORS)


def normalize_label(value):
    if not isinstance(value,str):
        return None
    if value.strip().lower()=="unknown":
        return "unknown"
    m=re.fullmatch(r"(?:CWE-?)?(\d+)",value.strip(),re.I)
    label=f"CWE-{m.group(1)}" if m else None
    return label if label in LABELS else None


def target_status(case, accepted_statuses=("verified","synthetic_contract")):
    if case.get("annotation_status")=="needs_review":
        return None, case.get("annotation_reason") or "needs_review"
    if case.get("annotation_status") not in accepted_statuses:
        return None,"unverified_annotation"
    if (case.get("fragment_targets_verified") is False or
        (case.get("annotation_status")=="source_annotation_verified" and case.get("fragment_targets_verified") is not True) or
        (case.get("schema_version") and case.get("annotation_status") not in {"synthetic_contract"} and case.get("fragment_targets_verified") is not True)):
        return None,"unverified_fragment_target"
    value=case.get("expected_router_cwe")
    if value is None:
        return None,"missing_target"
    target=normalize_label(value)
    return (target,None) if target else (None,"invalid_target")


def response_status(response):
    if response is None:
        return "missing_response","missing_response"
    if not isinstance(response,dict):
        return "invalid_response","invalid_response"
    action=response.get("action")
    if action=="parse_error":
        return "parse_error","parse_error"
    value=response.get("primary_cwe")
    if value is None or ("raw_primary_cwe" in response and response["raw_primary_cwe"] is None):
        return "missing_response","missing_response"
    label=normalize_label(value)
    if label is None or ("raw_primary_cwe" in response and normalize_label(response["raw_primary_cwe"])!=label):
        return "invalid_response","invalid_response"
    if label=="unknown" and action=="no_match" and "raw_primary_cwe" not in response:
        return "ambiguous_no_match","ambiguous_no_match"
    if action not in {None,"no_match","single_match","multi_label","low_confidence"} or (action=="no_match" and label!="unknown"):
        return "invalid_response","invalid_response"
    return label,"low_confidence" if action=="low_confidence" else "valid"


def router_metrics(cases,predictions,accepted_statuses=("verified","synthetic_contract")):
    matrix={t:{p:0 for p in (*LABELS,*ERRORS)} for t in LABELS}
    excludes,states=Counter(),Counter()
    details=[]
    for case in cases:
        target,reason=target_status(case,accepted_statuses)
        pred,state=response_status(predictions.get(case["id"]))
        states[state]+=1
        details.append(dict(id=case["id"],target=target,prediction=pred,response_status=state,excluded_reason=reason))
        if target is None:
            excludes[reason]+=1
        else:
            matrix[target][pred]+=1
    n=sum(sum(row.values()) for row in matrix.values())
    tp=sum(matrix[x][x] for x in LABELS)
    by_label={}
    for label in LABELS:
        support=sum(matrix[label].values())
        predicted=sum(matrix[t][label] for t in LABELS)
        correct=matrix[label][label]
        p=correct/predicted if predicted else 0.
        r=correct/support if support else 0.
        by_label[label]=dict(support=support,predicted=predicted,precision=p,recall=r,f1=2*p*r/(p+r) if p+r else 0.)
    return dict(n_cases=len(cases), n_labeled=n,n_excluded=sum(excludes.values()),
                excluded_by_reason=dict(excludes),response_states_all_cases={s:states[s] for s in STATES},
                n_unscorable_responses_labeled=sum(matrix[t][p] for t in LABELS for p in ERRORS),
                n_parse_errors_labeled=sum(matrix[t]["parse_error"] for t in LABELS),
                router_accuracy=tp/n if n else None,macro_f1=sum(x["f1"] for x in by_label.values())/len(LABELS) if n else None,
                macro_f1_rule="fixed 6 labels; absent class F1=0; null if no labelled cases",
                unknown_precision=by_label["unknown"]["precision"] if n else None,
                unknown_recall=by_label["unknown"]["recall"] if n else None,confusion_matrix=matrix,by_label=by_label,details=details)


def smoke_contract_fixture(cases):
    fixture=[]
    for case in cases:
        family=normalize_label(case.get("expected_cwe"))
        decision=case.get("expected_decision")
        if family not in LABELS[:-1] or decision not in {"vulnerable","false_positive"}:
            raise ValueError(f"Unexpected smoke case: {case['id']}")
        fixture.append(dict(case,schema_version=SCHEMA_VERSION,annotation_status="synthetic_contract",
                            annotation_reason="Assumes original good/bad labels solely to test metric logic",
                            expected_router_cwe=family if decision=="vulnerable" else "unknown"))
    return fixture


def smoke_contract_report(cases):
    fixture=smoke_contract_fixture(cases)
    ideal={x["id"]:{"primary_cwe":x["expected_router_cwe"]} for x in fixture}
    family_only={x["id"]:{"primary_cwe":x["expected_cwe"]} for x in fixture}
    old=sum(normalize_label(x["expected_cwe"])==ideal[x["id"]]["primary_cwe"] for x in fixture)
    return dict(purpose="synthetic contract, not model run or verified labels",legacy_ideal_correct=old,n=len(fixture),
                new_ideal=router_metrics(fixture,ideal),new_family_only=router_metrics(fixture,family_only),
                retrieval_filter_modes={"oracle":"family gold metadata","none":"no filter","predicted":"unavailable: no saved real response"})


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases",type=Path,default=Path("evals/cases.jsonl"))
    parser.add_argument("--output-dir",type=Path,default=Path("evals/local_juliet"))
    args=parser.parse_args()
    cases=[json.loads(x) for x in args.cases.read_text(encoding="utf-8").splitlines() if x.strip()]
    args.output_dir.mkdir(parents=True,exist_ok=True)
    (args.output_dir/"smoke_contract.jsonl").write_text("".join(json.dumps(x,ensure_ascii=False)+"\n" for x in smoke_contract_fixture(cases)),encoding="utf-8")
    report=smoke_contract_report(cases)
    (args.output_dir/"router_contract_report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(f"Legacy ideal {report['legacy_ideal_correct']}/{report['n']}; new ideal {report['new_ideal']['router_accuracy']}; new family-only {report['new_family_only']['router_accuracy']}")


if __name__=="__main__":
    main()
