"""Run an independent CSEC evaluation against verified, model-specific indexes.

No production config, retrieval strategy, graph or threshold is modified.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from unittest.mock import patch

from csec.ingest.experiment_index import (
    add_index_arguments, plan_from_args, client_for, ExperimentEncoder,
    sync_index, make_search_functions, write_json, write_jsonl, jsonl,
)
from csec.decider import EXPLOIT_SCORE_THRESHOLD, FP_SCORE_THRESHOLD
from evals.eval_retrieval import evaluate as retrieval_evaluate, retrieval_channel
from evals.eval_graph import evaluate as graph_evaluate
from evals.router_contract import router_metrics
from evals.experiment_tracking import (
    VERIFIED, EVIDENCE_TRACKS, latency_metrics, sha256_file, experiment_record,
    log_mlflow, append_record,
)

def router_evaluate(cases, route):
    predictions, details, elapsed={},[],[]
    for case in cases:
        started=time.perf_counter()
        error=None
        try:
            response=route(case["code"])
            response=response.to_log_dict() if hasattr(response,"to_log_dict") else response
        except Exception as exc:
            response=None;error=f"{type(exc).__name__}: {exc}"
        latency=(time.perf_counter()-started)*1000
        predictions[case["id"]]=response
        elapsed.append(latency)
        details.append({"id":case["id"],"router_result":response,"error":error,"latency_ms":latency})
    metrics=router_metrics(cases,predictions,accepted_statuses=VERIFIED)
    metrics.pop("details")
    metrics["by_evidence"]={}
    for status in EVIDENCE_TRACKS:
        cohort=[c for c in cases if c.get("annotation_status")==status]
        if cohort:
            track=router_metrics(cohort,predictions,accepted_statuses={status} if status in VERIFIED|{"synthetic_contract"} else set())
            track.pop("details");metrics["by_evidence"][status]=track
    metrics.update(latency_metrics(elapsed))
    metrics["route_error_n"]=sum(d["error"] is not None for d in details)
    return metrics,details

def load_router_record(path, case_sha256):
    record=json.loads(Path(path).read_text(encoding="utf-8"))
    if record.get("params",{}).get("eval_cases_sha256")!=case_sha256:
        raise ValueError("Saved Router results do not match exact evaluation case bytes")
    if record.get("component") not in {"router","graph"}:
        raise ValueError("Expected Router/graph experiment record")
    result={}
    for item in record.get("details",[]):
        qid=item["id"]
        if qid in result:raise ValueError("duplicate saved Router case")
        result[qid]=item.get("router_result")
    return result, record.get("params",{}).get("router_revision")

def export_candidate_pools(directory,cases,details):
    """Reranker input contains only query and candidate code/IDs/order/scores.
    Gold qrels are separate, with unconfirmed/function-only targets excluded.
    Failed retrievals remain visible in the report, not a silently empty pool.
    """
    lookup={c["id"]:c for c in cases}
    counts={}
    for channel,decision in (("scanner","vulnerable"),("critic","false_positive")):
        pools,qrels=[],[]
        failures=0;function_only=0
        for row in details:
            case=lookup[row["id"]]
            if row.get(f"{channel}_error"):
                failures+=1
                continue
            pools.append({"query_id":row["id"],"query":case["code"],"candidates":row[f"{channel}_candidates"]})
            if case.get("qrels_status") in VERIFIED and retrieval_channel(case)==channel:
                docs=case.get("relevant_document_ids") or []
                if docs:qrels.append({"query_id":row["id"],"relevant_document_ids":docs})
                elif case.get("relevant_function_ids"):function_only+=1
        write_jsonl(directory/f"{channel}_queries.jsonl",pools)
        write_jsonl(directory/f"{channel}_qrels.jsonl",qrels)
        counts[channel]={"n_queries":len(pools),"n_document_qrels":len(qrels),
                         "failed_retrievals_not_rerankable":failures,"function_only_qrels":function_only}
    return counts

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    add_index_arguments(parser)
    parser.add_argument("--eval-cases",type=Path,required=True,help="One of the audited --cases files")
    parser.add_argument("--component",choices=("retrieval","router","graph"),required=True)
    parser.add_argument("--filter-mode",choices=("none","oracle","predicted"),default="none")
    parser.add_argument("--saved-router",type=Path)
    parser.add_argument("--router-revision",help="Declared Ollama content digest; if absent recorded as unverified")
    parser.add_argument("--synthesizer-revision",help="Declared Ollama content digest; if absent recorded as unverified")
    parser.add_argument("--cutoffs",default="1,3,5")
    parser.add_argument("--pool-size",type=int,default=5,help="Raw chunk limit, not a guarantee of N unique documents")
    parser.add_argument("--allow-test",action="store_true",help="Explicit one-time final test run; not for tuning")
    parser.add_argument("--run-dir",type=Path,required=True,help="New output directory; previous runs never overwritten")
    parser.add_argument("--no-mlflow",action="store_true")
    parser.add_argument("--tracking-uri",help="Default local repository mlruns file store")
    args=parser.parse_args()
    if args.eval_cases.resolve() not in {p.resolve() for p in args.cases}:
        parser.error("--eval-cases must be one of --cases")
    cases=jsonl(args.eval_cases)
    if not cases:parser.error("Empty evaluation set")
    if ("test" in args.eval_cases.stem.lower() or any(c.get("split")=="test" for c in cases)) and not args.allow_test:
        parser.error("Use validation for experiments. --allow-test is required to run held-out test.")
    dataset_manifest=json.loads(args.dataset_manifest.read_text(encoding="utf-8"))
    # Manifest supplied by dataset build; hash the actual corpus, selected
    # cases, all held-out sets and manifest independently in the record.
    if not isinstance(dataset_manifest,dict):
        parser.error("Invalid dataset manifest")
    dataset_version=dataset_manifest.get("schema_version") or dataset_manifest.get("version") or "unspecified"
    plan=plan_from_args(args)
    cutoffs=tuple(sorted({int(k) for k in args.cutoffs.split(",")}))
    if not cutoffs or cutoffs[0]<1 or args.pool_size<max(cutoffs):
        parser.error("Positive cutoffs and pool-size >= maximum cutoff required")
    if args.component!="retrieval" and args.filter_mode!="none":
        parser.error("--filter-mode applies to retrieval only; graph uses authentic Router filter")
    if args.component=="retrieval" and args.filter_mode=="predicted" and args.saved_router is None:
        parser.error("--saved-router record required for predicted mode")
    if args.component=="retrieval" and args.filter_mode!="predicted" and args.saved_router is not None:
        parser.error("--saved-router only for predicted mode")
    args.run_dir.mkdir(parents=True,exist_ok=False)
    params={
        "dataset_version":dataset_version,"dataset_manifest_sha256":sha256_file(args.dataset_manifest),
        "eval_cases_sha256":sha256_file(args.eval_cases),"model_id":plan.manifest["model_id"],
        "model_revision":plan.manifest["model_revision"],"embedding_recipe":plan.manifest["embedding_recipe"],
        "vector_size":plan.manifest["vector_size"],"index_id":plan.manifest["index_id"],
        "collections":plan.manifest["collections"],"corpus_sha256":plan.manifest["corpus_sha256"],
        "audited_case_files":plan.manifest["cases"],"chunking":plan.manifest["chunking"],
        "chunker_version":plan.manifest["chunker_version"],"near_threshold":args.near_threshold,
        "encoder_runtime":plan.manifest["encoder_runtime"],
        "embedding_device":args.device,"embedding_batch_size":args.batch_size,
        "trust_model_code":args.trust_model_code,
        "cutoffs":list(cutoffs),"pool_size_chunks":args.pool_size,
        "filter_mode":args.filter_mode if args.component=="retrieval" else ("predicted" if args.component=="graph" else None),
        "fp_score_threshold":FP_SCORE_THRESHOLD,"exploit_score_threshold":EXPLOIT_SCORE_THRESHOLD,
        "saved_router_sha256":sha256_file(args.saved_router) if args.saved_router else None,
        "router_revision":args.router_revision or "unverified",
        "synthesizer_revision":args.synthesizer_revision or "unverified",
        "revision_note":"Embedding revision pinned; Ollama digest is caller-declared, not independently verified",
        "n_cases":len(cases),"test_explicitly_enabled":args.allow_test,"retrieval_strategy":"existing dual dense cosine",
    }
    details=[]
    status="failed"
    metrics={}
    index_report=plan.manifest
    artifacts={}
    started=time.perf_counter()
    try:
        if args.component!="router":
            client=client_for(args.host,args.port)
            index_report=sync_index(plan,client,check_only=True)
            encoder=ExperimentEncoder(args.profile,args.revision,args.device,args.allow_download,args.batch_size,args.trust_model_code)
            # Load/probe before timing queries; separate warmup.
            warmup=time.perf_counter();encoder.encode(["neutral dimension probe"],query=True)
            params["embedding_load_warmup_ms"]=(time.perf_counter()-warmup)*1000
            params["embedding_resolved_revision"]=getattr(encoder,"resolved_revision",None) or "unverified"
            funcs=make_search_functions(plan,client,encoder)
        if args.component=="retrieval":
            saved={}
            if args.saved_router:
                saved,revision=load_router_record(args.saved_router,params["eval_cases_sha256"])
                params["router_revision"]=revision or "unverified"
            outcome=retrieval_evaluate(cases,cutoffs,filter_mode=args.filter_mode,
                                       saved_router=saved,search_functions=funcs,pool_size=args.pool_size)
            metrics,details,status=outcome["metrics"],outcome["details"],outcome["status"]
            if status=="unavailable":
                metrics["missing_or_invalid_router_n"]=len(outcome.get("missing_or_invalid_router_ids",[]))
                write_json(args.run_dir/"unavailable.json",outcome)
            else:
                metrics["rerank_export"]=export_candidate_pools(args.run_dir,cases,details)
        elif args.component=="router":
            from csec.router import route,ROUTER_MODEL
            params["router_model"]=ROUTER_MODEL
            metrics,details=router_evaluate(cases,route)
            status="completed_with_errors" if metrics["route_error_n"] else "completed"
        else:
            from csec import graph
            from csec.router import ROUTER_MODEL
            from csec.synthesizer import SYNTHESIZER_MODEL
            params.update(router_model=ROUTER_MODEL,synthesizer_model=SYNTHESIZER_MODEL,
                          pool_size_chunks=3,cutoffs=None)
            # Only this one-shot evaluation process is patched. The original
            # graph, routing, retrieval limits, Decider and Synthesizer remain
            # unchanged; both parallel search nodes use the verified index.
            with patch.object(graph,"search_exploits",funcs[0]), patch.object(graph,"search_false_positives",funcs[1]):
                outcome=graph_evaluate(cases,analyze=graph.analyze_code)
            metrics={"overall":outcome["overall"],"by_cwe":outcome["by_cwe"]}
            details=outcome["details"]
            status="completed_with_errors" if any(d.get("error") for d in details) else "completed"
        # Recheck the exact index after live inference; concurrent mutation
        # must not turn a completed run into an unsupported comparison.
        if args.component!="router":
            sync_index(plan,client,check_only=True)
    except Exception as exc:
        status="failed"
        metrics["run_failure"]=f"{type(exc).__name__}: {exc}"
    metrics["elapsed_ms"]=(time.perf_counter()-started)*1000
    metrics["status"]=status
    write_json(args.run_dir/"index_verification.json",index_report)
    write_jsonl(args.run_dir/"query_details.jsonl",details)
    for artifact in args.run_dir.iterdir():
        if artifact.is_file():artifacts[artifact.name]=str(artifact)
    record=experiment_record(args.component,f"{args.component}-{args.profile}-{args.filter_mode}",
                             params,metrics,details,artifacts=artifacts)
    if args.no_mlflow:
        record["tracking_status"]="explicitly_disabled"
    else:
        try:
            record["mlflow_run_id"]=log_mlflow(record,tracking_uri=args.tracking_uri)
            record["tracking_status"]="logged"
        except Exception as exc:
            record["tracking_status"]="failed"
            record["tracking_error"]=f"{type(exc).__name__}: {exc}"
    write_json(args.run_dir/"experiment_record.json",record)
    print(json.dumps({"status":status,"tracking":record["tracking_status"],
                      "run_dir":str(args.run_dir),"metrics":metrics},ensure_ascii=False,indent=2))
    return int(status!="completed" or record["tracking_status"]=="failed")

if __name__=="__main__":
    raise SystemExit(main())
