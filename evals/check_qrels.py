"""Reconcile human qrels with a selected corpus snapshot or live index (read-only)."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0,str(ROOT))

from evals.juliet_audit import check_qrels,read_jsonl,write_json


def load_objects(path):
    return [obj for _,obj in read_jsonl(path)]


def validated_queries(queries,qrels):
    index={}
    for row in qrels:
        key=row.get("id")
        if not isinstance(key,str) or not key or key in index:
            raise ValueError(f"Missing/duplicate qrels ID {key!r}")
        for field in ("relevant_document_ids","relevant_function_ids"):
            value=row.get(field,[])
            if not isinstance(value,list) or any(not isinstance(x,str) or not x for x in value) or len(value)!=len(set(value)):
                raise ValueError(f"Invalid {field} for {key}")
        index[key]=row
    result=[]
    seen=set()
    for query in queries:
        key=query.get("id")
        if not isinstance(key,str) or not key or key in seen:
            raise ValueError(f"Missing/duplicate query ID {key!r}")
        seen.add(key)
        relevant=index.get(key,{})
        result.append(dict(id=key,query_source_function_id=query.get("query_source_function_id"),
                           relevant_document_ids=relevant.get("relevant_document_ids",[]),
                           relevant_function_ids=relevant.get("relevant_function_ids",[])))
    if set(index)-seen:
        raise ValueError("Qrels contain unknown query IDs")
    return result


def active_index_ids(collections):
    # Explicit read-only opt-in: scroll payload IDs; no vectors or writes.
    from csec.ingest.common import get_client
    client=get_client()
    rows=[]
    for collection in collections:
        offset=None
        while True:
            points,offset=client.scroll(collection_name=collection,limit=256,offset=offset,
                                        with_payload=["document_id","function_id"],with_vectors=False)
            for point in points:
                p=point.payload or {}
                if not p.get("document_id") or not p.get("function_id"):
                    raise ValueError(f"Missing stable IDs in {collection}; index is not ready")
                rows.append(dict(document_id=p["document_id"],function_id=p["function_id"]))
            if offset is None:
                break
    return rows


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--queries",required=True,type=Path)
    parser.add_argument("--qrels",required=True,type=Path)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--index-jsonl",type=Path)
    group.add_argument("--live-index",nargs="+",metavar="COLLECTION")
    parser.add_argument("--output",type=Path,default=ROOT/"evals/local_juliet/qrels_check.json")
    args=parser.parse_args()
    args.output.parent.mkdir(parents=True,exist_ok=True)
    if args.output.resolve() in {args.queries.resolve(),args.qrels.resolve(),
                                args.index_jsonl.resolve() if args.index_jsonl else None}:
        parser.error("output must not overwrite an input")
    try:
        queries=validated_queries(load_objects(args.queries),load_objects(args.qrels))
        rows=active_index_ids(args.live_index) if args.live_index else load_objects(args.index_jsonl)
        if any(not isinstance(row.get("document_id"),str) or not isinstance(row.get("function_id"),str)
               or not row["document_id"] or not row["function_id"] for row in rows):
            raise ValueError("Index manifest requires nonempty document_id and function_id fields")
        pairs={}
        for row in rows:
            if row["document_id"] in pairs and pairs[row["document_id"]]!=row["function_id"]:
                raise ValueError("Conflicting document/function ID mapping")
            pairs[row["document_id"]]=row["function_id"]
        report=check_qrels(queries,rows)
        report["index_verified"]=bool(args.live_index)
        report["index_mode"]="live_read_only" if args.live_index else "provided_snapshot_unverified"
        report["retrieval_metrics"]=None
        write_json(args.output,report)
        print(json.dumps({k:v for k,v in report.items() if k!="details"},indent=2))
        if report["n_with_missing_ids"]:
            raise SystemExit(2)
    except Exception as exc:
        write_json(args.output,dict(status="blocked",error=str(exc),retrieval_metrics=None))
        raise SystemExit(2)


if __name__=="__main__":
    main()
