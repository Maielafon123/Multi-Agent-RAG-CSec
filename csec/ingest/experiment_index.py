"""Non-destructive, versioned ingestion for independent CSEC experiments.

Legacy collections/configuration remain untouched. Only explicitly named corpus
and case files are read; query text is never embedded by ingestion.
"""
from __future__ import annotations

import argparse
import hashlib
from importlib.metadata import version,PackageNotFoundError
import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

SCHEMA = "csec-experiment-index-v1"
PROFILES = {
    "bge": ("BAAI/bge-small-en-v1.5", 384, "sentence-transformer/passage-query-prefix"),
    "coderank": ("nomic-ai/CodeRankEmbed", 768, "transformer/CLS/no-prefix"),
}
KINDS = ("bad", "good")
CWE = {"CWE23", "CWE78", "CWE134", "CWE190", "CWE476"}
# Match the existing csec.config splitters, not a new chunking strategy.
SPLITTERS = {
    "bad": {"chunk_size": 512, "chunk_overlap": 128, "separators": ["\n\n","\n",";","{","}"," "]},
    "good": {"chunk_size": 1024, "chunk_overlap": 256, "separators": ["\n\n","\n","class ","void ","int ","char "," "]},
}
REQUIRED = ("document_id", "function_id", "project_id", "group_id",
            "source_dataset", "source_file", "kind", "code", "cwe", "split", "annotation_status")

def jsonl(path):
    with Path(path).open(encoding="utf-8-sig") as file:
        rows = [json.loads(line) for line in file if line.strip()]
    if any(not isinstance(x, dict) for x in rows):
        raise ValueError(f"{path}: JSONL objects required")
    return rows

def file_hash(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def canonical_hash(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()).hexdigest()

def write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False)+"\n", encoding="utf-8")

def write_jsonl(path, rows):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row, ensure_ascii=False, allow_nan=False)+"\n" for row in rows), encoding="utf-8")

def require_text(row, field):
    if not isinstance(row.get(field), str) or not row[field].strip():
        raise ValueError(f"Missing/non-string {field}")
    return row[field]

def normalize_cwe(value):
    match = re.fullmatch(r"CWE-?(\d+)", str(value).strip(), re.I)
    label = "CWE"+match.group(1) if match else None
    if label not in CWE:
        raise ValueError(f"Invalid/out-of-scope CWE: {value!r}")
    return label

def chunk_id(document_id, ordinal, text):
    # Same stable_id contract as csec.ingest.common.
    raw = "\x1f".join(str(x or "") for x in (document_id, ordinal, text))
    return "chunk_"+hashlib.sha256(raw.encode()).hexdigest()[:24]

def point_id(chunk):
    return str(uuid5(NAMESPACE_URL, chunk["chunk_id"]))

def _code_hash(code):
    return hashlib.sha256(" ".join(code.split()).encode()).hexdigest()

def check_query_overlap(corpus, cases, threshold=.80):
    """Fail closed on identity and exact/near overlaps; not semantic proof.

    The token-shingle comparison mirrors the audit's documented 5-token
    Jaccard diagnostic. Cardinality bounds do not discard possible matches.
    """
    from evals.check_leakage import token_shingles
    if not 0 < threshold <= 1:
        raise ValueError("near threshold must be in (0,1]")
    id_fields = ("document_id","function_id","project_id","group_id","source_file")
    corpus_ids = {f: {x.get(f) for x in corpus if x.get(f)} for f in id_fields}
    code_hashes = {_code_hash(row["code"]) for row in corpus}
    sets = [token_shingles(row["code"]) for row in corpus]
    unresolved, matches = [], []
    for case in cases:
        query_id = require_text(case,"id")
        query_code = require_text(case,"code")
        src = {
            "document_id": case.get("query_source_document_id") or case.get("document_id"),
            "function_id": case.get("query_source_function_id") or case.get("function_id"),
            "project_id": case.get("project_id"),
            "group_id": case.get("group_id"),
            "source_file": case.get("source_file"),
        }
        missing = [k for k,v in src.items() if not isinstance(v,str) or not v.strip()]
        if missing:
            unresolved.append({"id": query_id, "missing": missing})
        issues = [f for f,v in src.items() if isinstance(v,str) and v and v in corpus_ids[f]]
        if _code_hash(query_code) in code_hashes:
            issues.append("exact")
        q = token_shingles(query_code)
        candidate = None
        for other in sets:
            m,n = len(q), len(other)
            if max(m,n) and min(m,n)/max(m,n) < threshold:
                continue
            inter = len(q & other)
            union = len(q)+len(other)-inter
            sim = inter/union if union else 1.
            if sim >= threshold:
                candidate = sim
                break
        if candidate is not None:
            issues.append("near")
        if issues:
            matches.append({"id": query_id, "reasons": issues})
    return {"n_queries":len(cases), "threshold":threshold, "identity_unknown":unresolved,
            "overlaps":matches, "pass": bool(cases) and not unresolved and not matches,
            "scope":"observed exact/identity/5-token Jaccard, not semantic proof"}

@dataclass
class IndexPlan:
    manifest: dict
    chunks: dict
    cases: list

def build_plan(corpus_path, case_paths, profile, revision, *, splitters=None,
               chunker_version=None, near_threshold=.80, encoder_runtime=None):
    if profile not in PROFILES:
        raise ValueError("unknown profile")
    if not re.fullmatch(r"[a-fA-F0-9]{40}", revision or ""):
        raise ValueError("immutable 40-character HF commit SHA required")
    revision = revision.lower()
    model, dim, recipe = PROFILES[profile]
    rows = jsonl(corpus_path)
    if not rows:
        raise ValueError("Empty corpus")
    ids = set()
    for row in rows:
        for field in REQUIRED: require_text(row,field)
        if row["annotation_status"] not in {"verified","auto_verified","automatically_verified","source_annotation_verified"}:
            raise ValueError("Unverified corpus labels are not accepted by the independent experiment index")
        if row["kind"] not in KINDS or row["split"] not in ("train","corpus","retrieval_corpus"):
            raise ValueError("Only train/corpus rows may be indexed")
        if row["document_id"] in ids:
            raise ValueError("duplicate document_id")
        ids.add(row["document_id"])
        row["cwe"] = normalize_cwe(row["cwe"])
    rows.sort(key=lambda r:r["document_id"])
    paths = [Path(p) for p in case_paths]
    if not paths:
        raise ValueError("Pass all independent eval case files, including test, for leakage checks")
    cases = [row for p in paths for row in jsonl(p)]
    if len({require_text(row,"id") for row in cases}) != len(cases):
        raise ValueError("duplicate query IDs")
    corpus_check = check_query_overlap(rows,cases,near_threshold)
    if not corpus_check["pass"]:
        raise ValueError("Corpus leakage/unknown lineage: "+json.dumps(corpus_check,ensure_ascii=False))
    if splitters is None:
        from langchain_text_splitters import RecursiveCharacterTextSplitter
        splitters = {k:RecursiveCharacterTextSplitter(**cfg) for k,cfg in SPLITTERS.items()}
        chunker_version = version("langchain-text-splitters")
    if not chunker_version:
        raise ValueError("chunker version must be explicit")
    provenance = {
        "schema":SCHEMA,"profile":profile,"model_id":model,"model_revision":revision,
        "embedding_recipe":recipe,"vector_size":dim,"distance":"Cosine",
        "corpus_sha256":file_hash(corpus_path),"canonical_corpus_sha256":canonical_hash(rows),
        "chunking":SPLITTERS,"chunker_version":chunker_version,"encoder_runtime":encoder_runtime or {"status":"fixture/unspecified"},
    }
    index_id = canonical_hash(provenance)
    collections = {k:f"csec_eval_{profile}_{index_id[:24]}_{k}" for k in KINDS}
    chunks = {k:[] for k in KINDS}
    for row in rows:
        pieces = splitters[row["kind"]].split_text(row["code"])
        if not pieces:
            raise ValueError(f"No chunks: {row['document_id']}")
        for i,piece in enumerate(pieces):
            if not isinstance(piece,str) or not piece.strip():
                raise ValueError("Empty chunk")
            payload = {key:row[key] for key in REQUIRED if key!="code"}
            payload.update(code=piece,chunk_index=i,chunk_id=chunk_id(row["document_id"],i,piece),
                           index_id=index_id,embedding_model=model,embedding_revision=revision,
                           corpus_sha256=provenance["corpus_sha256"])
            # Source identity metadata is not embedded or added to model text.
            for field in ("filename","function_name","label","source","corpus_status","source_annotation_decision"):
                if isinstance(row.get(field),str):
                    payload[field]=row[field]
            chunks[row["kind"]].append(payload)
    if any(not chunks[k] for k in KINDS):
        raise ValueError("Need both classes in retrieval corpus")
    chunk_check = check_query_overlap([x for k in KINDS for x in chunks[k]],cases,near_threshold)
    if not chunk_check["pass"]:
        raise ValueError("Indexed chunk leakage/unknown lineage: "+json.dumps(chunk_check,ensure_ascii=False))
    expected = {k:len(chunks[k]) for k in KINDS}
    for k in KINDS:
        if len({point_id(x) for x in chunks[k]})!=expected[k]:
            raise ValueError("Nonunique chunk IDs")
    doc_by_kind = {k:{x["document_id"] for x in chunks[k]} for k in KINDS}
    fn_by_kind = {k:{x["function_id"] for x in chunks[k]} for k in KINDS}
    qrels_missing = []
    for case in cases:
        kind = {"scanner":"bad","critic":"good"}.get(case.get("qrels_channel")) or {"vulnerable":"bad","false_positive":"good"}.get(case.get("expected_decision"))
        if case.get("qrels_status") not in {"verified","auto_verified","automatically_verified","source_annotation_verified"} or kind is None:
            continue
        missing_doc = set(case.get("relevant_document_ids") or []) - doc_by_kind[kind]
        missing_fn = set(case.get("relevant_function_ids") or []) - fn_by_kind[kind]
        if missing_doc or missing_fn:
            qrels_missing.append({"id":case["id"],"missing_document_ids":sorted(missing_doc),
                                  "missing_function_ids":sorted(missing_fn)})
    if qrels_missing:
        raise ValueError("Verified qrels absent from intended collection: "+json.dumps(qrels_missing))
    manifest = dict(provenance,index_id=index_id,collections=collections,
                    cases=[{"path":str(p),"sha256":file_hash(p)} for p in paths],
                    corpus_path=str(corpus_path),document_counts=dict(Counter(r["kind"] for r in rows)),
                    expected_points=expected,corpus_leakage=corpus_check,chunk_leakage=chunk_check,
                    qrels_missing=qrels_missing,live_index_verified=False)
    return IndexPlan(manifest,chunks,cases)

class ExperimentEncoder:
    """The two existing repository recipes, with pinned revisions.
    Nothing is downloaded unless --allow-download is explicit.
    """
    def __init__(self,profile,revision,device="cpu",allow_download=False,batch_size=32,trust_model_code=False):
        self.profile,self.revision = profile,revision
        self.model_id,self.dimension,_ = PROFILES[profile]
        self.device,self.allow_download,self.batch_size = device,allow_download,batch_size
        self.model=None
        self.resolved_revision=None
        self.trust_model_code=trust_model_code
        if trust_model_code and profile!="coderank":
            raise ValueError("Remote model code opt-in applies only to CodeRankEmbed")

    def load(self):
        if self.model is not None:
            return
        from sentence_transformers import SentenceTransformer
        # Both published repositories have SentenceTransformer modules.
        # CodeRankEmbed's pinned modules.json + 1_Pooling/config.json specify
        # CLS-only pooling, matching PR #11's manually assembled encoder.
        # Its official card uses trust_remote_code=True; this is intentionally
        # an explicit user opt-in rather than a silent execution permission.
        self.model=SentenceTransformer(self.model_id,revision=self.revision,device=self.device,
                                      local_files_only=not self.allow_download,
                                      trust_remote_code=self.trust_model_code)
        if self.profile=="coderank":
            pooling=next((m for m in self.model.modules() if type(m).__name__=="Pooling"),None)
            if (pooling is None or not getattr(pooling,"pooling_mode_cls_token",False) or
                any(getattr(pooling,key,False) for key in ("pooling_mode_mean_tokens","pooling_mode_max_tokens",
                     "pooling_mode_mean_sqrt_len_tokens","pooling_mode_weightedmean_tokens","pooling_mode_lasttoken"))):
                raise ValueError("CodeRankEmbed's loaded pooling differs from PR #11 CLS-only recipe")
        dimension_fn=getattr(self.model,"get_sentence_embedding_dimension",None) or getattr(self.model,"get_embedding_dimension",None)
        if dimension_fn is None or dimension_fn()!=self.dimension:
            raise ValueError("Model's reported vector dimension disagrees with profile")
        # Transformers usually exposes the resolved immutable commit. If not,
        # record unknown rather than inventing a separately verified revision.
        transformer=next((m for m in self.model.modules() if hasattr(m,"auto_model")),None)
        config=getattr(getattr(transformer,"auto_model",None),"config",None)
        self.resolved_revision=getattr(config,"_commit_hash",None)
        if self.resolved_revision and self.resolved_revision.lower()!=self.revision.lower():
            raise ValueError("Loaded embedding model revision differs from pinned revision")

    def encode(self,texts,*,query=False):
        self.load()
        if self.profile=="bge":
            prefix="query: " if query else "passage: "
            texts=[prefix+t for t in texts]
        arr=self.model.encode(texts,normalize_embeddings=True,batch_size=self.batch_size,
                              show_progress_bar=False,prompt="")
        return [v.tolist() for v in arr]

def validate_vectors(vectors,n,dim):
    if len(vectors)!=n:
        raise ValueError("Embedding count mismatch")
    for v in vectors:
        if len(v)!=dim or any(not isinstance(x,(int,float)) or not math.isfinite(x) for x in v):
            raise ValueError(f"Expected finite vector size {dim}")
        if not any(x!=0 for x in v):
            raise ValueError("Non-informative zero vector")

def _validate_collection(client,name,dim):
    from qdrant_client.http import models
    config=client.get_collection(name).config.params.vectors
    if isinstance(config,dict) or config.size!=dim or config.distance!=models.Distance.COSINE:
        raise ValueError(f"Collection {name} has incompatible vector configuration")

def _scan(client,name,expected,dim):
    """Compare every actual payload, point ID and finite vector to the plan."""
    _validate_collection(client,name,dim)
    seen=set()
    offset=None
    while True:
        page,next_offset=client.scroll(collection_name=name,limit=128,offset=offset,
                                       with_payload=True,with_vectors=True)
        for record in page:
            rid=str(record.id)
            if rid in seen or rid not in expected:
                raise ValueError(f"Unexpected/repeated point in {name}: {rid}")
            if (record.payload or {})!=expected[rid]:
                raise ValueError(f"Mismatched actual payload {rid} in {name}")
            if isinstance(record.vector,dict) or record.vector is None:
                raise ValueError(f"Unsupported/missing vector {rid}")
            validate_vectors([record.vector],1,dim)
            seen.add(rid)
        if next_offset is None:
            break
        if next_offset==offset:
            raise ValueError("Nonadvancing Qdrant scroll")
        offset=next_offset
    return set(expected)-seen

def sync_index(plan,client,encoder=None,*,check_only=False,batch_size=64):
    """Refuse foreign/incompatible points; never delete/recreate a collection.

    Exact missing points can be added (including after a failed partial ingest).
    A check-only pass scans actual points with payloads and vectors.
    """
    from qdrant_client.http import models
    if batch_size<1:
        raise ValueError("batch_size must be positive")
    dim=plan.manifest["vector_size"]
    names=plan.manifest["collections"]
    expected={k:{point_id(x):x for x in plan.chunks[k]} for k in KINDS}
    present={c.name for c in client.get_collections().collections}
    missing={}
    # Preflight both collections before writing into any.
    for k,name in names.items():
        missing[k]=_scan(client,name,expected[k],dim) if name in present else set(expected[k])
        if check_only and (name not in present or missing[k]):
            raise ValueError(f"Incomplete or missing collection: {name}")
    if not check_only and any(missing.values()):
        if encoder is None:
            raise ValueError("Encoder required to fill missing points")
        validate_vectors(encoder.encode(["neutral dimension probe"]),1,dim)
        for k,name in names.items():
            if name not in present:
                client.create_collection(collection_name=name,vectors_config=models.VectorParams(size=dim,distance=models.Distance.COSINE))
                for field in ("cwe","document_id","function_id","project_id","index_id"):
                    client.create_payload_index(collection_name=name,field_name=field,field_schema=models.PayloadSchemaType.KEYWORD)
            ids=sorted(missing[k])
            for start in range(0,len(ids),batch_size):
                batch=ids[start:start+batch_size]
                vectors=encoder.encode([expected[k][i]["code"] for i in batch])
                validate_vectors(vectors,len(batch),dim)
                client.upsert(collection_name=name,wait=True,points=[
                    models.PointStruct(id=rid,vector=vector,payload=expected[k][rid])
                    for rid,vector in zip(batch,vectors)])
    if any(_scan(client,name,expected[k],dim) for k,name in names.items()):
        raise ValueError("Post-ingest verification found missing points")
    return dict(plan.manifest,live_index_verified=True,verified_points=plan.manifest["expected_points"],
                encoder_resolved_revision=getattr(encoder,"resolved_revision",None),
                live_verification="all expected point IDs/payloads, actual vector dimensions/finiteness and collection config checked; vector numerical origin not independently proven")

def client_for(host,port):
    from qdrant_client import QdrantClient
    return QdrantClient(host=host,port=port)

def make_search_functions(plan,client,encoder):
    from qdrant_client.http import models
    def search(kind,code,cwe=None,limit=3):
        vec=encoder.encode([code],query=True)
        validate_vectors(vec,1,plan.manifest["vector_size"])
        filt=None if cwe is None or str(cwe).lower()=="unknown" else models.Filter(
            must=[models.FieldCondition(key="cwe",match=models.MatchValue(value=normalize_cwe(cwe)))])
        return client.query_points(collection_name=plan.manifest["collections"][kind],
                                   query=vec[0],query_filter=filt,limit=limit,with_payload=True).points
    return (lambda code,cwe=None,limit=3:search("bad",code,cwe,limit),
            lambda code,limit=3:search("good",code,None,limit))

def add_index_arguments(parser):
    parser.add_argument("--corpus",type=Path,required=True)
    parser.add_argument("--dataset-manifest",type=Path,required=True)
    parser.add_argument("--cases",type=Path,action="append",required=True,
                        help="All independent validation/test case files; repeat argument")
    parser.add_argument("--profile",choices=PROFILES,required=True)
    parser.add_argument("--revision",required=True,help="40-character immutable Hugging Face model revision")
    parser.add_argument("--host",default="localhost")
    parser.add_argument("--port",default=6333,type=int)
    parser.add_argument("--device",default="cpu")
    parser.add_argument("--allow-download",action="store_true")
    parser.add_argument("--trust-model-code",action="store_true",help="Explicit opt-in to execute pinned CodeRankEmbed repository code; review it first")
    parser.add_argument("--batch-size",type=int,default=32)
    parser.add_argument("--near-threshold",type=float,default=.80)

def validate_dataset_manifest(manifest_path,corpus_path,case_paths,near_threshold):
    manifest=json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    files=manifest.get("files",{}) if isinstance(manifest,dict) else {}
    names={Path(p).name for p in case_paths}
    if (names != {"validation_cases.jsonl","test_cases.jsonl"} or len(case_paths)!=2
        or Path(corpus_path).name!="retrieval_corpus.jsonl"):
        raise ValueError("Both complete validation_cases.jsonl and test_cases.jsonl and retrieval_corpus.jsonl are required")
    if near_threshold>.80:
        raise ValueError("Independent index must use conservative near threshold <= .80")
    for path in [corpus_path,*case_paths]:
        expected=files.get(Path(path).name,{}).get("sha256")
        if not expected or file_hash(path)!=expected:
            raise ValueError(f"{Path(path).name}: missing/mismatched dataset manifest SHA-256")
    return manifest

def encoder_runtime(args):
    versions={}
    for package in ("sentence-transformers","transformers","torch","qdrant-client"):
        try:versions[package]=version(package)
        except PackageNotFoundError:versions[package]="not-installed"
    return {"versions":versions,"device":args.device,"batch_size":args.batch_size,
            "trust_model_code":args.trust_model_code,"normalize_embeddings":True,"prompt":""}

def plan_from_args(args):
    validate_dataset_manifest(args.dataset_manifest,args.corpus,args.cases,args.near_threshold)
    plan=build_plan(args.corpus,args.cases,args.profile,args.revision,near_threshold=args.near_threshold,encoder_runtime=encoder_runtime(args))
    plan.manifest["dataset_manifest_sha256"]=file_hash(args.dataset_manifest)
    return plan

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    add_index_arguments(parser)
    modes=parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--dry-run",action="store_true",help="Validate/plan files; do not connect or load a model")
    modes.add_argument("--check-only",action="store_true",help="Read existing index; verify actual payloads/vectors")
    modes.add_argument("--build",action="store_true",help="Create/fill only exact version-specific collections")
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    protected={Path(p).resolve() for p in (args.corpus,args.dataset_manifest,*args.cases)}
    root=Path(__file__).resolve().parents[2]
    protected.update((root/"data"/p).resolve() for p in ("dataset.jsonl","metadata_balanced.jsonl"))
    protected.update((root/"evals"/p).resolve() for p in ("baseline_mvp_v1.json","cases.jsonl","leakage_report.json"))
    if args.output.resolve() in protected or args.output.exists():
        parser.error("--output must be a new file, never a data, case, manifest, or baseline artifact")
    plan=plan_from_args(args)
    if args.dry_run:
        report=plan.manifest
    else:
        enc=None if args.check_only else ExperimentEncoder(args.profile,args.revision,args.device,args.allow_download,args.batch_size,args.trust_model_code)
        report=sync_index(plan,client_for(args.host,args.port),enc,check_only=args.check_only,batch_size=args.batch_size)
    write_json(args.output,report)
    print(json.dumps({k:v for k,v in report.items() if k not in ("corpus_leakage","chunk_leakage")},ensure_ascii=False,indent=2))

if __name__=="__main__":
    main()
