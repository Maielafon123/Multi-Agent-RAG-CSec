"""Contract tests; in-memory Qdrant uses synthetic, not ML model, vectors."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from csec.ingest.experiment_index import (
    PROFILES,build_plan,sync_index,make_search_functions,validate_vectors,
    write_jsonl,point_id,validate_dataset_manifest,file_hash,
)
from evals.eval_retrieval import evaluate as retrieval_evaluate
from evals.eval_graph import evaluate as graph_evaluate
from evals.experiment_tracking import experiment_record, log_mlflow, percentile, verified_fragment
from evals.run_experiment import load_router_record, export_candidate_pools

REVISION="a"*40

class OneChunk:
    def split_text(self,text):return [text]

class Encoder:
    def __init__(self,dim):self.dim=dim;self.calls=0
    def encode(self,texts,*,query=False):
        self.calls+=1
        return [[1.0]+[0.0]*(self.dim-1) for _ in texts]

def doc(id,kind,text):
    return {"document_id":id,"function_id":"fn-"+id,"project_id":"project-"+id,
            "group_id":"group-"+id,"source_file":"source-"+id,"source_dataset":"fixture",
            "kind":kind,"code":text,"cwe":"CWE23","split":"train","annotation_status":"verified"}

def case(id="q",text="short purple clouds over northern mountains",**kw):
    d={"id":id,"query_source_document_id":"source-doc-"+id,"query_source_function_id":"fn-"+id,
       "group_id":"group-"+id,"project_id":"project-"+id,"source_file":"source-"+id,
       "code":text,"expected_decision":"vulnerable","expected_router_cwe":"CWE-23",
       "expected_cwe":"CWE-23","annotation_status":"verified","qrels_status":"verified",
       "relevant_document_ids":["a"],"relevant_function_ids":[]}
    d.update(kw);return d

def hit(id,score=.9,text="neutral document"):
    return SimpleNamespace(score=score,payload={"document_id":id,"function_id":"fn-"+id,"cwe":"CWE23","code":text})

class PlanTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.corpus=self.root/"corpus.jsonl";self.cases=self.root/"validation.jsonl"
        self.rows=[doc("a","bad","alpha beta gamma delta epsilon zeta eta theta iota"),
                   doc("b","good","red green blue cyan magenta white black orange lime")]
        write_jsonl(self.corpus,self.rows)
        write_jsonl(self.cases,[case()])
    def plan(self,profile="bge"):
        return build_plan(self.corpus,[self.cases],profile,REVISION,
                          splitters={"bad":OneChunk(),"good":OneChunk()},chunker_version="fixture-only")
    def test_dimension_and_model_specific_names(self):
        a,b=self.plan(),self.plan("coderank")
        self.assertEqual(a.manifest["vector_size"],384)
        self.assertEqual(b.manifest["vector_size"],768)
        self.assertNotEqual(a.manifest["collections"],b.manifest["collections"])
        self.assertEqual(a.chunks["bad"][0]["chunk_id"],b.chunks["bad"][0]["chunk_id"])
        self.assertFalse(a.manifest["live_index_verified"])
        self.assertEqual(a.manifest["index_id"],self.plan().manifest["index_id"])
    def test_leakage_and_unknown_lineage_rejected(self):
        for q in (
            case(query_source_function_id="fn-a"),
            case(source_file="source-a"),
            case(group_id=None),
            case(text=self.rows[0]["code"]),
            case(text=self.rows[0]["code"]+" "),
        ):
            write_jsonl(self.cases,[q])
            with self.assertRaisesRegex(ValueError,"leakage/unknown"):
                self.plan()
    def test_unverified_corpus_and_missing_qrels_rejected(self):
        write_jsonl(self.cases,[case(relevant_document_ids=["not-there"])])
        with self.assertRaisesRegex(ValueError,"qrels absent"):self.plan()
        write_jsonl(self.cases,[case()])
        self.rows[0]["annotation_status"]="needs_review";write_jsonl(self.corpus,self.rows)
        with self.assertRaisesRegex(ValueError,"Unverified corpus"):self.plan()
    def test_manifest_requires_exact_full_heldouts_and_sha(self):
        corpus=self.root/"retrieval_corpus.jsonl"
        validation=self.root/"validation_cases.jsonl"
        test=self.root/"test_cases.jsonl"
        for path,rows in ((corpus,self.rows),(validation,[case("v")]),(test,[case("t")])):
            write_jsonl(path,rows)
        manifest=self.root/"manifest.json"
        manifest.write_text(json.dumps({"files":{path.name:{"sha256":file_hash(path)}
            for path in (corpus,validation,test)}}))
        self.assertTrue(validate_dataset_manifest(manifest,corpus,[validation,test],.80))
        with self.assertRaises(ValueError):validate_dataset_manifest(manifest,corpus,[validation],.80)
        with self.assertRaises(ValueError):validate_dataset_manifest(manifest,corpus,[validation,test],.85)
        write_jsonl(test,[case("wrong")])
        with self.assertRaises(ValueError):validate_dataset_manifest(manifest,corpus,[validation,test],.80)

    def test_vector_validation(self):
        for vectors,n,dim in (([],1,1),([[1.]],1,2),([[float("nan")]],1,1),([[0.]],1,1)):
            with self.assertRaises(ValueError):validate_vectors(vectors,n,dim)
    @unittest.skipUnless(importlib.util.find_spec("qdrant_client"),"requires qdrant-client")
    def test_real_qdrant_local_index_and_content_validation(self):
        from qdrant_client import QdrantClient
        from qdrant_client.http import models
        client=QdrantClient(":memory:")
        client.create_collection(collection_name="exploits",vectors_config=models.VectorParams(size=3,distance=models.Distance.COSINE))
        for profile in PROFILES:
            plan=self.plan(profile);dim=plan.manifest["vector_size"];encoder=Encoder(dim)
            with self.assertRaises(ValueError):sync_index(plan,client,check_only=True)
            result=sync_index(plan,client,encoder)
            self.assertTrue(result["live_index_verified"])
            previous=encoder.calls
            self.assertTrue(sync_index(plan,client,encoder)["live_index_verified"])
            self.assertEqual(previous,encoder.calls) # no repeated embedding
            scanner,critic=make_search_functions(plan,client,encoder)
            self.assertEqual(scanner("q","CWE-23")[0].payload["document_id"],"a")
            self.assertEqual(critic("q")[0].payload["document_id"],"b")
            name=plan.manifest["collections"]["bad"]
            record=plan.chunks["bad"][0]
            client.set_payload(collection_name=name,payload={"code":"unexpected changed text"},points=[point_id(record)])
            with self.assertRaisesRegex(ValueError,"Mismatched actual payload"):
                sync_index(plan,client,check_only=True)
        self.assertEqual(client.get_collection("exploits").config.params.vectors.size,3)
    @unittest.skipUnless(importlib.util.find_spec("qdrant_client"),"requires qdrant-client")
    def test_real_qdrant_wrong_dimension_refuses_mutation(self):
        from qdrant_client import QdrantClient
        from qdrant_client.http import models
        client=QdrantClient(":memory:");plan=self.plan()
        name=plan.manifest["collections"]["bad"]
        client.create_collection(collection_name=name,vectors_config=models.VectorParams(size=2,distance=models.Distance.COSINE))
        with self.assertRaisesRegex(ValueError,"incompatible"):sync_index(plan,client,Encoder(384))
        self.assertEqual(len(client.get_collections().collections),1)

class MetricsTests(unittest.TestCase):
    def test_document_metrics_collapse_and_failed_query_stays_denominator(self):
        cases=[case("q1"),case("q2"),case("q3",qrels_status="needs_review",annotation_status="needs_review")]
        cases[1]["code"]="failure"
        def scanner(code,**kwargs):
            if code=="failure":raise RuntimeError("fixture error")
            return [hit("wrong"),hit("wrong"),hit("a")]
        out=retrieval_evaluate(cases,search_functions=(scanner,lambda *_args,**_kwargs:[]),pool_size=5)
        m=out["metrics"]
        self.assertEqual(m["scanner_n_annotated"],2)
        self.assertEqual(m["scanner_n_unknown_target"],1)
        self.assertEqual(m["scanner_n_errors"],1)
        self.assertAlmostEqual(m["scanner_recall_at_3"],.5)
        self.assertAlmostEqual(m["scanner_mrr_at_3"],.25)
        self.assertEqual(out["status"],"completed_with_errors")
        self.assertEqual(m["decision_n"],2)
        self.assertEqual(m["scanner_latency_n"],3)
    def test_graph_source_and_verified_separate_and_errors(self):
        cases=[case("q1"),case("q2",annotation_status="source_annotation_verified",fragment_targets_verified=True),
               case("q3",annotation_status="source_annotation_verified",fragment_targets_verified=False)]
        cases[1]["code"]="failure"
        def analyze(code):
            if code=="failure":raise RuntimeError("fixture")
            return {"verdict":"vulnerable","router_result":{"primary_cwe":"CWE-23"}}
        result=graph_evaluate(cases,analyze)["overall"]
        self.assertEqual(result["decision_n"],2)
        self.assertEqual(result["decision_accuracy"],.5)
        self.assertEqual(result["router_accuracy"],.5)
        self.assertEqual(result["router_by_evidence"]["source_annotation_verified"]["n_labeled"],1)
        self.assertEqual(result["decision_by_evidence"]["source_annotation_verified"]["n"],1)
        self.assertEqual(result["latency_n"],3)
        self.assertAlmostEqual(result["graph_error_rate"],1/3)
    def test_no_qrels_not_zero_and_export(self):
        c=case("q",qrels_status="needs_review")
        out=retrieval_evaluate([c],search_functions=(lambda *a,**k:[hit("a")],lambda *a,**k:[]))
        self.assertIsNone(out["metrics"]["scanner_mrr_at_5"])
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            counts=export_candidate_pools(root,[c],out["details"])
            self.assertEqual(counts["scanner"]["n_document_qrels"],0)
            row=json.loads((root/"scanner_queries.jsonl").read_text())
            self.assertEqual(set(row),{"query_id","query","candidates"})
            self.assertNotIn("relevant_document_ids",row)
    def test_saved_router_must_match_case_hash(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"router.json"
            p.write_text(json.dumps({"component":"router","params":{"eval_cases_sha256":"abc"},
                "details":[{"id":"q","router_result":{"primary_cwe":"CWE-23"}}]}))
            self.assertIn("q",load_router_record(p,"abc")[0])
            with self.assertRaises(ValueError):load_router_record(p,"wrong")
    def test_schema_versioned_primary_truth_requires_fragment_flag(self):
        c=case(schema_version="candidate-v1",annotation_status="automatically_verified")
        self.assertFalse(verified_fragment(c))
        c["fragment_targets_verified"]=True
        self.assertTrue(verified_fragment(c))
    def test_percentile(self):
        self.assertIsNone(percentile([],50))
        self.assertEqual(percentile([1,2,3],50),2)
        self.assertAlmostEqual(percentile([1,2,3],95),2.9)
    @unittest.skipUnless(importlib.util.find_spec("mlflow"),"requires mlflow")
    def test_real_local_mlflow_records_nested_metrics_and_artifacts(self):
        import mlflow
        with tempfile.TemporaryDirectory() as t:
            uri=(Path(t)/"mlruns").resolve().as_uri()
            record=experiment_record("fixture","neutral","",{"k":{"latency":1.5}},[])
            record["params"]={"model_revision":"fixture","dataset_hash":"fixture"}
            run_id=log_mlflow(record,tracking_uri=uri)
            run=mlflow.tracking.MlflowClient(tracking_uri=uri).get_run(run_id)
            self.assertEqual(run.data.params["dataset_hash"],"fixture")
            self.assertEqual(run.data.metrics["k.latency"],1.5)
            self.assertIn("eval_record.json",[x.path for x in mlflow.tracking.MlflowClient(tracking_uri=uri).list_artifacts(run_id)])

if __name__=="__main__":
    unittest.main()
