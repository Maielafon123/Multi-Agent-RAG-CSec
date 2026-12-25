import json
from pathlib import Path
import unittest
from evals.router_contract import router_metrics, smoke_contract_report
from evals.eval_graph import evaluate
from evals.eval_retrieval import evaluate as retrieval_evaluate


class RouterContractTest(unittest.TestCase):
    def test_existing_smoke_contract(self):
        path=Path(__file__).resolve().parents[1]/"evals/cases.jsonl"
        report=smoke_contract_report([json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()])
        self.assertEqual((report["legacy_ideal_correct"],report["n"]),(10,20))
        self.assertEqual(report["new_ideal"]["router_accuracy"],1.)
        self.assertEqual(report["new_family_only"]["router_accuracy"],.5)
    def test_response_states_and_denominator(self):
        cases=[dict(id=str(i),expected_router_cwe="unknown",annotation_status="verified") for i in range(7)]
        cases += [dict(id="missing",annotation_status="verified"),dict(id="disputed",expected_router_cwe="unknown",annotation_status="needs_review")]
        preds={"0":{"primary_cwe":"unknown"},"1":{"action":"parse_error","primary_cwe":"unknown"},
               "2":{"primary_cwe":"unknown","action":"no_match"},"3":{},"4":{"primary_cwe":"invalid"},
               "5":{"primary_cwe":"CWE-78","action":"low_confidence"},
               "6":{"primary_cwe":"unknown","action":"no_match","raw_primary_cwe":"unknown"}}
        result=router_metrics(cases,preds)
        for k,v in [("n_labeled",7),("n_excluded",2),("n_parse_errors_labeled",1),("n_unscorable_responses_labeled",4)]:
            self.assertEqual(result[k],v)
        self.assertAlmostEqual(result["router_accuracy"],2/7)
        self.assertEqual(result["unknown_precision"],1.)
        self.assertAlmostEqual(result["unknown_recall"],2/7)
        self.assertEqual(result["response_states_all_cases"]["low_confidence"],1)
        self.assertAlmostEqual(result["macro_f1"],(2*(2/7)/(1+2/7))/6)
    def test_graph_uses_router_target_not_family(self):
        case=dict(id="a",code="",expected_cwe="CWE-78",expected_router_cwe="unknown",expected_decision="false_positive",annotation_status="verified")
        m=evaluate([case],analyze=lambda _:{"router_result":{"primary_cwe":"unknown"},"verdict":"false_positive"})["overall"]
        self.assertEqual(m["router_accuracy"],1)
        self.assertEqual(m["decision_accuracy"],1)
    def test_predicted_filter_is_not_oracle_or_silent_none(self):
        calls=[]
        def exploit(code,cwe,limit):
            calls.append(cwe);return []
        def critic(code,limit):
            return []
        case=dict(id="a",code="",expected_cwe="CWE-78",expected_decision="vulnerable")
        f=(exploit,critic)
        self.assertEqual(retrieval_evaluate([case],filter_mode="predicted",search_functions=f)["status"],"unavailable")
        self.assertEqual(calls,[])
        for mode,saved in [("oracle",None),("none",None),("predicted",{"a":{"primary_cwe":"CWE-23","cwe_filter":"CWE-23","action":"single_match"}})]:
            retrieval_evaluate([case],filter_mode=mode,saved_router=saved,search_functions=f)
        self.assertEqual(calls,["CWE-78",None,"CWE-23"])
