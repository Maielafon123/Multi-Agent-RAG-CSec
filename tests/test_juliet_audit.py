from collections import Counter
import itertools
import random
import unittest
from unittest.mock import patch
import tempfile
from pathlib import Path
from evals.juliet_audit import join_rows,neutralize,audit,near_pairs,shingles,check_qrels
from evals.check_leakage import analyze_leakage


def fixture(name,kind,family,body,cwe="CWE78"):
    fn=f"{kind}Example"
    common=dict(filename=name+".c",function_name=fn,kind=kind,cwe=cwe,label="fixture")
    return dict(common,code=f"void {fn}() {{ {body} }}"),dict(common,source_file=f"{family}_01.c")


def join(fixtures):
    a,b=zip(*fixtures)
    return join_rows(list(enumerate(a,1)),list(enumerate(b,1)))[0]


class JulietAuditTest(unittest.TestCase):
    def test_metadata_join_and_input_order(self):
        fixtures=[fixture("a","good","f","int x=4;"),fixture("b","bad","g","int x=5;")]
        a,b=zip(*fixtures)
        rows,_=join_rows(list(enumerate(a,1)),list(enumerate(reversed(b),1)))
        original=join(fixtures)
        self.assertEqual([x["id"] for x in rows],[x["id"] for x in original])
        self.assertNotEqual([x["metadata_line"] for x in rows],[x["metadata_line"] for x in original])
        with self.assertRaises(ValueError):
            join_rows(list(enumerate(a,1)),[(1,b[0]),(2,b[0])])
        wrong=dict(b[0],kind="bad")
        with self.assertRaises(ValueError):
            join_rows(list(enumerate(a,1)),[(1,wrong),(2,b[1])])

    def test_conservative_lexing(self):
        old='void goodExample() { char *s = "goodExample"; /* bad */ int jx_0=1; }'
        code,aliases,flags,_,after=neutralize(old,"goodExample")
        self.assertEqual(aliases,{"goodExample":"jx_1"})
        self.assertIn('"goodExample"',code)
        self.assertIn("/* bad */",code)
        self.assertIn("int jx_0=1",code)
        self.assertGreater(after,0)
        self.assertIn("residual_hint_in_unmodified_text",flags)

    def test_transitive_exact_duplicates_and_conflict_after_neutralization(self):
        rows=join([fixture("a","good","family_a","int x=1;"),
                   fixture("b","good","family_b","int x=1;"),
                   fixture("c","bad","family_b","long y=999;"),
                   fixture("d","bad","family_c","int x=1;")])
        out,splits,excluded,_,_,report=audit(rows,4,near_threshold=1,ambiguous_floor=1)
        self.assertEqual(len({r["group_id"] for r in out}),1)
        excluded_names={r["filename"] for r in out if r["id"] in excluded}
        self.assertEqual(excluded_names,{"a.c","b.c","d.c"})
        self.assertTrue(report["checked_intersections_zero"])
        self.assertTrue(report["full_accounting_ok"])
        self.assertEqual(report["controls"]["exact_cross_family_groups"],1)
        self.assertEqual(report["neutral_mixed_rows"],3)

    def test_deterministic_after_reordered_input(self):
        fixtures=[fixture(str(i),"good" if i%2 else "bad",f"family{i}",f"int v{i}={i};") for i in range(12)]
        a,b=zip(*fixtures)
        x,_=join_rows(list(enumerate(a,1)),list(enumerate(b,1)))
        y,_=join_rows(list(enumerate(reversed(a),1)),list(enumerate(reversed(b),1)))
        out1,_,_,_,_,report1=audit(x,len(b))
        out2,_,_,_,_,report2=audit(y,len(b))
        self.assertEqual(report1,report2)
        self.assertEqual([(r["id"],r["group_id"],r["split"]) for r in out1],[(r["id"],r["group_id"],r["split"]) for r in out2])
        self.assertNotEqual([r["dataset_line"] for r in out1],[r["dataset_line"] for r in out2])

    def test_near_prefix_join_matches_brute_force(self):
        rng=random.Random(3)
        rows=[]
        for i in range(50):
            code=" ".join(str(x) for x in rng.choices(range(8),k=12))
            rows.append(dict(id=str(i),code=code))
        # Include near neighbors and varying lengths.
        rows += [dict(id="x",code="a b c d e f g h i j"),dict(id="y",code="a b c d e f g h i j k")]
        for threshold in (.4,.6,.85,1.0):
            expected=set()
            unique={r["code"]:r for r in reversed(rows)}
            for a,b in itertools.combinations(unique.values(),2):
                sa,sb=shingles(a["code"]),shingles(b["code"])
                if len(sa&sb)/len(sa|sb)>=threshold:
                    expected.add(frozenset((a["id"],b["id"])))
            actual={frozenset((a,b)) for a,b,_ in near_pairs(rows,"code",threshold)}
            self.assertEqual(expected,actual)

    def test_family_only_and_source_id_distinct_from_relevance(self):
        corpus=join([fixture("a","good","family_a","int x=1;")])
        r=corpus[0]
        case=dict(id="query",code="different words",query_source_function_id="independent",project_id=r["project_id"],
                  relevant_document_ids=[r["document_id"]],relevant_function_ids=[r["function_id"]])
        diagnostic=analyze_leakage([case],corpus=corpus)
        strict=analyze_leakage([case],corpus=corpus,strict_families=True)
        self.assertFalse(diagnostic["details"][0]["same_function"])
        self.assertTrue(diagnostic["details"][0]["same_project"])
        self.assertEqual(diagnostic["summary"]["clean_cases"],1)
        self.assertEqual(strict["summary"]["clean_cases"],0)
        self.assertEqual(check_qrels([case],corpus)["n_covered"],1)
        case["relevant_document_ids"]=["missing"]
        self.assertEqual(check_qrels([case],corpus)["n_with_missing_ids"],1)
        self.assertEqual(check_qrels([dict(id="z",query_source_function_id=r["function_id"])],corpus)["n_unannotated"],1)

    def test_strict_cli_fails_on_family_only(self):
        from evals import check_leakage
        corpus=join([fixture("a","good","f","int x=1;")])
        case=dict(id="q",code="unrelated text",query_source_function_id="independent",project_id=corpus[0]["project_id"])
        original=check_leakage.analyze_leakage
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/"report.json"
            with patch.object(check_leakage,"load_cases",return_value=[case]), patch.object(
                    check_leakage,"analyze_leakage",side_effect=lambda cases,threshold,strict_families:
                    original(cases,threshold,strict_families=strict_families,corpus=corpus)), patch(
                    "sys.argv",["check_leakage","--strict-families","--output",str(out)]):
                with self.assertRaises(SystemExit) as exc:
                    check_leakage.main()
                self.assertEqual(exc.exception.code,2)
                self.assertTrue(out.exists())

    def test_qrels_import_separates_query_source_and_relevant_ids(self):
        from evals.check_qrels import validated_queries
        query=dict(id="q",query_source_function_id="origin")
        joined=validated_queries([query],[dict(id="q",relevant_function_ids=["target"])])
        self.assertEqual(joined[0]["query_source_function_id"],"origin")
        self.assertEqual(joined[0]["relevant_function_ids"],["target"])
        with self.assertRaises(ValueError):
            validated_queries([query],[dict(id="other",relevant_function_ids=["target"])])
