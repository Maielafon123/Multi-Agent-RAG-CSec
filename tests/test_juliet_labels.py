import unittest
from evals.juliet_labels import grade, locate_fragment, parse_manifest, report, NIST_SHA256


def row(kind="bad", code="void check() { inspect(); }"):
    return {"id":"doc1", "document_id":"doc1", "function_id":"fun1", "source_file":"testcases/example.c",
            "cwe":"CWE476", "kind":kind, "function_name":"check", "code":code}


def manifest(flaws=(), cwes=("CWE-476",)):
    return {"testcase_ordinal":7,"n_case_files":1,"flaws":list(flaws),"testcase_flaw_cwes":list(cwes)}


def grade_here(r, source, m):
    return grade(r, source, {"archive_sha256":NIST_SHA256}, m)


class SourceEvidenceTest(unittest.TestCase):
    def test_exact_alignment_preserves_string_and_ignores_comments(self):
        x = locate_fragment('/* SOURCE */\nvoid check(){ /* FIX: evidence */ print("//literal"); }\n',
                            'void check() { print("//literal"); }', 'check')
        self.assertEqual(x['match_status'], 'exact_unique_token_span')
        self.assertEqual(x['line_start'], 2)
        self.assertEqual(x['source_comments'][0]['tag'], 'FIX')
        self.assertEqual(len(x['source_comments'][0]['annotation_sha256']),64)
        self.assertEqual(locate_fragment('void check(){ print("//literal"); }',
                            'void check(){ print("other"); }','check')['match_status'],'no_exact_token_match')

    def test_reject_incomplete_and_duplicate_occurrences(self):
        source = 'void check(){ inspect(); }\nvoid check(){ inspect(); }'
        self.assertEqual(locate_fragment(source, 'void check() { inspect(); }','check')['match_status'], 'ambiguous_token_match')
        self.assertEqual(locate_fragment(source, 'void check() { inspect();','check')['match_status'], 'fragment_not_complete_function')

    def test_manifest_location_not_local_metadata(self):
        source = 'void check() {\n inspect();\n}\n'
        m=manifest([{'line':2,'cwe':'CWE-476'}])
        positive=grade_here(row(),source,m)
        self.assertEqual(positive['annotation_status'],'source_annotation_verified')
        self.assertEqual(positive['source_annotation_decision'],'vulnerable')
        self.assertIsNone(positive['expected_decision'])
        self.assertFalse(positive['fragment_targets_verified'])
        mismatch=grade_here(row('good'),source,m)
        self.assertEqual(mismatch['annotation_status'],'needs_review')
        self.assertIn('conflicts',mismatch['annotation_reason'])
        # Never mistake an official flaw in a different function as this fragment.
        elsewhere=grade_here(row(),source,manifest([{'line':5,'cwe':'CWE-476'}]))
        self.assertEqual(elsewhere['annotation_status'],'source_annotation_candidate')
        self.assertIsNone(elsewhere['source_annotation_decision'])

    def test_fix_is_scoped_evidence_not_unconditional_safety(self):
        good=grade_here(row('good'),'void check(){ /* FIX: bounded access */ inspect(); }',manifest())
        self.assertEqual(good['annotation_status'],'source_annotation_verified')
        self.assertEqual(good['source_annotation_router_cwe'],'unknown')
        self.assertIsNone(good['expected_router_cwe'])
        mixed=grade_here(row('good'),'void check(){ /* FIX: guard */ /* POTENTIAL FLAW: elsewhere */ inspect(); }',manifest())
        self.assertEqual(mixed['annotation_status'],'source_annotation_candidate')
        self.assertFalse(mixed['fragment_targets_verified'])
        no_evidence=grade_here(row('good'),'void check(){ inspect(); }',manifest())
        self.assertIsNone(no_evidence['source_annotation_decision'])

    def test_manifest_cross_file_and_cwe_guard(self):
        m=parse_manifest(b'<container><testcase><file path="example.c"/><file path="other.c"><flaw line="2" name="CWE-0476: Null"/></file></testcase></container>')
        self.assertEqual(m['example.c']['testcase_flaw_cwes'],['CWE-476'])
        self.assertEqual(m['example.c']['flaws'],[])
        x=grade_here(row(),'void check(){ inspect(); }',manifest(cwes=('CWE-190',)))
        self.assertEqual(x['annotation_status'],'needs_review')
        self.assertFalse(x['expert_confirmed'])

    def test_report_counts_expert_and_fragment_targets_separately(self):
        records=[grade_here(row(),'void check(){ inspect(); }',manifest())]
        summary=report(records)
        self.assertEqual(summary['n_rows'],1)
        self.assertEqual(summary['expert_confirmed'],0)
        self.assertEqual(summary['fragment_targets_verified'],0)

if __name__ == '__main__': unittest.main()
