import unittest
from evals.juliet_cleaned_labels import align_cleaned, diagnostic_evidence, enrich

class CleanedEvidenceTest(unittest.TestCase):
    def test_exact_token_projection(self):
        raw='void oldname(){ /* proof */\n inspect("oldname"); }'
        clean='void jx_0(){            \n inspect("oldname"); }'
        self.assertEqual(align_cleaned(raw,clean,{'oldname':'jx_0'})[2],{2})
        self.assertIsNone(align_cleaned(raw,clean.replace('"oldname"','"jx_0"'),{'oldname':'jx_0'}))
        self.assertIsNone(align_cleaned(raw,clean.replace('inspect','changed'),{'oldname':'jx_0'}))
        self.assertIsNone(align_cleaned(raw,clean,{'oldname':'inspect'}))
        self.assertIsNone(align_cleaned(raw,clean,{'oldname':'jx_0','inspect':'jx_0'}))

    def test_diagnostic_signatures_do_not_contain_paths(self):
        diagnostic={'path':[{'location':{'line':2,'file':'private/path/file.c'},'description':'local evidence'}]}
        evidence=diagnostic_evidence(diagnostic,'inspect();',1,1)
        self.assertEqual(evidence['warning_line'],1)
        self.assertEqual(len(evidence['warning_statement_sha256']),64)
        self.assertEqual(len(evidence['mechanism_signature_sha256']),64)
        self.assertNotIn('private/path',str(evidence))

    def test_cleaned_approval_requires_corrobated_raw_positive_and_clean_warning(self):
        base={'annotation_status':'automatically_verified','fragment_targets_verified':True,'expected_router_cwe':'CWE-476','expected_decision':'vulnerable'}
        yes=enrich(base,{'status':'corroborated','cleaned_neutral_hash':'abc'})
        self.assertTrue(yes['cleaned_fragment_targets_verified'])
        self.assertEqual(yes['cleaned_expected_decision'],'vulnerable')
        for label,result in [(dict(base,fragment_targets_verified=False),{'status':'corroborated'}),(base,{'status':'no_matching_definite_local_warning'})]:
            no=enrich(label,result)
            self.assertFalse(no['cleaned_fragment_targets_verified'])
            self.assertIsNone(no['cleaned_expected_decision'])

if __name__=='__main__':unittest.main()
