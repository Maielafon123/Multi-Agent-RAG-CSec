import unittest
from pathlib import Path
from evals.juliet_static_labels import OPTION, annotate, candidate, confined_warning


class StaticEvidenceTest(unittest.TestCase):
    def diagnostic(self, path, *, line=6, option=OPTION, cwe=476, event_line=5, depth=1):
        return {'kind':'warning','option':option,'metadata':{'cwe':cwe},
                'locations':[{'caret':{'file':str(path),'line':line}}],
                'path':[{'location':{'file':str(path),'line':event_line},'depth':depth,'function':'check'},
                        {'location':{'file':str(path),'line':line},'depth':1,'function':'check'}]}

    def test_strict_warning(self):
        p=Path('fixture.c').resolve()
        good=confined_warning(self.diagnostic(p),p,3,7,{6})
        self.assertEqual(good['diagnostic_line'],6)
        self.assertTrue(good['path_confined_to_fragment'])
        for d in (self.diagnostic(p,option='-Wanalyzer-possible-null-dereference'),
                  self.diagnostic(p,cwe=690),self.diagnostic(p,event_line=1), self.diagnostic(p,depth=2),
                  self.diagnostic(p,line=5)):
            self.assertIsNone(confined_warning(d,p,3,7,{6}))
        bad=self.diagnostic(p);bad['path'][0]['location']['file']=str(Path('elsewhere.c').resolve())
        self.assertIsNone(confined_warning(bad,p,3,7,{6}))
        bad=self.diagnostic(p);bad['path']=[]
        self.assertIsNone(confined_warning(bad,p,3,7,{6}))

    def test_no_negative_from_absence(self):
        label={'family_cwe':'CWE-476','annotation_status':'source_annotation_verified','source_annotation_decision':'vulnerable',
               'source_file':'testcases/example.c','expected_router_cwe':None,'expected_decision':None,
               'fragment_targets_verified':False,'expert_confirmed':False,'evidence':{}}
        self.assertTrue(candidate(label))
        failure=annotate(label,{'status':'original_no_matching_definite_local_warning'})
        self.assertIsNone(failure['expected_decision'])
        self.assertFalse(failure['fragment_targets_verified'])
        yes=annotate(label,{'status':'corroborated'})
        self.assertEqual(yes['expected_decision'],'vulnerable')
        self.assertEqual(yes['expected_router_cwe'],'CWE-476')
        self.assertTrue(yes['fragment_targets_verified'])
        self.assertFalse(yes['expert_confirmed'])
        self.assertFalse(candidate(dict(label,source_annotation_decision='false_positive')))
        self.assertFalse(candidate(dict(label,source_file='testcases/example.cpp')))

if __name__ == '__main__': unittest.main()
