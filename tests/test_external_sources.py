import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from evals import external_sources as e


class ExternalSourcesTest(unittest.TestCase):
    @staticmethod
    def fixture(*, status='accepted', bad_hash=False, license_notice=True):
        # Harmless synthetic fixture for parser contracts, not actual training data.
        license_header = ('/* This software is not subject to copyright protection and is in the public domain. '
                           'NIST assumes no responsibility. */\n') if license_notice else ''
        source = (license_header + 'int main() { return 0; }\n').encode()
        art = {'location': {'uri': 'src/sample.c'}, 'length': len(source),
               'hashes': {'sha-256': 'x' if bad_hash else hashlib.sha256(source).hexdigest()}}
        manifest = {'version': '2.1.0', 'runs': [{'properties': {'id': 42, 'version': '1.0.0', 'state': 'good',
                     'type': 'source code', 'status': status, 'language': 'cplusplus'},
                     'artifacts': [art], 'taxonomies': [{'name': 'CWE', 'taxa': [{'id': '476'}]}],
                     'results': []}]}
        f = io.BytesIO()
        with zipfile.ZipFile(f,'w') as archive:
            archive.writestr('42-v1.0.0/manifest.sarif', json.dumps(manifest))
            archive.writestr('42-v1.0.0/src/sample.c', source)
        content = f.getvalue()
        spec = {'filename': 'fixture.zip', 'sha256': hashlib.sha256(content).hexdigest(),
                'state': 'good', 'cases': {'42':'476'}}
        return content, spec

    def test_metadata_only_pilot_marks_unknown_fragment(self):
        content,spec=self.fixture()
        with patch.dict(e.SUITES,{999:spec}):
            pairs=e.validate_suite(999,content)
        self.assertEqual(len(pairs),1)
        row,_=pairs[0]
        self.assertIsNone(row['expert_label']); self.assertIsNone(row['fragment_level_label'])
        self.assertIsNone(row['qrels']); self.assertTrue(row['candidate_only'])
        self.assertNotIn('code',row)

    def test_validation_rejects_candidate_source_hash_and_absent_license(self):
        for kw in [{'status':'candidate'},{'bad_hash':True},{'license_notice':False}]:
            with self.subTest(kw=kw):
                content,spec=self.fixture(**kw)
                with patch.dict(e.SUITES,{999:spec}), self.assertRaises(ValueError):
                    e.validate_suite(999,content)

    def test_bad_archive_hash(self):
        content,spec=self.fixture()
        with patch.dict(e.SUITES,{999:spec}), self.assertRaisesRegex(ValueError,'archive hash mismatch'):
            e.validate_suite(999,content+b'x')

    def test_no_download_without_explicit_opt_in(self):
        _,spec=self.fixture()
        with tempfile.TemporaryDirectory() as d, patch.object(e.urllib.request,'urlopen') as net:
            with self.assertRaises(FileNotFoundError):
                e.read_archive(spec,Path(d),False)
            net.assert_not_called()

    def test_lexical_comparison_detects_exact_containment(self):
        program='// comment\nint x() { return 1; }'
        self.assertTrue(e.contains(e.tokens(program), e.tokens('int x() { return 1; }')))
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'data.jsonl';p.write_text(json.dumps({'code': 'int x() {return 1;}'})+'\n')
            result=e.compare_juliet([({'case_id':42},program)],p)
        self.assertEqual(result['comparison_pairs'],1)
        self.assertEqual(len(result['exact_containment_matches']),1)
        self.assertEqual(len(result['near_matches']),1)

if __name__ == '__main__':
    unittest.main()
