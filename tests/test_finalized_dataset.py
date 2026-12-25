import json
from pathlib import Path
import tempfile
import unittest

from evals.finalize_dataset import (choose_allocation, leakage_matrix, prioritized_review, qrel_cases,
                                    regroup, verified_label, evidence_corpus_row, load_audited)
from evals.check_qrels import validated_queries
from evals.juliet_audit import join_rows, sha256, write_jsonl


def row(i, group=None, kind='bad', cwe='CWE190', *, code=None):
    group=group or f'g{i}'
    code=code or f'void f{i}() {{ int n={i}; n=abs(n); }}'
    return dict(id=f'd{i}',document_id=f'd{i}',function_id=f'f{i}',project_id=f'p{i}',
                source_dataset='juliet',source_file=f'file{i}',family_key=f'family{i}',
                raw_hash=sha256(code.encode()),neutral_hash=sha256(code.encode()),group_id=group,audit_group_id=group,
                code=code,code_raw=code,cwe=cwe,kind=kind,split='validation',expected_cwe=cwe.replace('CWE','CWE-'),
                expected_decision='vulnerable' if kind=='bad' else 'false_positive',
                expected_router_cwe=cwe.replace('CWE','CWE-') if kind=='bad' else 'unknown',
                annotation_status='verified',annotation_evidence={'reviewer':'fixture'},source_annotation_decision=None,
                fragment_targets_verified=True,cleaned_fragment_targets_verified=True,cleaned_neutral_hash=sha256(code.encode()))


class FinalizedDatasetTest(unittest.TestCase):
    def test_group_integrity_and_deterministic_order(self):
        groups={f'g{i}':[row(i,f'g{i}'),row(i+100,f'g{i}',kind='good')] for i in range(12)}
        names=('train','validation','test','retrieval_corpus')
        a=choose_allocation(groups,names,(.5,.15,.15,.2),11)
        b=choose_allocation(dict(reversed(list(groups.items()))),names,(.5,.15,.15,.2),11)
        self.assertEqual(a,b);self.assertEqual(sum(map(len,a.values())),24)
        self.assertTrue(all(not any(v.values()) for v in leakage_matrix(a,[]).values()))
        self.assertTrue(all(len(x)>0 for x in a.values()))

    def test_guard_groups_near_duplicates_from_different_audit_components(self):
        a=row(1,code='void f() { int one=1; int two=2; int three=3; }')
        b=row(2,code=a['code'])
        with tempfile.TemporaryDirectory() as tmp:
            grouped,_,_=regroup([a,b],{x['id']:x for x in (a,b)},Path(tmp),.8)
        self.assertEqual(len(grouped),1)

    def test_source_reference_is_not_a_confirmed_query_target(self):
        x=row(1);x.update(annotation_status='source_annotation_verified',source_annotation_decision='vulnerable',
                          expected_decision=None,expected_router_cwe=None)
        self.assertTrue(evidence_corpus_row(x));self.assertFalse(verified_label(x))
        cases,qrels,queue=qrel_cases([x],[row(2)])
        self.assertEqual(qrels,[]);self.assertEqual(len(queue),1)
        self.assertEqual(cases[0]['qrels_status'],'needs_review')

    def test_actual_automatic_status_requires_cleaned_hash_and_scope(self):
        x=row(3);x['annotation_status']='automatically_verified'
        self.assertTrue(verified_label(x))
        for field,value in [('fragment_targets_verified',None),('cleaned_fragment_targets_verified',False),('cleaned_neutral_hash','wrong'),('annotation_evidence',None)]:
            with self.subTest(field=field): self.assertFalse(verified_label(dict(x,**{field:value})))

    def test_qrels_no_automatic_same_cwe_or_same_source(self):
        a,b=row(1),row(2)
        self.assertEqual(qrel_cases([a],[b])[1],[])
        with self.assertRaises(ValueError):
            qrel_cases([a],[a],[dict(query_id=a['id'],document_id=a['id'],status='verified',reviewer='test',evidence='fixture')])
        with self.assertRaises(ValueError):
            qrel_cases([a],[b],[dict(query_id=a['id'],document_id=b['id'],status='verified',reviewer='',evidence='fixture')])

    def test_qrel_with_affirmative_pair_evidence_and_no_metadata_text_injection(self):
        a,b=row(1),row(2)
        cases,rels,queue=qrel_cases([a],[b],[dict(query_id=a['id'],document_id=b['id'],status='verified',reviewer='fixture reviewer',evidence='fixture proof')])
        self.assertEqual(rels[0]['relevant_document_ids'],[b['id']]);self.assertEqual(rels[0]['relevant_function_ids'],[b['function_id']])
        self.assertEqual(cases[0]['code'],a['code']);self.assertNotIn('code_raw',cases[0]);self.assertEqual(queue,[])
        self.assertEqual(validated_queries(cases,rels,require_evidence=True)[0]['relevant_document_ids'],[b['id']])
        with self.assertRaises(ValueError):
            validated_queries(cases,[dict(rels[0],qrels_evidence=[])],require_evidence=True)
        with self.assertRaises(ValueError):
            validated_queries(cases,[dict(rels[0],relevant_document_ids=[a['id']])])

    def test_signature_needs_explicit_mechanism_and_evidence(self):
        a,b=row(1),row(2)
        a.update(relevance_signature={'cwe':'CWE190'},relevance_evidence='fixture');b.update(relevance_signature=a['relevance_signature'],relevance_evidence='fixture')
        self.assertEqual(qrel_cases([a],[b])[1],[])
        sig={'operation':'fixture operation','input_condition':'fixture input','guard_condition':'fixture guard','mechanism':'fixture mechanism'}
        a['relevance_signature']=sig;b['relevance_signature']=sig
        self.assertEqual(qrel_cases([a],[b])[1][0]['qrels_status'],'source_annotation_verified')

    def test_review_suggestions_do_not_assign_qrels(self):
        a,b=row(1),row(2)
        s,p=prioritized_review([a],[b],[{'id':a['id']}])
        self.assertEqual(len(s),1);self.assertFalse(s[0]['is_qrel']);self.assertIsNone(p[0]['candidate_documents'][0]['positive_relevance'])

    def test_load_rejects_tampered_neutral_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);dataset=root/'dataset.jsonl';metadata=root/'metadata.jsonl'
            data=dict(filename='sample.c',function_name='f',kind='bad',cwe='CWE190',label='fixture',code='void f() {}')
            m={k:v for k,v in data.items() if k!='code'};m['source_file']='family_01.c'
            raw=join_rows([(1,data)],[(1,m)])[0][0]
            write_jsonl(dataset,[data]);write_jsonl(metadata,[m])
            a=dict(raw,group_id='g',split='train',raw_hash=sha256(data['code'].encode()),neutral_hash=sha256('void g() {}'.encode()))
            write_jsonl(root/'row_metadata.jsonl',[a]);write_jsonl(root/'eligible.jsonl',[dict(id=raw['id'],code='tampered')])
            with self.assertRaisesRegex(ValueError,'Neutral code mismatch'):
                load_audited(root,dataset,metadata)

if __name__=='__main__':unittest.main()
