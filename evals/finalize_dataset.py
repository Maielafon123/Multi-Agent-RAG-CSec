"""Build deterministic candidate splits, an evidence-labeled corpus and evaluation inputs.

The offline finalizer never invokes a model. Original code is used solely for
provenance and duplicate checks; only neutralized code enters experiment files.
"""
from __future__ import annotations

import argparse
import csv
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import random
import re
from typing import Iterable

from evals.juliet_audit import (DSU, join_rows, near_pairs, read_jsonl, sha256,
                                stable_id, write_json, write_jsonl)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_AUDIT = ROOT / 'evals/local_juliet'
DEFAULT_OUTPUT = ROOT / 'evals/local_finalized'
VERSION = 'csec-finalized-v1'
STRATA = tuple((f'CWE{x}', kind) for x in (23, 78, 134, 190, 476) for kind in ('bad', 'good'))
EVIDENCE_STATUSES = {'verified', 'source_annotation_verified', 'auto_verified', 'automatic_verified', 'automatically_verified', 'fragment_verified', 'fragment_static_verified'}
SPLITS = ('train','validation','test')
CHECK_FIELDS = ('source_file','family_key','project_id','function_id','document_id','raw_hash','neutral_hash','group_id')


def objects(path: Path) -> list[dict]:
    return [obj for _, obj in read_jsonl(path)]


def index_rows(rows: Iterable[dict], context: str) -> dict[str, dict]:
    indexed = {}
    for row in rows:
        rid = row.get('id', row.get('document_id'))
        if not isinstance(rid,str) or not rid or rid in indexed:
            raise ValueError(f'{context}: missing or duplicate id {rid!r}')
        indexed[rid] = row
    return indexed


def cwe_name(value):
    return str(value).upper().replace('CWE-', 'CWE')


def family_label(value):
    value=cwe_name(value)
    return f'CWE-{int(value[3:])}' if value.startswith('CWE') and value[3:].isdigit() else value


def verified_label(row):
    return (row.get('annotation_status') in EVIDENCE_STATUSES
            and row.get('fragment_targets_verified') is True
            and row.get('cleaned_fragment_targets_verified') is True
            and bool(row.get('neutral_hash')) and row.get('cleaned_neutral_hash')==row.get('neutral_hash')
            and bool(row.get('annotation_evidence'))
            and row.get('expected_decision') in {'vulnerable','false_positive'}
            and row.get('expected_router_cwe') in {*(family_label(x) for x,_ in STRATA), 'unknown'})


def evidence_corpus_row(row):
    if verified_label(row):
        return True
    return (row.get('annotation_status') == 'source_annotation_verified'
            and row.get('source_annotation_decision') == ('vulnerable' if row['kind']=='bad' else 'false_positive')
            and bool(row.get('annotation_evidence')))


def valid_clean_auto_evidence(lab,audit_row,decision,router):
    """Strict schema for the independently run cleaned GCC corroboration."""
    ev=lab.get('cleaned_label_evidence')
    if not isinstance(ev,dict) or ev.get('status')!='corroborated' or ev.get('cleaned_neutral_hash')!=audit_row['neutral_hash']:
        return False
    if lab.get('cleaned_expected_decision')!=decision or family_label(lab.get('cleaned_expected_router_cwe'))!=router:
        return False
    warning=ev.get('cleaned_warning') or {};diag=ev.get('diagnostic_evidence') or {}
    # The current independently checked positive subset uses exactly CWE476.
    return (decision=='vulnerable' and router=='CWE-476'
            and warning.get('cwe')=='CWE-476' and warning.get('warning_option')=='-Wanalyzer-null-dereference'
            and warning.get('path_confined_to_fragment') is True and warning.get('path_depth')==1
            and bool(ev.get('analyzer_version')) and isinstance(diag.get('path_event_evidence'),list)
            and bool(diag['path_event_evidence']) and bool(diag.get('warning_statement_sha256'))
            and bool(diag.get('mechanism_signature_sha256')))


def load_audited(audit_dir, dataset, metadata, labels=None):
    """Validate complete lineage; do not accept unrelated labels or altered code."""
    raw, _ = join_rows(read_jsonl(dataset), read_jsonl(metadata))
    source = index_rows(raw,'raw')
    meta = index_rows(objects(audit_dir/'row_metadata.jsonl'),'audit metadata')
    if set(source) != set(meta):
        raise ValueError('Audit metadata does not account for exactly the source snapshot')
    if (audit_dir/'eligible.jsonl').is_file():
        clean = index_rows(objects(audit_dir/'eligible.jsonl'),'eligible')
    else:
        clean = index_rows((r for s in SPLITS for r in objects(audit_dir/f'{s}.jsonl')),'eligible union')
    expected = {rid for rid,r in meta.items() if r['split'] in SPLITS}
    # The cleaning pipeline may use eligible.jsonl and an independent `eligible`
    # status; in either case require each code entry to be explicitly accepted.
    expected |= {rid for rid,r in meta.items() if r['split']=='eligible'}
    if set(clean) != expected:
        raise ValueError('Audit metadata and eligible code IDs disagree')
    annotations = index_rows(objects(labels),'labels') if labels else {}
    if not set(annotations) <= set(source):
        raise ValueError('Label file has foreign source IDs')
    out = []
    for rid in sorted(clean):
        a, raw, c = meta[rid], source[rid], clean[rid]
        code = c.get('code')
        if not isinstance(code,str) or not code.strip() or sha256(code.encode()) != a['neutral_hash']:
            raise ValueError(f'Neutral code mismatch {rid}')
        if sha256(raw['code'].encode()) != a['raw_hash']:
            raise ValueError(f'Original code mismatch {rid}')
        for f in ('document_id','function_id','project_id','source_dataset','source_file','family_key','filename','cwe','kind'):
            if a[f] != raw[f]:
                raise ValueError(f'Audit lineage mismatch {rid}/{f}')
        if not a.get('group_id'):
            raise ValueError(f'Missing audit group {rid}')
        if a.get('hint_after',0)!=0:
            raise ValueError(f'Eligible code has residual audit label hints {rid}')
        if (cwe_name(a['cwe']),a['kind']) not in STRATA:
            raise ValueError(f'Out-of-scope stratum {rid}')
        lab = annotations.get(rid,{})
        if lab:
            for field in ('document_id','function_id','source_file'):
                if field in lab and lab[field]!=a[field]:
                    raise ValueError(f'Annotation lineage mismatch {rid}/{field}')
            if lab.get('candidate_cwe') and family_label(lab['candidate_cwe'])!=family_label(a['cwe']):
                raise ValueError(f'Annotation candidate CWE mismatch {rid}')
            if lab.get('candidate_decision') and lab['candidate_decision']!=('vulnerable' if a['kind']=='bad' else 'false_positive'):
                raise ValueError(f'Annotation candidate decision mismatch {rid}')
        status = lab.get('annotation_status','needs_review')
        original_status=status
        decision = lab.get('expected_decision')
        router = lab.get('expected_router_cwe')
        evidence = lab.get('evidence') or lab.get('annotation_evidence')
        reason = lab.get('annotation_reason') or 'no independent source evidence'
        # Upstream source-located annotations and isolated-fragment target
        # verification are distinct. Source labels alone may support an
        # exploratory reference corpus, but never a scored query target.
        source_decision=lab.get('source_annotation_decision')
        if status in EVIDENCE_STATUSES and not evidence:
            raise ValueError(f'Missing evidence for claimed confirmed evidence {rid}')
        if status in EVIDENCE_STATUSES and decision is not None and router is not None:
            if decision not in {'vulnerable','false_positive'}:
                raise ValueError(f'Invalid decision {rid}')
            router = family_label(router) if str(router).lower()!='unknown' else router
            if router != (family_label(a['cwe']) if decision=='vulnerable' else 'unknown'):
                raise ValueError(f'Invalid Router target {rid}')
            if (lab.get('fragment_targets_verified') is not True
                or lab.get('cleaned_fragment_targets_verified') is not True
                or lab.get('cleaned_neutral_hash')!=a['neutral_hash']
                or (status=='automatically_verified' and not valid_clean_auto_evidence(lab,a,decision,router))):
                # A definite warning on raw code does not prove its transformed
                # representation. Keep source evidence but demote query targets.
                decision,router=None,None
                status='source_annotation_verified' if source_decision in {'vulnerable','false_positive'} else 'needs_review'
                reason='raw-fragment evidence exists; cleaned target awaits independent corroboration'
            elif decision != ('vulnerable' if a['kind']=='bad' else 'false_positive'):
                status, decision, router = 'needs_review', None, None
                reason = 'source evidence contradicts original candidate class; requires adjudication'
        else:
            decision,router=None,None
        if source_decision is not None and source_decision != ('vulnerable' if a['kind']=='bad' else 'false_positive'):
            status,decision,router='needs_review',None,None
            reason='source annotation conflicts with original class; adjudication required'
        row = dict(a,code=code,code_raw=raw['code'],audit_group_id=a['group_id'],
                   expected_cwe=family_label(a['cwe']),expected_decision=decision,
                   expected_router_cwe=router,annotation_status=status,
                   annotation_reason=reason,annotation_evidence=evidence,
                   label_scope=lab.get('scope',lab.get('label_scope')),
                   label_source=lab.get('source',lab.get('label_source')),
                   source_annotation_decision=source_decision,source_annotation_router_cwe=lab.get('source_annotation_router_cwe'),
                   fragment_targets_verified=bool(decision is not None and router is not None and status in EVIDENCE_STATUSES),
                   raw_fragment_targets_verified=bool(lab.get('fragment_targets_verified')),cleaned_fragment_targets_verified=bool(lab.get('cleaned_fragment_targets_verified')),
                   cleaned_neutral_hash=lab.get('cleaned_neutral_hash'),cleaned_label_evidence=lab.get('cleaned_label_evidence'),label_original_status=original_status,
                   expert_confirmed=bool(lab.get('expert_confirmed')),
                   label_rule=lab.get('rule_id'),relevance_signature=lab.get('relevance_signature'),
                   relevance_evidence=lab.get('relevance_evidence'))
        out.append(row)
    return out, meta


def regroup(rows, all_metadata, audit_dir, guard_floor):
    """Keep every audit component together and conservatively join ambiguous edges.

    Also recompute candidate near pairs on both original and neutral texts. Any
    pair >= guard_floor is kept in one allocation component, including bridges
    via excluded records already observed by the audit.
    """
    all_groups = sorted({r['group_id'] for r in all_metadata.values()})
    dsu=DSU(all_groups)
    ambiguous_path=audit_dir/'ambiguous_near_pairs.csv'
    prior_edges=0
    if ambiguous_path.exists():
        with ambiguous_path.open(encoding='utf-8-sig',newline='') as f:
            for edge in csv.DictReader(f):
                left,right=edge['left_id'],edge['right_id']
                if left not in all_metadata or right not in all_metadata:
                    raise ValueError('Audit ambiguity references unknown ID')
                score=float(edge['similarity'])
                if score+1e-12 >= guard_floor:
                    dsu.union(all_metadata[left]['group_id'],all_metadata[right]['group_id'])
                    prior_edges+=1
    byid={r['id']:r for r in rows}
    exact_fields=('source_file','family_key','project_id','function_id','raw_hash','neutral_hash','neutral_token_hash')
    for field in exact_fields:
        first={}
        for row in rows:
            value=row.get(field)
            if field=='neutral_token_hash' and not value:continue
            if not value:
                raise ValueError(f'Empty lineage field {field}')
            if value in first:
                dsu.union(row['audit_group_id'],first[value])
            else:
                first[value]=row['audit_group_id']
    edges=[]
    for field in ('code_raw','code'):
        for left,right,score in near_pairs(rows,field,guard_floor):
            dsu.union(byid[left]['audit_group_id'],byid[right]['audit_group_id'])
            edges.append((field,left,right,score))
    members=defaultdict(list)
    for gid in all_groups:
        members[dsu.find(gid)].append(gid)
    component={gid:stable_id('allocation',*sorted(gids)) for gids in members.values() for gid in gids}
    grouped=defaultdict(list)
    for row in rows:
        row['group_id']=component[row['audit_group_id']]
        grouped[row['group_id']].append(row)
    return dict(grouped),edges,dict(original_groups=len(all_groups),candidate_groups=len(grouped),
                                    prior_ambiguous_edges_joined=prior_edges,recomputed_near_edges=len(edges),
                                    guard_floor=guard_floor)


def stratum(row):
    return cwe_name(row['cwe']),row['kind']


def str_name(pair):
    return '/'.join(pair)


def coverage(rows):
    counts=Counter(stratum(r) for r in rows)
    labels=Counter(stratum(r) for r in rows if verified_label(r))
    return {str_name(k):{'candidates':counts[k],'evidence_labeled':labels[k]} for k in STRATA}


def has_all_strata(rows):
    return all(x['candidates'] for x in coverage(rows).values())


def choose_allocation(groups, names, ratios, seed):
    """Deterministic multi-start group allocation with class coverage priority.

    Class coverage of train/corpus/validation precedes test; all partitions
    remain group-exclusive. Ratios are secondary, not an excuse to split groups.
    """
    keys=sorted(groups)
    group_counts={g:Counter(stratum(r) for r in groups[g]) for g in keys}
    group_labels={g:Counter(stratum(r) for r in groups[g] if verified_label(r)) for g in keys}
    total=Counter(stratum(r) for rs in groups.values() for r in rs)
    total_labels=Counter(stratum(r) for rs in groups.values() for r in rs if verified_label(r))
    priority=[names.index(n) for n in ('train','validation','retrieval_corpus','test') if n in names]
    def score(counts,labels):
        # lexicographic: cover high-priority candidate strata, then available
        # evidence-backed strata, then match target size/class proportions.
        miss=tuple(sum(counts[i][s]==0 for s in STRATA if total[s]) for i in priority)
        miss_lab=tuple(sum(labels[i][s]==0 for s in STRATA if total_labels[s]) for i in priority)
        ratio_cost=sum(((counts[i][s]-ratios[i]*total[s])/max(1,total[s]))**2 for i in range(len(names)) for s in STRATA if total[s])
        occupied=sum(bool(sum(x.values())) for x in counts)
        return (-occupied,*miss,*miss_lab,ratio_cost)
    rng=random.Random(seed)
    best=None
    for trial in range(96):
        order=list(keys);rng.shuffle(order)
        if trial%3==0:
            order.sort(key=lambda g:-len(groups[g]))
        elif trial%3==1:
            order.sort(key=lambda g:min(sum(group_counts[h][s]>0 for h in keys) for s in group_counts[g]))
        counts=[Counter() for _ in names];labels=[Counter() for _ in names];assign={}
        for g in order:
            proposals=[]
            for i in range(len(names)):
                counts[i].update(group_counts[g]);labels[i].update(group_labels[g])
                proposals.append((score(counts,labels),rng.random(),i))
                counts[i].subtract(group_counts[g]);labels[i].subtract(group_labels[g])
            i=min(proposals)[2];counts[i].update(group_counts[g]);labels[i].update(group_labels[g]);assign[g]=i
        # Local improvements without ever breaking component integrity.
        for _ in range(3):
            changed=False
            for g in order:
                old=assign[g];before=score(counts,labels);best_i=old;best_score=before
                counts[old].subtract(group_counts[g]);labels[old].subtract(group_labels[g])
                for i in range(len(names)):
                    if i==old: continue
                    counts[i].update(group_counts[g]);labels[i].update(group_labels[g]);candidate=score(counts,labels)
                    counts[i].subtract(group_counts[g]);labels[i].subtract(group_labels[g])
                    if candidate<best_score: best_i,best_score=i,candidate
                counts[best_i].update(group_counts[g]);labels[best_i].update(group_labels[g]);assign[g]=best_i
                changed|=best_i!=old
            if not changed:break
        result=(score(counts,labels),tuple(assign[g] for g in keys))
        if best is None or result < best[0]: best=(result,dict(assign))
    assignment=best[1] if best else {}
    return {name:sorted((dict(r,split=name) for g,rs in groups.items() if assignment.get(g)==i for r in rs),key=lambda r:r['id']) for i,name in enumerate(names)}


def leakage_matrix(partitions, edges):
    ids={name:{r['id'] for r in rs} for name,rs in partitions.items()}
    names=list(partitions);result={}
    for i,left in enumerate(names):
        for right in names[i+1:]:
            a,b=partitions[left],partitions[right]
            check={field:len({r[field] for r in a}&{r[field] for r in b}) for field in CHECK_FIELDS}
            check['neutral_token_hash']=len({r['neutral_token_hash'] for r in a if r.get('neutral_token_hash')}&{r['neutral_token_hash'] for r in b if r.get('neutral_token_hash')})
            check['near_pairs']=sum((x in ids[left] and y in ids[right]) or (y in ids[left] and x in ids[right]) for _,x,y,_ in edges)
            result[f'{left}:{right}']=check
    return result


def public_row(row):
    """The code field alone is model input; no raw code/aliases in dataset files."""
    fields=('id','document_id','function_id','project_id','source_dataset','source_file','family_key','group_id','audit_group_id',
            'filename','function_name','cwe','kind','label','split','raw_hash','neutral_hash','neutral_token_hash','code','dataset_line','metadata_line',
            'expected_cwe','expected_router_cwe','expected_decision','annotation_status','annotation_reason','annotation_evidence',
            'label_scope','label_source','label_rule','source_annotation_decision','source_annotation_router_cwe','fragment_targets_verified','raw_fragment_targets_verified','cleaned_fragment_targets_verified','cleaned_neutral_hash','cleaned_label_evidence','label_original_status','expert_confirmed','corpus_status')
    return {k:row.get(k) for k in fields}


def qrel_cases(queries, corpus, adjudications=()):
    """Only affirmative pair-level evidence creates positives.

    `verified` requires a supplied reviewer and evidence. Source-evidence pairs
    require identical *explicit independently checked relevance signatures* and
    supporting evidence on both rows. A category, class or generic annotation
    alone is never sufficient. Missing qrels remain unannotated, not negatives.
    """
    q_index=index_rows(queries,'queries');d_index=index_rows(corpus,'corpus')
    pairs=defaultdict(list); seen=set()
    def add(q,d,status,evidence):
        if (q['id'],d['document_id']) in seen: raise ValueError('Duplicate qrel adjudication')
        seen.add((q['id'],d['document_id']))
        if not verified_label(q) or not verified_label(d):
            raise ValueError('Positive qrel requires evidence-backed query and corpus decision')
        if q['expected_decision']!=d['expected_decision']:
            raise ValueError('qrel does not match Scanner/Critic decision route')
        if any(q[k]==d[k] for k in CHECK_FIELDS) or (q.get('neutral_token_hash') and q.get('neutral_token_hash')==d.get('neutral_token_hash')):
            raise ValueError('qrel overlaps source/duplicate/family/group identity')
        pairs[q['id']].append((d,status,evidence))
    for item in adjudications:
        qid=item.get('query_id', item.get('id'));did=item.get('document_id')
        if qid not in q_index or did not in d_index:
            raise ValueError('Unknown query/document ID in supplied adjudication')
        if item.get('status')!='verified' or not str(item.get('reviewer','')).strip() or not str(item.get('evidence','')).strip():
            raise ValueError('Human qrel adjudication requires reviewer and affirmative evidence')
        add(q_index[qid],d_index[did],'verified',{'reviewer':item['reviewer'],'evidence':item['evidence']})
    # Relevance signatures, if explicitly supplied, must be structured rather
    # than a category or bare text. They are allowed only with both independent
    # evidence records and the exact operation, guard and input conditions.
    def signature(r):
        sig=r.get('relevance_signature')
        if not verified_label(r) or not isinstance(sig,dict) or not r.get('relevance_evidence'):
            return None
        required=('operation','input_condition','guard_condition','mechanism')
        if any(not isinstance(sig.get(k),str) or not sig[k].strip() for k in required): return None
        return (r['expected_decision'],cwe_name(r['cwe']),*(sig[k] for k in required))
    sig_docs=defaultdict(list)
    for d in corpus:
        if (sig:=signature(d)) is not None:sig_docs[sig].append(d)
    for q in queries:
        if (sig:=signature(q)) is None:continue
        for d in sig_docs.get(sig,[]):
            if (q['id'],d['document_id']) in seen:continue
            add(q,d,'source_annotation_verified',dict(signature=q['relevance_signature'],query_evidence=q['relevance_evidence'],document_evidence=d['relevance_evidence']))
    cases=[];qrels=[];queue=[]
    for q in queries:
        positives=sorted(pairs[q['id']],key=lambda p:p[0]['document_id'])
        docs=[d['document_id'] for d,_,_ in positives]; funcs=sorted({d['function_id'] for d,_,_ in positives})
        status=('verified' if positives and all(s=='verified' for _,s,_ in positives) else
                'source_annotation_verified' if positives else 'needs_review')
        evidence=[dict(document_id=d['document_id'],status=s,evidence=e) for d,s,e in positives]
        case=dict(public_row(q),query_source_document_id=q['document_id'],query_source_function_id=q['function_id'],
                  query_origin='independent_candidate',schema_version='csec-eval-v2',
                  relevant_document_ids=docs,relevant_function_ids=funcs,qrels_status=status,qrels_evidence=evidence)
        cases.append(case)
        if positives:
            qrels.append(dict(id=q['id'],query_id=q['id'],relevant_document_ids=docs,relevant_function_ids=funcs,
                              qrels_status=status,qrels_evidence=evidence,completeness='known_positives_only_not_exhaustive'))
        else:
            queue.append(dict(id=q['id'],split=q['split'],document_id=q['document_id'],family_cwe=q['expected_cwe'],
                              expected_decision=q['expected_decision'],annotation_status=q['annotation_status'],
                              reason=('no affirmative relevant independent document evidence' if verified_label(q) else 'query label not independently confirmed')))
    return cases,qrels,queue


def review_signals(row):
    evidence=row.get('annotation_evidence') or {}
    if not isinstance(evidence,dict): evidence={}
    tags={x.get('annotation_sha256') for x in evidence.get('source_comments',[]) if isinstance(x,dict) and x.get('annotation_sha256')}
    calls={x for x in re.findall(r'\b([A-Za-z_]\w*)\s*\(',row['code'])
           if not x.startswith('jx_') and x not in {'if','while','for','switch','sizeof','return','catch'}}
    static=row.get('cleaned_label_evidence') or {}
    diag=static.get('diagnostic_evidence') or {}
    return tags,calls,diag.get('warning_statement_sha256'),diag.get('mechanism_signature_sha256')


def prioritized_review(queries,corpus,queue,max_per_stratum=10,candidate_docs=3):
    """Produce human-review suggestions, never ground-truth labels.

    Use source annotation hash and shared neutralized call identifiers as search
    aids; both are only screening signals. Reviewers must inspect code and
    establish relevant behavior/conditions, not just CWE or a matching hash.
    Round-robin groups to avoid spending review effort on closely related cases.
    """
    pending={q['id'] for q in queue}; available=defaultdict(list)
    for d in corpus:available[stratum(d)].append(d)
    signals={r['id']:review_signals(r) for r in [*queries,*corpus]}
    suggestions=[]
    for q in queries:
        if q['id'] not in pending:continue
        qtags,qcalls,qstatement,qmechanism=signals[q['id']]; options=[]
        for d in available[stratum(q)]:
            if any(q[k]==d[k] for k in CHECK_FIELDS) or (q.get('neutral_token_hash') and q.get('neutral_token_hash')==d.get('neutral_token_hash')): continue
            dtags,dcalls,dstatement,dmechanism=signals[d['id']]
            ctags=sorted(qtags&dtags); ccalls=sorted(qcalls&dcalls)
            same_statement=bool(qstatement and qstatement==dstatement)
            same_mechanism=bool(qmechanism and qmechanism==dmechanism and same_statement)
            if not (ctags or ccalls or same_statement): continue
            options.append(((-int(same_mechanism),-int(same_statement),-len(ctags),-len(ccalls),d['id']),dict(document_id=d['document_id'],function_id=d['function_id'],
                document_source_file=d['source_file'],document_annotation_status=d['annotation_status'],
                shared_source_annotation_hashes=ctags,shared_call_identifiers=ccalls,
                exact_static_statement_hash_match=same_statement,exact_static_full_mechanism_hash_match=same_mechanism,
                signal_only=True,reviewer=None,positive_relevance=None,evidence=None)))
        options.sort(key=lambda t:t[0]); picks=[];picked_groups=set()
        bydoc={d['id']:d for d in available[stratum(q)]}
        for _,option in options:
            gid=bydoc[option['document_id']]['group_id']
            if gid in picked_groups and len(picked_groups)<len(set(d['group_id'] for d in bydoc.values())):continue
            picks.append(option);picked_groups.add(gid)
            if len(picks)>=candidate_docs:break
        if len(picks)<candidate_docs:
            selected={p['document_id'] for p in picks}
            picks.extend(o for _,o in options if o['document_id'] not in selected)
            picks=picks[:candidate_docs]
        suggestions.append(dict(id=q['id'],split=q['split'],candidate_class=q['kind'],family_cwe=q['expected_cwe'],
              group_id=q['group_id'],query_annotation_status=q['annotation_status'],query_source_file=q['source_file'],
              candidate_documents=picks,required_evidence='Confirm fragment target independently; show matching mechanism, relevant operation, input and guard conditions in independent document. CWE/category or annotation hash alone insufficient.',
              is_qrel=False))
    priority=[]
    for name in ('validation','test'):
        for cls,cwe_kind in enumerate(STRATA):
            subset=[x for x in suggestions if x['split']==name and (cwe_name(x['family_cwe']),x['candidate_class'])==cwe_kind]
            subset.sort(key=lambda x:(not bool(x['candidate_documents']),x['query_annotation_status']!='source_annotation_verified',-len(x['candidate_documents']),x['id']))
            grouped=defaultdict(list)
            for x in subset:grouped[x['group_id']].append(x)
            ordered_groups=sorted(grouped,key=lambda g:(not bool(grouped[g][0]['candidate_documents']),grouped[g][0]['id']))
            count=0
            while count<max_per_stratum and ordered_groups:
                for g in list(ordered_groups):
                    if count>=max_per_stratum:break
                    priority.append(grouped[g].pop(0)); count+=1
                    if not grouped[g]:ordered_groups.remove(g)
    return suggestions,priority


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_outputs(audit_dir, dataset, metadata, label_path, out, seed=42, guard_floor=.80, adjudication_path=None):
    if not 0 < guard_floor <= 1:
        raise ValueError('guard floor must be within (0,1]')
    if out.resolve()==audit_dir.resolve() or out.resolve() in {dataset.parent.resolve(),metadata.parent.resolve()}:
        raise ValueError('Output directory must not overwrite audit/source files')
    # Never overwrite previously frozen or manually edited generated artifacts.
    if out.exists() and any(out.iterdir()):
        raise ValueError('Output directory is not empty; choose a fresh directory')
    rows,all_metadata=load_audited(audit_dir,dataset,metadata,label_path)
    if not rows: raise ValueError('No eligible code rows; run cleaning audit first')
    groups,edges,group_report=regroup(rows,all_metadata,audit_dir,guard_floor)
    strict=choose_allocation(groups,('train','validation','test','retrieval_corpus'),(.50,.15,.15,.20),seed)
    strict_all_classes=all(has_all_strata(rs) for rs in strict.values())
    strict_confirmed=all(all(v['evidence_labeled'] for v in coverage(rs).values()) for rs in strict.values())
    strict_matrix=leakage_matrix(strict,edges)
    if strict_all_classes and strict_confirmed:
        partitions=strict; policy='four_way_group_exclusive'
    else:
        partitions=choose_allocation(groups,SPLITS,(.70,.15,.15),seed)
        partitions['retrieval_corpus']=[dict(r,split='retrieval_corpus') for r in partitions['train']]
        policy='train_is_retrieval_corpus_candidates_due_to_independent_component_shortage'
    candidate_corpus=partitions['retrieval_corpus']
    corpus=[dict(r,corpus_status='fragment_target_evidence' if verified_label(r) else 'source_annotation_verified_fragment_unconfirmed') for r in candidate_corpus if evidence_corpus_row(r)]
    measured={**partitions,'retrieval_corpus':corpus}
    matrix=leakage_matrix(measured,edges)
    disjoint=all(not any(counts.values()) for pair,counts in matrix.items() if pair!='train:retrieval_corpus')
    if not disjoint: raise ValueError('Detected eval/training/index duplicate overlap; no files generated')
    if policy=='four_way_group_exclusive' and any(matrix['train:retrieval_corpus'].values()):
        raise ValueError('Four-way policy unexpectedly overlaps train/corpus')
    if any(any(c.values()) for c in strict_matrix.values()):
        raise ValueError('Four-way diagnostic overlaps; invalid grouping')
    q_all=[r for split in ('validation','test') for r in partitions[split]]
    adjudications=objects(adjudication_path) if adjudication_path else []
    cases,qrels,queue=qrel_cases(q_all,corpus,adjudications)
    case_split={r['id']:r['split'] for r in cases}
    file_rows={}
    for name in SPLITS:
        file_rows[f'{name}.jsonl']=[public_row(r) for r in partitions[name]]
        file_rows[f'{name}_labeled.jsonl']=[public_row(r) for r in partitions[name] if verified_label(r)]
    file_rows['retrieval_corpus.jsonl']=[public_row(r) for r in corpus]
    file_rows['retrieval_corpus_candidates.jsonl']=[public_row(r) for r in candidate_corpus]
    for name in ('validation','test'):
        file_rows[f'{name}_cases.jsonl']=[r for r in cases if r['split']==name]
        file_rows[f'{name}_labeled_cases.jsonl']=[r for r in cases if r['split']==name and verified_label(r)]
        file_rows[f'{name}_qrels.jsonl']=[r for r in qrels if case_split[r['id']]==name]
    suggestions,priority=prioritized_review(q_all,corpus,queue)
    file_rows['qrels_review_queue.jsonl']=suggestions
    file_rows['priority_review_queue.jsonl']=priority
    label_fields=('id','document_id','function_id','split','annotation_status','annotation_reason','annotation_evidence','label_scope','label_source','source_annotation_decision','source_annotation_router_cwe','fragment_targets_verified','raw_fragment_targets_verified','cleaned_fragment_targets_verified','cleaned_neutral_hash','cleaned_label_evidence','label_original_status','expert_confirmed')
    labeled_rows=[r for s in SPLITS for r in partitions[s]]
    if policy=='four_way_group_exclusive': labeled_rows+=candidate_corpus
    file_rows['router_labels.jsonl']=[dict({k:r.get(k) for k in label_fields},expected_cwe=r['expected_cwe'],expected_router_cwe=r['expected_router_cwe']) for r in labeled_rows]
    file_rows['decider_labels.jsonl']=[dict({k:r.get(k) for k in label_fields},expected_decision=r['expected_decision']) for r in labeled_rows]
    file_rows['label_review_queue.jsonl']=[dict({k:r.get(k) for k in label_fields},expected_cwe=r['expected_cwe'],candidate_decision=('vulnerable' if r['kind']=='bad' else 'false_positive')) for r in labeled_rows if not verified_label(r)]
    file_rows['strict_four_way_assignment.jsonl']=[dict(id=r['id'],split=s,group_id=r['group_id']) for s,rs in strict.items() for r in rs]
    # Full source accounting: one row per raw/audit record; no raw code copied.
    assignment={r['id']:s for s in SPLITS for r in partitions[s]}
    if policy=='four_way_group_exclusive':assignment.update({r['id']:'retrieval_corpus' for r in candidate_corpus})
    corpus_ids={r['id'] for r in corpus}
    file_rows['source_accounting.jsonl']=[dict(id=rid,document_id=a['document_id'],function_id=a['function_id'],
            source_file=a['source_file'],dataset_line=a['dataset_line'],metadata_line=a['metadata_line'],
            audit_status=a['split'],final_status=assignment.get(rid,a['split']),representative_id=a.get('representative_id'),
            exclusion_reason=None if rid in assignment else a.get('exclusion_reasons',a.get('annotation_reason')),
            in_retrieval_corpus=rid in corpus_ids) for rid,a in sorted(all_metadata.items())]
    mechanism_groups=defaultdict(set)
    for r in rows:
        if verified_label(r):
            diag=(r.get('cleaned_label_evidence') or {}).get('diagnostic_evidence') or {}
            key=diag.get('warning_statement_sha256'),diag.get('mechanism_signature_sha256')
            if all(key):mechanism_groups[key].add(r['group_id'])
    static_relevance_screen=dict(n_unique_confirmed_statement_mechanism_signatures=len(mechanism_groups),
            n_signatures_across_independent_groups=sum(len(gids)>1 for gids in mechanism_groups.values()),
            not_pairwise_ground_truth=True)
    split_report={s:{'n_candidates':len(partitions[s]),'n_evidence_labeled':sum(verified_label(r) for r in partitions[s]),'coverage':coverage(partitions[s])} for s in SPLITS}
    corpus_report={'n_candidates':len(candidate_corpus),'n_source_annotated_or_fragment_labeled':len(corpus),'n_fragment_evidence_labeled':sum(verified_label(r) for r in corpus),'coverage_candidates':coverage(candidate_corpus),'coverage_indexable':coverage(corpus)}
    qrel_report={s:{'n_queries':sum(c['split']==s for c in cases),'n_with_positive_evidence':sum(case_split[r['id']]==s for r in qrels),
                    'n_unannotated':sum(r['split']==s for r in queue),'n_expert_positive_queries':sum(case_split[r['id']]==s and r['qrels_status']=='verified' for r in qrels)} for s in ('validation','test')}
    report=dict(version=VERSION,policy=policy,grouping=group_report,splits=split_report,retrieval_corpus=corpus_report,
                checked_eval_intersections_zero=disjoint,intersections=matrix,
                intentional_train_corpus_overlap=policy!='four_way_group_exclusive',
                strict_four_way=dict(all_candidate_strata=strict_all_classes,all_evidence_labeled_strata=strict_confirmed,
                    sizes={s:len(rs) for s,rs in strict.items()},coverage={s:coverage(rs) for s,rs in strict.items()},intersections=strict_matrix),
                components_per_stratum={str_name(k):sum(any(stratum(r)==k for r in rs) for rs in groups.values()) for k in STRATA},
                source_records=len(all_metadata),unique_candidate_records=len(rows),excluded_records=len(all_metadata)-len(rows),
                qrels=qrel_report,static_relevance_screen=static_relevance_screen,review_priority=dict(n_queries=len(priority),n_queries_with_suggestions=sum(bool(x['candidate_documents']) for x in priority),signals_only=True), frozen_test=False,ready_for_expert_final_comparison=False,
                has_exploratory_validation=bool(corpus and any(verified_label(r) for r in partitions['validation'])),
                limitations=['The test is a locked candidate snapshot, not an independently reviewed frozen test.',
                             'Near-duplicate results are bounded by token-shingle method and guard floor, not proof of semantic independence.',
                             'Only independently supported fragment targets enter labeled query subsets; upstream source annotations are not expert adjudication and may support an exploratory retrieval reference corpus only.',
                             'Unannotated qrels are not negatives; retrieval metrics must not score them.',
                             'No cross-source leakage assessment: this bundle uses only the supplied Juliet snapshot.',
                             'No live Qdrant inspection or actual model quality claim.'])
    out.mkdir(parents=True,exist_ok=True)
    for name,rs in file_rows.items():write_jsonl(out/name,rs)
    write_json(out/'leakage_report.json',report)
    inputs={'dataset':digest(dataset),'metadata':digest(metadata),'audit_metadata':digest(audit_dir/'row_metadata.jsonl'),
            'audit_report':digest(audit_dir/'audit_report.json'), 'labels':digest(label_path) if label_path else None,
            'adjudications':digest(adjudication_path) if adjudication_path else None}
    eligible_path=audit_dir/'eligible.jsonl'
    if eligible_path.is_file(): inputs['eligible_code']=digest(eligible_path)
    else:inputs.update({f'audit_{s}':digest(audit_dir/f'{s}.jsonl') for s in SPLITS})
    inputs['finalizer_code']=digest(Path(__file__))
    audit_manifest=audit_dir/'manifest.json'
    if audit_manifest.exists(): inputs['audit_manifest']=digest(audit_manifest)
    manifest={'version':VERSION,'base_pr12':'93dddfe6d17409daad998dd27d267e7dfe872f29','inputs_sha256':inputs,
              'seed':seed,'guard_floor':guard_floor,'policy':policy,'frozen_test':False,
              'files':{p.name:{'sha256':digest(p),'n_rows':len(file_rows[p.name]) if p.name in file_rows else None} for p in sorted(out.iterdir())},
              'model_input_field':'code; metadata is provenance only',
              'corpus_sha256':digest(out/'retrieval_corpus.jsonl'),'candidate_test_sha256':digest(out/'test_cases.jsonl')}
    write_json(out/'manifest.json',manifest)
    return report,manifest


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit-dir',type=Path,default=DEFAULT_AUDIT)
    parser.add_argument('--dataset',type=Path,default=ROOT/'data/dataset.jsonl')
    parser.add_argument('--metadata',type=Path,default=ROOT/'data/metadata_balanced.jsonl')
    parser.add_argument('--labels',type=Path)
    parser.add_argument('--adjudications',type=Path)
    parser.add_argument('--output-dir',type=Path,default=DEFAULT_OUTPUT)
    parser.add_argument('--seed',type=int,default=42)
    parser.add_argument('--guard-floor',type=float,default=.80)
    a=parser.parse_args()
    try:
        report,_=write_outputs(a.audit_dir,a.dataset,a.metadata,a.labels,a.output_dir,a.seed,a.guard_floor,a.adjudications)
    except (ValueError,OSError) as exc:
        parser.exit(2,f'Finalization blocked: {exc}\n')
    print(json.dumps({key:report[key] for key in ('policy','splits','retrieval_corpus','qrels','checked_eval_intersections_zero','frozen_test')},ensure_ascii=False,indent=2))


if __name__=='__main__':main()
