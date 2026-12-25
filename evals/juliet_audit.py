"""Offline, non-destructive Juliet audit and candidate group-disjoint splits."""
from __future__ import annotations
import argparse
from collections import Counter,defaultdict
import csv
import hashlib
import json
import math
from pathlib import Path,PurePosixPath
import random
import re
import sys

VERSION="juliet-audit-v2"
SCHEMA_VERSION="csec-eval-v2"
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/"evals/local_juliet"
EXPECTED_BLOB="15ef7c8af104e33e80da67f3cefeaa23dfa0659a"
EXPECTED=dict(n_rows=4111,bad=1741,good=2370,n_unique_code=3554,n_metadata=4740,function_hints=4111,
              explicit_cwe_in_code=1750,mixed_legacy_groups=79,mixed_legacy_rows=489,exact_cross_family_groups=264)
CWE_RE=re.compile(r"CWE[-_]?\d+",re.I)
HINT_RE=re.compile(r"good|bad|CWE[-_]?\d+",re.I)
# Explicit answer labels are also blocked when they occur in model-visible text.
# Keep semantically meaningful API names and literals; unresolved cues require review.
ANSWER_RE=re.compile(r"(?<![A-Za-z0-9])(?:vulnerable|false[_ -]?positive|safe[_ -]?example|true[_ -]?positive)(?![A-Za-z0-9])",re.I)
JULIET_ID_RE=re.compile(r"^(?:CWE\d+|(?:good|bad)(?:$|[A-Z0-9_]))")
VARIANT_RE=re.compile(r"_[0-9]{2}[a-z]?$",re.I)
# Literal and C/C++ punctuator boundaries matter: e.g. + + is not ++.
LEX=re.compile(r"//[^\n]*|/\*[\s\S]*?\*/|(?:u8|u|U|L)?(?:\"(?:\\[\s\S]|[^\"\\])*\"|'(?:\\[\s\S]|[^'\\])*')|[A-Za-z_]\w*|(?:\d|\.\d)(?:[eEpP][+-]|[A-Za-z0-9_.])*|>>=|<<=|<=>|->\*|\.\.\.|##|::|\.\*|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||[+=\-*/%&|^]=|[^\s]")
IDENT=re.compile(r"[A-Za-z_]\w*\Z")
NEAR_TOKEN=re.compile(r"[A-Za-z_]\w*|0x[0-9A-Fa-f]+|\d+|==|!=|<=|>=|&&|\|\||[-+*/%&|^<>]=?|[^\s]")
SPLITS=("train","validation","test")
RATIOS=(.7,.15,.15)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def stable_id(prefix,*parts):
    # Match the existing ingest ID contract without importing Qdrant/LangChain.
    return prefix+"_"+sha256("\x1f".join(str(p or "") for p in parts).encode())[:24]


def normalized_code_for_id(code):
    return "\n".join(line.rstrip() for line in code.replace("\r\n","\n").replace("\r","\n").split("\n")).strip()


def family_key(source_file):
    return VARIANT_RE.sub("",PurePosixPath(source_file.replace("\\","/").strip()).stem).lower()


def read_jsonl(path):
    records=[]
    with path.open(encoding="utf-8") as f:
        for i,line in enumerate(f,1):
            try:
                obj=json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{i}: invalid JSON ({exc.msg})") from exc
            if not isinstance(obj,dict):
                raise ValueError(f"{path}:{i}: JSON object required")
            records.append((i,obj))
    return records


def validated_index(records,fields,origin):
    index={}
    for lineno,row in records:
        missing=[key for key in fields if not isinstance(row.get(key),str) or not row[key].strip()]
        if missing:
            raise ValueError(f"{origin}:{lineno}: missing/invalid {missing}")
        if row["kind"] not in {"good","bad"} or not re.fullmatch(r"CWE\d+",row["cwe"]):
            raise ValueError(f"{origin}:{lineno}: invalid kind/CWE")
        filename=row["filename"]
        if filename in index:
            raise ValueError(f"{origin}:{lineno}: duplicate filename {filename}")
        index[filename]=(lineno,row)
    return index


def join_rows(dataset,metadata):
    """Join by filename, preserving original line numbers and stable IDs."""
    common=("filename","cwe","function_name","kind","label")
    data=validated_index(dataset,(*common,"code"),"dataset")
    meta=validated_index(metadata,(*common,"source_file"),"metadata")
    result=[]
    for filename in sorted(data):
        data_line,row=data[filename]
        if filename not in meta:
            raise ValueError(f"Dataset row {data_line}: no metadata for {filename}")
        meta_line,other=meta[filename]
        for field in common:
            if row[field]!=other[field]:
                raise ValueError(f"Inconsistent {field} for {filename}: dataset:{data_line} metadata:{meta_line}")
        source_file=other["source_file"].replace("\\","/")
        family=family_key(source_file)
        if not family:
            raise ValueError(f"No family for {filename}")
        fid=stable_id("function","juliet",other["source_file"],filename,row["function_name"])
        doc=stable_id("document",fid,row["kind"],normalized_code_for_id(row["code"]))
        result.append(dict(row,dataset_line=data_line,metadata_line=meta_line,source_dataset="juliet",
                           source_file=source_file,family_key=family,project_id=stable_id("project","juliet",family),
                           function_id=fid,document_id=doc,id=doc))
    if len({r["id"] for r in result})!=len(result):
        raise ValueError("Nonunique stable document IDs")
    return sorted(result,key=lambda r:r["id"]),len(set(meta)-set(data))


def legacy_normalize(code,name):
    return re.subn(r"(?<!\w)"+re.escape(name)+r"(?=\s*\()","FUNCTION",code,count=1)


def label_hint(token):
    return bool(HINT_RE.search(token) or ANSWER_RE.search(token))


def _whitespace_only(text):
    # C translation phase 3 replaces comments with whitespace. Keep newline
    # positions and avoid joining adjacent tokens (a/**/b is not ab).
    return "".join(c if c in "\r\n" else " " for c in text)


def _safe_directives(code, matches):
    """Allow only balanced, literal platform guards present in Juliet.

    We do not rewrite directives, macros, raw strings, or splice/trigraph
    input. A generic preprocessor parser is not part of this lexical audit.
    """
    protected=[(m.start(),m.end()) for m in matches if m.group().startswith(("//","/*","\"","'"))]
    depth=0
    for m in re.finditer(r"(?m)^[ \t]*#([^\n]*)",code):
        hash_pos=code.index("#",m.start(),m.end())
        if any(a<=hash_pos<b for a,b in protected):
            continue
        directive=m.group(1).strip()
        if re.fullmatch(r"(?:ifdef|ifndef)\s+_WIN32",directive):
            depth+=1
        elif directive=="endif" and depth:
            depth-=1
        else:
            return False
    return depth==0


def _body_is_complete(tokens, name):
    """Structural completeness only; not a C/C++ compiler or semantic proof."""
    stack=[]
    close={")":"(","]":"[","}":"{"}
    for t in tokens:
        if t in close.values():stack.append(t)
        elif t in close:
            if not stack or stack.pop()!=close[t]:return False
    if stack or not tokens or tokens[-1]!="}":return False
    for i in range(len(tokens)-1):
        if tokens[i]!=name or tokens[i+1]!="(":continue
        depth=1
        j=i+2
        while j<len(tokens) and depth:
            depth+=int(tokens[j]=="(")-int(tokens[j]==")")
            j+=1
        if not depth and j<len(tokens) and tokens[j]=="{":return True
    return False


def _provably_local_names(tokens, function_name):
    """Recognize a limited subset of single built-in-type local declarations.

    No external linkage, class members, parameters, macro rewriting, inferred
    typedefs or shadowing. Other label-carrying symbols remain review items.
    """
    builtin={"int","char","short","long","float","double","bool","wchar_t","signed","unsigned",
             "size_t","int64_t","int32_t","uint64_t","uint32_t"}
    qualifiers={"const","volatile","static","register","*"}
    starts={"{",";"}
    # Only an unambiguous single declaration inside a lexical block. Do not
    # treat arbitrary C++ reference/member syntax as a local declaration.
    result=set()
    for i,t in enumerate(tokens):
        if t==function_name or not IDENT.fullmatch(t) or not JULIET_ID_RE.match(t):continue
        if i+1>=len(tokens) or tokens[i+1] not in {"=",";"}:continue
        j=i-1
        while j>=0 and tokens[j] in builtin|qualifiers:j-=1
        spec=tokens[j+1:i]
        if not spec or not any(x in builtin for x in spec) or j<0 or tokens[j] not in starts:continue
        if "static" in spec:continue # static duration/linkage and macro interactions conservatively excluded
        positions=[k for k,x in enumerate(tokens) if x==t]
        if any(k<i or (k>0 and tokens[k-1] in {".","->","::"}) for k in positions):continue
        # All uses must be inside the declaring block, no reuse in sibling scopes.
        scope=0
        for k in range(i+1,len(tokens)):
            if tokens[k]=="{":scope+=1
            elif tokens[k]=="}":
                if scope==0:break
                scope-=1
        else:continue
        if any(pos>=k for pos in positions):continue
        # Do not silently rewrite an independently shadowed declaration.
        if any(pos!=i and pos>0 and tokens[pos-1] in builtin|qualifiers for pos in positions):continue
        result.add(t)
    return result


def neutralize(code,function_name):
    """Lexical projection with conservative scope and literal safeguards.

    Uncertain additional labels are left visible and excluded (not replaced
    by a misleading anonymous external call). In comments only, blank labels
    are stripped without changing token separation or line count.
    """
    matches=list(LEX.finditer(code))
    tokens=[m.group() for m in matches]
    before=sum(label_hint(t) for t in tokens)
    if re.search(r'(?:u8|u|U|L)?R"|\\\r?\n|\?\?[=/\'()!<>-]',code):
        return code,{},["preprocessor_or_raw_string_needs_review"],before,before
    if not _safe_directives(code,matches):
        return code,{},["preprocessor_or_raw_string_needs_review"],before,before
    if any(t in {"__func__","__FUNCTION__","__PRETTY_FUNCTION__","__FUNCSIG__","__LINE__","__FILE__"} for t in tokens):
        return code,{},["symbol_or_line_sensitive_builtin"],before,before
    if any(t in {'"',"'"} for t in tokens) or any(m.group()=="/" and code[m.start():m.start()+2]=="/*" for m in matches):
        return code,{},["unsupported_or_incomplete_lexing"],before,before
    semantic=[t for t in tokens if not t.startswith(("//","/*"))]
    if not _body_is_complete(semantic,function_name):
        return code,{},["incomplete_function_structure"],before,before
    # Main declaration occurs once in this snapshot. Reject ambiguous repeated
    # or member-qualified names rather than guessing linkage/shadowing.
    positions=[i for i,t in enumerate(semantic) if t==function_name]
    if len(positions)!=1 or (positions[0] and semantic[positions[0]-1] in {".","->","::"}):
        return code,{},["function_symbol_scope_needs_review"],before,before
    # Digraph spellings can express preprocessing/brace tokens; do not make
    # lexical-equivalence claims about unsupported spellings.
    if re.search(r"%:|<:|:>|<%|%>",code):
        return code,{},["unsupported_digraph_needs_review"],before,before
    local=_provably_local_names(semantic,function_name) if "#" not in semantic else set()
    used={t for t in tokens if IDENT.fullmatch(t)}
    aliases={}
    pieces=[]
    pos=after=0
    flags=set()
    for m in matches:
        token=m.group()
        pieces.append(code[pos:m.start()]);pos=m.end()
        if token.startswith(("//","/*")):
            token=_whitespace_only(token)
        elif IDENT.fullmatch(token) and (token==function_name or token in local):
            if token not in aliases:
                i=len(aliases)
                while f"jx_{i}" in used:i+=1
                aliases[token]=f"jx_{i}";used.add(aliases[token])
            token=aliases[token]
        elif IDENT.fullmatch(token) and label_hint(token):
            flags.add("other_identifier_scope_needs_review")
        pieces.append(token)
        after+=int(label_hint(token))
    pieces.append(code[pos:])
    if function_name not in aliases:flags.add("function_identifier_not_found")
    if after:flags.add("residual_hint_in_unmodified_text")
    result="".join(pieces)
    # Verify the projection token-by-token: comment removal plus an injective
    # map of exact identifier tokens, never a global string replacement.
    expected=[aliases.get(t,t) for t in semantic]
    actual=[m.group() for m in LEX.finditer(result)]
    if expected!=actual:return code,{},["token_projection_mismatch"],before,before
    return result,aliases,sorted(flags),before,after


def canonical_tokens(code):
    """A conservative comparison view. Retain preprocessor row boundaries."""
    tokens=[];last_line=0
    has_directives=bool(re.search(r"(?m)^[ \t]*#",code))
    for m in LEX.finditer(code):
        t=m.group()
        if t.startswith(("//","/*")):continue
        line=code.count("\n",0,m.start())
        if line!=last_line and has_directives:
            tokens.append("<line-boundary>")
        last_line=line
        tokens.append(t)
    return tuple(tokens)


def candidate_target(row):
    # A deduplication consistency key, NOT verified Router/Decider ground truth.
    return (row["kind"],row["cwe"] if row["kind"]=="bad" else "unknown")


def target_conflicts(groups):
    return [g for g in groups.values() if len({candidate_target(r) for r in g})>1]


class DSU:
    def __init__(self,keys):
        self.parents={k:k for k in keys}
        self.sizes={k:1 for k in keys}
    def find(self,key):
        while self.parents[key]!=key:
            self.parents[key]=self.parents[self.parents[key]]
            key=self.parents[key]
        return key
    def union(self,a,b):
        a,b=self.find(a),self.find(b)
        if a==b:return
        if self.sizes[a]<self.sizes[b] or (self.sizes[a]==self.sizes[b] and a>b):
            a,b=b,a
        self.parents[b]=a
        self.sizes[a]+=self.sizes[b]


def grouped(rows,key):
    result=defaultdict(list)
    for row in rows:
        result[key(row)].append(row)
    return result


def conflicting(groups):
    return [g for g in groups.values() if len({r["kind"] for r in g})>1]


def add_groups(dsu,groups):
    for group in groups.values():
        for row in group[1:]:
            dsu.union(group[0]["id"],row["id"])


def shingles(code,width=5):
    tokens=NEAR_TOKEN.findall(code)
    return {tuple(tokens[i:i+width]) for i in range(len(tokens)-width+1)} if len(tokens)>=width else {tuple(tokens)}


def near_pairs(rows,field,floor):
    """Lossless prefix/length filter for Jaccard >= floor; then exact score.
    Counts are unique-text representative pairs, not all record pairs.
    """
    reps=[g[0] for _,g in sorted(grouped(rows,lambda r:r[field]).items())]
    docs=[(r["id"],shingles(r[field])) for r in reps]
    counts=Counter(token for _,tokens in docs for token in tokens)
    vocab={token:i for i,token in enumerate(sorted(counts,key=lambda x:(counts[x],x)))}
    docs=[(rid,{vocab[t] for t in ts}) for rid,ts in docs]
    docs.sort(key=lambda pair:(len(pair[1]),pair[0]))
    postings=defaultdict(list)
    for i,(rid,ts) in enumerate(docs):
        minimum=math.ceil(floor*len(ts)-1e-12)
        prefix=sorted(ts)[:len(ts)-minimum+1]
        matches={j for token in prefix for j in postings[token]}
        for j in sorted(matches):
            other_id,other=docs[j]
            if len(other)<minimum:continue
            inter=len(ts&other)
            union=len(ts)+len(other)-inter
            score=inter/union if union else 1.
            if score+1e-12>=floor:
                yield rid,other_id,score
        for token in prefix:postings[token].append(i)


def choose_splits(groups,seed):
    """Whole-component allocation: favor train then validation coverage, then size.

    The priority allows comparison on a broad validation even when a class
    has fewer independent components than splits. Report shortages explicitly.
    """
    strata=Counter((r["cwe"],r["kind"]) for rows in groups.values() for r in rows)
    totals=[Counter() for _ in SPLITS]
    sizes=[0 for _ in SPLITS]
    total=sum(strata.values())
    rng=random.Random(seed)
    tie={group:rng.random() for group in sorted(groups)}
    assignment={}
    for group,rows in sorted(groups.items(),key=lambda item:(-len(item[1]),tie[item[0]],item[0])):
        counts=Counter((r["cwe"],r["kind"]) for r in rows)
        def delta(i):
            ratio=RATIOS[i]
            coverage_reward=(3,2,1)[i]*sum(totals[i][s]==0 for s in counts)
            size_cost=sum((((totals[i][s]+n)-ratio*strata[s])**2-(totals[i][s]-ratio*strata[s])**2)/max(1,strata[s])**2 for s,n in counts.items())+(((sizes[i]+len(rows)-ratio*total)**2-(sizes[i]-ratio*total)**2)/max(1,total)**2)
            return size_cost-coverage_reward
        chosen=min(range(3),key=lambda i:(delta(i),i))
        totals[chosen].update(counts)
        sizes[chosen]+=len(rows)
        assignment[group]=SPLITS[chosen]
    return assignment


def distribution(rows):
    return dict(sorted(Counter(r["cwe"]+"/"+r["kind"] for r in rows).items()))


def exclusion_stats(rows,excluded):
    def stats(key):
        total=Counter(key(r) for r in rows)
        rejected=Counter(key(r) for r in rows if r["id"] in excluded)
        return {k:dict(total=v,excluded=rejected[k],fraction=rejected[k]/v) for k,v in sorted(total.items())}
    return dict(by_class=stats(lambda r:r["cwe"]+"/"+r["kind"]),by_source=stats(lambda r:r["source_dataset"]),
                by_source_file=stats(lambda r:r["source_file"]),by_component=stats(lambda r:r["group_id"]))


def check_qrels(queries,corpus):
    """Static corpus presence and coverage, not semantic relevance or live index."""
    doc_ids={r["document_id"] for r in corpus}
    fn_ids={r["function_id"] for r in corpus}
    details=[]
    for case in queries:
        docs=set(case.get("relevant_document_ids") or [])
        funcs=set(case.get("relevant_function_ids") or [])
        missing_docs=docs-doc_ids
        missing_funcs=funcs-fn_ids
        details.append(dict(id=case["id"],query_source_function_id=case.get("query_source_function_id"),
                            annotated=bool(docs or funcs),missing_document_ids=sorted(missing_docs),
                            missing_function_ids=sorted(missing_funcs),covered=bool((docs or funcs) and not missing_docs and not missing_funcs)))
    covered=sum(r["covered"] for r in details)
    return dict(n_queries=len(queries),n_annotated=sum(r["annotated"] for r in details),
                n_unannotated=sum(not r["annotated"] for r in details),n_covered=covered,
                coverage=covered/len(queries) if queries else None,
                n_with_missing_ids=sum(bool(r["missing_document_ids"] or r["missing_function_ids"]) for r in details),
                index_verified=False,details=details)


def audit(rows,metadata_count,seed=42,near_threshold=.85,ambiguous_floor=.80):
    if not 0<ambiguous_floor<=near_threshold<=1:
        raise ValueError("Require 0 < ambiguous floor <= near threshold <= 1")
    rows=sorted([dict(r) for r in rows],key=lambda r:r["id"])
    by_id={r["id"]:r for r in rows}
    excluded=defaultdict(set)
    queue_groups=defaultdict(set)
    legacy_missing=0
    for r in rows:
        legacy,n=legacy_normalize(r["code"],r["function_name"])
        legacy_missing+=int(n==0)
        code,aliases,flags,before,after=neutralize(r["code"],r["function_name"])
        r.update(legacy_text=legacy,raw_hash=sha256(r["code"].encode()),neutral_code=code,
                 neutral_hash=sha256(code.encode()),neutral_token_hash=sha256(json.dumps(canonical_tokens(code),ensure_ascii=False,separators=(",",":")).encode()),
                 neutral_aliases=aliases,hint_before=before,hint_after=after,
                 comments_removed=sum(m.group().startswith(("//","/*")) for m in LEX.finditer(r["code"]))-sum(m.group().startswith(("//","/*")) for m in LEX.finditer(code)),
                 representative_id=r["id"])
        for flag in flags:excluded[r["id"]].add(flag)
    raw=grouped(rows,lambda r:r["code"])
    legacy=grouped(rows,lambda r:r["legacy_text"])
    neutral=grouped(rows,lambda r:r["neutral_code"])
    canonical=grouped(rows,lambda r:r["neutral_token_hash"])
    for reason,gs in [("legacy_mixed_kind",legacy),("neutral_mixed_kind",neutral),("raw_mixed_kind",raw),("canonical_mixed_kind",canonical)]:
        for group in conflicting(gs):
            gid=stable_id("review",reason,*(r["id"] for r in group))
            for r in group:
                excluded[r["id"]].add(reason)
                queue_groups[r["id"]].add(gid)
        # Same model-visible code with more than one candidate vulnerable CWE
        # is ambiguous even if both metadata kinds are bad. Good metadata
        # across family CWE is not a Router conflict (candidate target unknown).
        for group in target_conflicts(gs):
            if len({r["kind"] for r in group})>1:continue # already accounted above
            reason_cwe=reason.replace("mixed_kind","mixed_vulnerable_cwe")
            gid=stable_id("review",reason_cwe,*(r["id"] for r in group))
            for r in group:
                excluded[r["id"]].add(reason_cwe)
                queue_groups[r["id"]].add(gid)
    # Exact canonical model-input duplicates with the same candidate target:
    # retain one stable representative, preserve every original metadata row.
    # Never collapse merely similar or contradictory examples: those require
    # evidence or remain usable hard-negative candidates within their group.
    duplicate_groups=0
    for group in canonical.values():
        candidates=[r for r in group if r["id"] not in excluded]
        if len(candidates)<2:continue
        if len({candidate_target(r) for r in candidates})!=1:continue
        duplicate_groups+=1
        representative=min(candidates,key=lambda r:r["id"])["id"]
        for r in candidates:
            r["representative_id"]=representative
            if r["id"]!=representative:excluded[r["id"]].add("exact_same_candidate_target_duplicate")
    dsu=DSU(by_id)
    for gs in [grouped(rows,lambda r:r["source_file"]),grouped(rows,lambda r:r["family_key"]),
               raw,legacy,neutral,canonical,grouped(rows,lambda r:r["function_id"])]:
        add_groups(dsu,gs)
    confirmed,ambiguous=[],[]
    for field in ("code","neutral_code"):
        for a,b,score in near_pairs(rows,field,ambiguous_floor):
            if score+1e-12>=near_threshold:
                dsu.union(a,b);confirmed.append((field,a,b,score))
            else:
                # Conservative isolation: even undecided near pairs below the
                # main threshold cannot cross an eval split. No label inference.
                dsu.union(a,b);ambiguous.append((field,a,b,score))
    components=grouped(rows,lambda r:dsu.find(r["id"]))
    eligible={}
    for group in components.values():
        gid=stable_id("group",*(r["id"] for r in group))
        for r in group:r["group_id"]=gid
        valid=[r for r in group if r["id"] not in excluded]
        if valid:eligible[gid]=valid
    assignment=choose_splits(eligible,seed)
    by_split={name:[] for name in SPLITS}
    for group,members in eligible.items():
        name=assignment[group]
        for r in members:
            r["split"]=name;by_split[name].append(r)
    for r in rows:
        if r["id"] in excluded:
            r["split"]="excluded_duplicate" if excluded[r["id"]]=={"exact_same_candidate_target_duplicate"} else "excluded_review"
    checks={}
    for i,a in enumerate(SPLITS):
        for b in SPLITS[i+1:]:
            left,right=by_split[a],by_split[b]
            fields=("source_file","family_key","project_id","function_id","raw_hash","legacy_text","neutral_hash","neutral_token_hash","group_id")
            intersection={f:len({r[f] for r in left}&{r[f] for r in right}) for f in fields}
            intersection["confirmed_near_pairs"]=sum({by_id[x]["split"],by_id[y]["split"]}=={a,b} for _,x,y,_ in confirmed)
            intersection["ambiguous_near_pairs"]=sum({by_id[x]["split"],by_id[y]["split"]}=={a,b} for _,x,y,_ in ambiguous)
            checks[f"{a}:{b}"]=intersection
    mix=conflicting(legacy);nmix=conflicting(neutral)
    controls=dict(n_rows=len(rows),bad=sum(r["kind"]=="bad" for r in rows),good=sum(r["kind"]=="good" for r in rows),
                  n_unique_code=len(raw),n_metadata=metadata_count,function_hints=sum(bool(HINT_RE.search(r["function_name"])) for r in rows),
                  explicit_cwe_in_code=sum(bool(CWE_RE.search(r["code"])) for r in rows),mixed_legacy_groups=len(mix),
                  mixed_legacy_rows=sum(map(len,mix)),exact_cross_family_groups=sum(len({r["family_key"] for r in g})>1 for g in raw.values()))
    excluded_ids=set(excluded)
    eligible_n=sum(map(len,by_split.values()))
    large=sorted(components.values(),key=lambda g:(-len(g),g[0]["group_id"]))
    target_checks={}
    for cwe in sorted({r["cwe"] for r in rows}):
        test=Counter(r["kind"] for r in by_split["test"] if r["cwe"]==cwe)
        target_checks[cwe]=dict(candidate_good=test["good"],candidate_bad=test["bad"],verified_count=0,verified_target=20,
                                candidate_target_possible=sum(test.values())>=20 and bool(test["good"] and test["bad"]))
    matrix_ok=all(n==0 for x in checks.values() for n in x.values())
    report=dict(version=VERSION,controls=controls,control_deltas={k:dict(expected=v,observed=controls[k],delta=controls[k]-v) for k,v in EXPECTED.items()},
                legacy_first_name_missing=legacy_missing,neutral_mixed_groups=len(nmix),neutral_mixed_rows=sum(map(len,nmix)),
                raw_mixed_groups=len(conflicting(raw)),neutral_unique_code=len(neutral),
                canonical_unique_code=len(canonical),canonical_mixed_kind_groups=len(conflicting(canonical)),
                canonical_candidate_target_conflict_groups=len(target_conflicts(canonical)),
                exact_same_target_duplicate_groups=duplicate_groups,
                exact_same_target_duplicate_rows=sum(r["split"]=="excluded_duplicate" for r in rows),
                review_excluded_rows=sum(r["split"]=="excluded_review" for r in rows),
                removed_comment_tokens=sum(r["comments_removed"] for r in rows),
                eligible_rows_with_residual_hints=sum(bool(r["hint_after"]) for rs in by_split.values() for r in rs),
                eligible_unique_canonical=len({r["neutral_token_hash"] for rs in by_split.values() for r in rs})==eligible_n,
                hint_tokens_before=sum(r["hint_before"] for r in rows),hint_tokens_after=sum(r["hint_after"] for r in rows),
                rows_with_residual_hints=sum(bool(r["hint_after"]) for r in rows),
                near_search=dict(threshold=near_threshold,ambiguous_floor=ambiguous_floor,tokenizer="5-token Jaccard; raw and neutralized exact prefix joins",
                                 confirmed_representative_pairs=len(confirmed),ambiguous_representative_pairs=len(ambiguous),
                                 isolation_threshold=ambiguous_floor,all_reported_near_pairs_grouped=True,
                                 cross_label_near_pairs=sum(candidate_target(by_id[a])!=candidate_target(by_id[b]) for _,a,b,_ in confirmed+ambiguous),
                                 same_target_near_pairs_retained_as_distinct_candidates=True),
                n_components=len(components),n_candidate_components=len(eligible),
                largest_components=[dict(group_id=g[0]["group_id"],n_rows=len(g),eligible=sum(r["id"] not in excluded_ids for r in g),
                                         families=len({r["family_key"] for r in g}),split=assignment.get(g[0]["group_id"]),classes=distribution(g)) for g in large[:20]],
                seed=seed,requested_ratios=dict(zip(SPLITS,RATIOS)),split_sizes={n:len(rs) for n,rs in by_split.items()},
                actual_ratios={n:len(rs)/eligible_n if eligible_n else 0 for n,rs in by_split.items()},
                split_distribution={n:distribution(rs) for n,rs in by_split.items()},
                split_policy="coverage first (train > validation > test), then squared relative class/size deficits",
                eligible_components_per_stratum={key:sum(key in distribution(rs) for rs in eligible.values())
                                                  for key in distribution([r for rs in eligible.values() for r in rs])},
                excluded=dict(n=len(excluded_ids),fraction=len(excluded_ids)/len(rows) if rows else 0,
                              reasons=dict(sorted(Counter(reason for x in excluded.values() for reason in x).items())),
                              n_components=len({by_id[x]["group_id"] for x in excluded_ids}),
                              component_fraction=len({by_id[x]["group_id"] for x in excluded_ids})/len(components) if components else 0,
                              **exclusion_stats(rows,excluded_ids)),
                accounted_rows=eligible_n+len(excluded_ids),full_accounting_ok=eligible_n+len(excluded_ids)==len(rows),
                intersections=checks,checked_intersections_zero=matrix_ok,frozen_test=False,target_20_per_cwe=target_checks,
                actual_model_runs=False,ready_to_compare_on_independent_verified_validation=False,
                limitations=["Candidate metadata not verified; no labels auto-corrected.",
                             "Lexical near Jaccard cannot prove absence of semantic clones; all measured ambiguous pairs remain in the same component, but semantic assessment is pending.",
                             "Exact canonical token duplicates with the same metadata-derived target have one representative; conflicting exact views are quarantined. Similar but distinct code is retained because label/semantic differences may matter.",
                             "Lexical alpha-renaming and comment removal are verified token-wise; whole-program linkage/semantic equivalence and platform macro context are not established by this check.",
                             "No live Qdrant inspection; index membership and qrels relevance unverified."])
    return rows,by_split,excluded,queue_groups,ambiguous,report


def write_jsonl(path,records):
    with path.open("w",encoding="utf-8",newline="\n") as f:
        for record in records:f.write(json.dumps(record,ensure_ascii=False,sort_keys=True)+"\n")


def write_json(path,record):
    path.write_text(json.dumps(record,ensure_ascii=False,sort_keys=True,indent=2)+"\n",encoding="utf-8")


def write_csv(path,fields,records):
    with path.open("w",encoding="utf-8-sig",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=fields)
        writer.writeheader();writer.writerows(records)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset",type=Path,default=ROOT/"data/dataset.jsonl")
    parser.add_argument("--metadata",type=Path,default=ROOT/"data/metadata_balanced.jsonl")
    parser.add_argument("--output-dir",type=Path,default=OUT)
    parser.add_argument("--seed",type=int,default=42)
    parser.add_argument("--near-threshold",type=float,default=.85)
    parser.add_argument("--ambiguous-floor",type=float,default=.80)
    args=parser.parse_args()
    output_names=("train.jsonl","validation.jsonl","test.jsonl","eligible.jsonl","row_metadata.jsonl","review_queue.csv",
                  "qrels_queue.csv","ambiguous_near_pairs.csv","manifest.json","audit_report.json","legacy_smoke_leakage.json")
    destinations={(args.output_dir/name).resolve() for name in output_names}
    if destinations & {args.dataset.resolve(),args.metadata.resolve(),(ROOT/"evals/cases.jsonl").resolve()}:
        parser.error("Output would overwrite an input; choose a different --output-dir")
    args.output_dir.mkdir(parents=True,exist_ok=True)
    manifest=dict(version=VERSION,schema_version=SCHEMA_VERSION,seed=args.seed,near_threshold=args.near_threshold,
                  ambiguous_floor=args.ambiguous_floor,requested_ratios=dict(zip(SPLITS,RATIOS)))
    try:
        for name,path in [("dataset",args.dataset),("metadata",args.metadata)]:
            data=path.read_bytes()
            manifest[name]=dict(path=path.resolve().relative_to(ROOT).as_posix() if path.resolve().is_relative_to(ROOT) else path.name,sha256=sha256(data),git_blob_sha1=hashlib.sha1(f"blob {len(data)}\0".encode()+data).hexdigest())
        manifest["expected_dataset_git_blob"]=EXPECTED_BLOB
        manifest["known_snapshot"]=manifest["dataset"]["git_blob_sha1"]==EXPECTED_BLOB
        data=read_jsonl(args.dataset);meta=read_jsonl(args.metadata)
        rows,extra=join_rows(data,meta)
        rows,by_split,excluded,queue_groups,ambiguous,report=audit(rows,len(meta),args.seed,args.near_threshold,args.ambiguous_floor)
        report.update(metadata_unmatched_extra_count=extra,known_snapshot=manifest["known_snapshot"])
        for split,records in by_split.items():
            write_jsonl(args.output_dir/f"{split}.jsonl",
                        (dict(id=r["id"],code=r["neutral_code"]) for r in sorted(records,key=lambda x:x["id"])))
        write_jsonl(args.output_dir/"eligible.jsonl", (dict(id=r["id"],code=r["neutral_code"]) for r in rows if r["id"] not in excluded))
        fields=("id","document_id","function_id","project_id","source_dataset","source_file","family_key","dataset_line",
                "metadata_line","filename","function_name","cwe","kind","label","group_id","split","raw_hash","neutral_hash","neutral_token_hash","neutral_aliases","hint_before","hint_after","representative_id","comments_removed")
        write_jsonl(args.output_dir/"row_metadata.jsonl",(
            dict({k:r[k] for k in fields},schema_version=SCHEMA_VERSION,normalization_version=VERSION,expected_cwe=r["cwe"].replace("CWE","CWE-"),
                 candidate_decision="vulnerable" if r["kind"]=="bad" else "false_positive",expected_router_cwe=None,expected_decision=None,
                 query_source_function_id=r["function_id"],annotation_status="needs_review",
                 annotation_reason=";".join(sorted(excluded.get(r["id"],[]))) or "independent_review_required",
                 exclusion_reasons=sorted(excluded.get(r["id"],[])),
                 relevant_document_ids=[],relevant_function_ids=[]) for r in rows))
        fields=["id","review_group_ids","component_id","dataset_line","metadata_line","filename","cwe","kind","reason","reviewer",
                "verified_family_cwe","verified_router_cwe","verified_decision","evidence","resolution"]
        write_csv(args.output_dir/"review_queue.csv",fields,(
            dict(id=r["id"],review_group_ids=";".join(sorted(queue_groups.get(r["id"],[]))),component_id=r["group_id"],
                 dataset_line=r["dataset_line"],metadata_line=r["metadata_line"],filename=r["filename"],cwe=r["cwe"],kind=r["kind"],
                 reason=";".join(sorted(excluded.get(r["id"],[]))) or "independent_review_required",reviewer="",verified_family_cwe="",
                 verified_router_cwe="",verified_decision="",evidence="",resolution="")
            for r in sorted(rows,key=lambda x:(x["id"] not in excluded,x["split"],x["group_id"],x["id"])) if r["split"]!="excluded_duplicate"))
        gs={r["id"]:r["group_id"] for r in rows}
        splits_by_id={r["id"]:r["split"] for r in rows}
        write_csv(args.output_dir/"ambiguous_near_pairs.csv",["text_view","left_id","right_id","similarity","left_group","right_group","left_split","right_split","decision","evidence"],
                  (dict(text_view=f,left_id=a,right_id=b,similarity=round(score,6),left_group=gs[a],right_group=gs[b],left_split=splits_by_id[a],right_split=splits_by_id[b],decision="",evidence="") for f,a,b,score in ambiguous))
        queries=[dict(id=r["id"],query_source_function_id=r["function_id"],relevant_document_ids=[],relevant_function_ids=[])
                 for split in ("validation","test") for r in by_split[split]]
        qrels=check_qrels(queries,by_split["train"])
        report["candidate_qrels"]={k:v for k,v in qrels.items() if k!="details"}
        report["candidate_retrieval_metrics"]=None
        write_csv(args.output_dir/"qrels_queue.csv",["id","query_source_function_id","relevant_document_ids","relevant_function_ids","reviewer","evidence"],
                  (dict(id=r["id"],query_source_function_id=r["query_source_function_id"],relevant_document_ids="",relevant_function_ids="",reviewer="",evidence="") for r in queries))
        if str(ROOT) not in sys.path:sys.path.insert(0,str(ROOT))
        from evals.check_leakage import analyze_leakage,load_cases
        smoke=load_cases(ROOT/"evals/cases.jsonl")
        smoke_leak=analyze_leakage(smoke,corpus=rows)
        smoke_qrels=check_qrels(smoke,rows)
        report["legacy_smoke_static_corpus"]=smoke_leak["summary"]
        report["legacy_smoke_qrels_static_corpus"]={k:v for k,v in smoke_qrels.items() if k!="details"}
        write_json(args.output_dir/"legacy_smoke_leakage.json",smoke_leak)
        manifest.update(split_sizes=report["split_sizes"],excluded_rows=report["excluded"]["n"])
        manifest["outputs"]={p.name:sha256(p.read_bytes()) for p in sorted(args.output_dir.iterdir()) if p.name in
                             {"train.jsonl","validation.jsonl","test.jsonl","eligible.jsonl","row_metadata.jsonl","review_queue.csv","qrels_queue.csv","ambiguous_near_pairs.csv"}}
        write_json(args.output_dir/"manifest.json",manifest)
        write_json(args.output_dir/"audit_report.json",report)
        print(json.dumps({k:report[k] for k in ("controls","split_sizes","actual_ratios","intersections","full_accounting_ok",
                                               "legacy_smoke_static_corpus","candidate_qrels")},ensure_ascii=False,indent=2))
        if not (report["full_accounting_ok"] and report["checked_intersections_zero"] and
                report["eligible_unique_canonical"] and report["eligible_rows_with_residual_hints"]==0):raise SystemExit(2)
    except (ValueError,OSError) as exc:
        write_json(args.output_dir/"audit_report.json",dict(status="blocked",error=str(exc),manifest=manifest))
        print(str(exc),file=sys.stderr);raise SystemExit(2)


if __name__=="__main__":
    main()
