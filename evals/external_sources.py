"""Validate a small, whole-source SARD pilot; emit metadata only, never source code.

This is not a function-level benchmark. No source file is executed or extracted.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import io
import json
from pathlib import Path
import re
import urllib.request
import zipfile

BASE_URL = 'https://samate.nist.gov/SARD/downloads/test-suites/'
SUITES = {
    57: {
        'filename': '2007-12-05-cplusplus-test-suite-for-source-code-analyzer-weakness.zip',
        'sha256': '42f1e6d8b01f71c00d47bc15e152afc621af434b56030fd4fa4bef11f80b7328',
        'state': 'bad',
        'cases': {'1993': '476', '1995': '476', '1997': '476', '1999': '476',
                  '2028': '78', '2030': '78', '2032': '78', '2034': '78'},
    },
    58: {
        'filename': '2007-12-05-cplusplus-test-suite-for-source-code-analyzer-false-positive.zip',
        'sha256': 'e9cffe7dcb182445e88f3793dc455a3df1dec4b49649b04deb27e6997f22659a',
        'state': 'good',
        'cases': {'1994': '476', '1996': '476', '1998': '476', '2000': '476',
                  '2029': '78', '2033': '78', '2035': '78', '2036': '78'},
    },
}
GROUP_ID = 'sard-cplusplus-2007-suites-57-58'
LEX = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|(?:u8|u|U|L)?(?:"(?:\\[\s\S]|[^"\\])*"|\'(?:\\[\s\S]|[^\'\\])*\')|[A-Za-z_]\w*|(?:\d|\.\d)(?:[eEpP][+-]|[A-Za-z0-9_.])*|>>=|<<=|<=>|->\*|\.\.\.|##|::|\.\*|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||[+=\-*/%&|^]=|[^\s]')
HINT = re.compile(r'(?i)CWE[-_]?\d+|\b(?:good|bad|flaw|fix|vulnerable|vulnerability|false[ _-]?positive)\b')


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_archive(suite: dict, archive_dir: Path, download: bool) -> bytes:
    local = archive_dir / suite['filename']
    if local.is_file():
        data = local.read_bytes()
    elif download:
        req = urllib.request.Request(BASE_URL + suite['filename'], headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=30) as response:
            data = response.read(2_000_001)
            if len(data) > 2_000_000:
                raise ValueError('archive exceeds approved size bound')
    else:
        raise FileNotFoundError(f'{local}: place pinned NIST ZIP here or pass --download')
    if digest(data) != suite['sha256']:
        raise ValueError(f'archive hash mismatch: {suite["filename"]}')
    return data


def _license_is_public_domain(code: str) -> bool:
    # The license declaration must be in comments, not arbitrary source text.
    notes = ' '.join(t for t in LEX.findall(code) if t.startswith(('//', '/*')))
    return bool(re.search(r'not subject to copyright protection', notes, re.I)
                and re.search(r'public domain', notes, re.I)
                and re.search(r'NIST assumes no responsibility', notes, re.I))


def tokens(code: str) -> tuple[str, ...]:
    """Comment-insensitive lexical comparison; literals retained; no code mutation."""
    return tuple(t for t in LEX.findall(code) if not t.startswith(('//', '/*')))


def shingles(ts: tuple[str, ...], width: int = 5) -> set[tuple[str, ...]]:
    return {ts[i:i+width] for i in range(len(ts)-width+1)} if len(ts) >= width else {ts}


def contains(haystack: tuple[str, ...], needle: tuple[str, ...]) -> bool:
    return bool(needle) and len(needle) <= len(haystack) and any(
        t == needle[0] and haystack[i:i+len(needle)] == needle for i, t in enumerate(haystack)
    )


def validate_suite(suite_id: int, data: bytes) -> list[tuple[dict, str]]:
    spec = SUITES[suite_id]
    if digest(data) != spec['sha256']:
        raise ValueError('archive hash mismatch')
    output = []
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        if len(archive.namelist()) != len(set(archive.namelist())):
            raise ValueError('duplicate ZIP entries')
        for case_id, cwe in sorted(spec['cases'].items(), key=lambda p: int(p[0])):
            version = '1.0.0'
            prefix = f'{case_id}-v{version}/'
            manifest_bytes = archive.read(prefix + 'manifest.sarif')
            manifest = json.loads(manifest_bytes)
            if manifest.get('version') != '2.1.0' or len(manifest['runs']) != 1:
                raise ValueError('unexpected SARIF shape')
            run = manifest['runs'][0]
            props = run['properties']
            if (str(props['id']), props['version'], props['state'], props['status'], props['language'], props['type']) != (
                case_id, version, spec['state'], 'accepted', 'cplusplus', 'source code'
            ):
                raise ValueError(f'case annotation differs from expected: {case_id}')
            cwes = {str(t['id']) for taxonomy in run.get('taxonomies', []) if taxonomy.get('name') == 'CWE'
                    for t in taxonomy.get('taxa', [])}
            if cwes != {cwe} or len(run['artifacts']) != 1:
                raise ValueError(f'single-CWE/single-source expectation failed: {case_id}')
            artifact = run['artifacts'][0]
            rel = artifact['location']['uri']
            # No archive extraction; reject unsafe paths even for metadata reads.
            if not rel.startswith('src/') or '..' in Path(rel).parts or '\\' in rel or Path(rel).is_absolute():
                raise ValueError('unsafe artifact location')
            raw = archive.read(prefix + rel)
            source_hash = digest(raw)
            if artifact.get('length') != len(raw) or artifact.get('hashes', {}).get('sha-256') != source_hash:
                raise ValueError(f'source artifact hash/length mismatch: {case_id}')
            code = raw.decode('utf-8', errors='strict')
            if not _license_is_public_domain(code):
                raise ValueError(f'explicit source license declaration missing: {case_id}')
            locations = []
            for result in run.get('results', []):
                if result.get('ruleId') != f'CWE-{cwe}':
                    raise ValueError(f'out-of-scope result rule: {case_id}')
                for loc in result.get('locations', []):
                    physical = loc.get('physicalLocation', {})
                    af = physical.get('artifactLocation', {})
                    if af.get('uri') != rel:
                        raise ValueError(f'SARIF location outside source: {case_id}')
                    region = physical.get('region', {})
                    start = region.get('startLine')
                    end = region.get('endLine', start)
                    if not isinstance(start, int) or not isinstance(end, int) or not 1 <= start <= end <= len(code.splitlines()):
                        raise ValueError(f'SARIF line range outside source: {case_id}')
                    locations.append({'start_line': start, 'end_line': end})
            if spec['state'] == 'bad' and not locations:
                raise ValueError(f'bad case lacks affirmative flaw location: {case_id}')
            row = {
                'id': f'sard:{case_id}:v{version}', 'case_id': int(case_id), 'version': version,
                'unit': 'whole_source_file', 'source_dataset': 'NIST SARD non-Juliet C++ 2007',
                'source_url': f'https://samate.nist.gov/SARD/test-cases/{case_id}/versions/{version}',
                'suite_id': suite_id, 'suite_url': f'https://samate.nist.gov/SARD/test-suites/{suite_id}',
                'archive_filename': spec['filename'], 'archive_sha256': spec['sha256'],
                'archive_member': prefix + rel, 'source_sha256': source_hash, 'source_bytes': len(raw),
                'sarif_sha256': digest(manifest_bytes), 'sarif_locations': locations,
                'source_license': 'explicit NIST public-domain declaration in source header',
                'source_annotation': {'status': 'accepted', 'state': spec['state'], 'cwe': f'CWE-{cwe}',
                                      'pairs': props.get('pairs', [])},
                'group_id': GROUP_ID, 'label_status': 'source_annotation_verified',
                'fragment_level_label': None, 'expert_label': None,
                'candidate_only': True, 'qrels': None, 'lexical_label_cue_flag': bool(HINT.search(code)),
            }
            output.append((row, code))
    return output


def compare_juliet(rows: list[tuple[dict, str]], juliet_path: Path) -> dict:
    raw = juliet_path.read_bytes()
    juliet = []
    for i, line in enumerate(raw.decode('utf-8', errors='strict').splitlines(), 1):
        if not line.strip():
            continue
        record = json.loads(line)
        ts = tokens(record['code'])
        if not ts:
            raise ValueError(f'empty Juliet tokenized row: {i}')
        juliet.append((i, ts, shingles(ts)))
    containment = []
    near = []
    best = []
    for row, code in rows:
        source = tokens(code)
        source_shingles = shingles(source)
        max_j = (-1.0, None)
        for line_num, jts, js in juliet:
            score = len(js & source_shingles) / len(js | source_shingles)
            if score > max_j[0]:
                max_j = (score, line_num)
            if score >= 0.80:
                near.append({'case_id': row['case_id'], 'juliet_line': line_num, 'jaccard_5_token': score})
            if len(jts) >= 5 and (contains(source, jts) or contains(jts, source)):
                containment.append({'case_id': row['case_id'], 'juliet_line': line_num})
        best.append({'case_id': row['case_id'], 'juliet_line': max_j[1], 'jaccard_5_token': max_j[0]})
    return {
        'juliet_sha256': digest(raw), 'juliet_rows': len(juliet), 'source_rows': len(rows),
        'comparison_pairs': len(juliet) * len(rows), 'threshold': 0.80,
        'comparison_view': 'comments ignored; token literals preserved; exact sequence containment >=5 tokens and token 5-shingle Jaccard',
        'near_matches': near, 'exact_containment_matches': containment, 'maximum_by_case': best,
        'limitations': ['whole source file versus isolated function is not equal granularity',
                        'lexical checks cannot prove semantic independence or absence of related variants',
                        'pilot withheld as one group, not admitted to Juliet splits or frozen test'],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive-dir', type=Path, default=Path('data/external_sources'))
    parser.add_argument('--download', action='store_true', help='explicitly retrieve pinned official NIST ZIPs into memory')
    parser.add_argument('--juliet', type=Path, default=Path('data/dataset.jsonl'))
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    rows = [item for suite_id, spec in SUITES.items() for item in validate_suite(suite_id, read_archive(spec, args.archive_dir, args.download))]
    if len({r['source_sha256'] for r, _ in rows}) != len(rows):
        raise ValueError('exact duplicate source artifact inside pilot')
    counts = collections.Counter((r['source_annotation']['cwe'], r['source_annotation']['state']) for r, _ in rows)
    report = {
        'schema_version': 'csec-external-source-pilot-v1',
        'status': 'metadata_verified_optional_whole_source_pilot_not_function_benchmark',
        'counts': {f'{c}/{s}': n for (c, s), n in sorted(counts.items())},
        'n_cases': len(rows), 'group_count': 1,
        'lexical_label_cue_rows': sum(r['lexical_label_cue_flag'] for r, _ in rows),
        'label_cue_caveat': 'pattern scan only; no semantic cue review, neutralization, or fragment extraction',
        'case_rows': [r for r, _ in rows], 'cross_source_diagnostic': compare_juliet(rows, args.juliet),
        'gate': 'not admitted: source-level labels, lexical diagnostic only, unreviewed label cues, one source family, no verified fragment labels or qrels',
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    # Metadata only; do not extract, write or execute third-party source files.
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print(f'{len(rows)} metadata-only pilot rows; not admitted to function benchmark: {args.output}')


if __name__ == '__main__':
    main()
