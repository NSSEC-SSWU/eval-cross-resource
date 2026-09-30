#!/usr/bin/env python3
from __future__ import annotations
import argparse, csv, hashlib, importlib.util, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

def _count_files(path: Path) -> int:
    return sum(1 for p in path.iterdir() if p.is_file()) if path.exists() else 0

def _read_csv(path: Path):
    with path.open(newline='',encoding='utf-8-sig') as f:
        return list(csv.DictReader(f))

def _verify_refined_freeze():
    p=ROOT/'metadata'/'refined_code_freeze.sha256'
    if not p.exists(): return False
    for line in p.read_text(encoding='utf-8').splitlines():
        expected, rel=line.split(None,1)
        if hashlib.sha256((ROOT/rel.strip()).read_bytes()).hexdigest()!=expected:
            return False
    return True

def cmd_doctor():
    ok=True
    print('Artifact doctor\n===============')
    print(f'Python: {sys.version.split()[0]}')
    yaml_ok=importlib.util.find_spec('yaml') is not None
    print(f"PyYAML: {'OK' if yaml_ok else 'MISSING'}"); ok &= yaml_ok
    checks=[
      ('resource-level templates',ROOT/'benchmark'/'resource_level',46),
      ('Core cross-resource templates',ROOT/'benchmark'/'cross_resource'/'core',17),
      ('capability probes',ROOT/'benchmark'/'cross_resource'/'capability_probes',15),
      ('development qualifier controls',ROOT/'controls'/'development'/'qualifier_negative',17),
      ('development edge controls',ROOT/'controls'/'development'/'edge_negative',17),
      ('held-out qualifier controls',ROOT/'controls'/'heldout'/'qualifier_negative',17),
      ('held-out edge controls',ROOT/'controls'/'heldout'/'edge_negative',17),
    ]
    for label,path,expected in checks:
        n=_count_files(path); good=n==expected; ok &= good
        print(f"{label}: {n}/{expected} {'OK' if good else 'FAIL'}")
    required=[
      ROOT/'metadata'/'README.md', ROOT/'metadata'/'resource_level_conditions.csv',
      ROOT/'metadata'/'cross_resource_patterns.csv', ROOT/'metadata'/'benchmark_checksums.csv', ROOT/'metadata'/'scanner_versions.txt',
      ROOT/'metadata'/'refined_code_freeze.sha256', ROOT/'public_corpus'/'template_manifest.csv',
      ROOT/'public_corpus'/'relation_annotations.csv', ROOT/'controls'/'development_manifest.csv',
      ROOT/'controls'/'heldout_manifest.csv', ROOT/'results'/'controlled_scanner_summary.csv',
      ROOT/'results'/'public_pattern_summary.csv', ROOT/'results'/'public_scanner_summary.csv',
      ROOT/'relation_linked'/'run_core.py', ROOT/'relation_linked'/'run_controls.py',
    ]
    missing=[p.relative_to(ROOT).as_posix() for p in required if not p.exists()]
    if missing:
        ok=False; print('Required files: FAIL'); [print('  missing:',x) for x in missing]
    else: print('Required files: OK')
    checksum_rows=_read_csv(ROOT/'metadata'/'benchmark_checksums.csv')
    bad=[]
    for r in checksum_rows:
        p=ROOT/r['path']
        if not p.exists() or hashlib.sha256(p.read_bytes()).hexdigest().lower()!=r['sha256'].lower():
            bad.append(r['path'])
    if bad:
        ok=False; print(f'Benchmark checksums: FAIL ({len(bad)})')
    else: print(f'Benchmark checksums: {len(checksum_rows)}/{len(checksum_rows)} OK')
    freeze_ok=_verify_refined_freeze(); ok &= freeze_ok
    print(f"Refined code freeze: {'OK' if freeze_ok else 'FAIL'}")
    resource_catalog=_read_csv(ROOT/'metadata'/'resource_level_conditions.csv')
    cross_catalog=_read_csv(ROOT/'metadata'/'cross_resource_patterns.csv')
    resource_catalog_ok=len(resource_catalog)==46; cross_catalog_ok=len(cross_catalog)==32
    ok &= resource_catalog_ok and cross_catalog_ok
    print(f"Resource-level catalog: {len(resource_catalog)}/46 {'OK' if resource_catalog_ok else 'FAIL'}")
    print(f"Cross-resource catalog: {len(cross_catalog)}/32 {'OK' if cross_catalog_ok else 'FAIL'}")
    m=_read_csv(ROOT/'public_corpus'/'template_manifest.csv'); a=_read_csv(ROOT/'public_corpus'/'relation_annotations.csv')
    good=len(m)==111 and len(a)==134; ok &= good
    print(f"Public template manifest: {len(m)}/111 {'OK' if len(m)==111 else 'FAIL'}")
    print(f"Relation annotations: {len(a)}/134 {'OK' if len(a)==134 else 'FAIL'}")
    print('\n'+('DOCTOR_OK' if ok else 'DOCTOR_FAIL'))
    return 0 if ok else 1

def cmd_verify():
    if cmd_doctor()!=0: return 1
    print('\nRelation-linked verification\n============================')
    if subprocess.run([sys.executable,str(ROOT/'relation_linked'/'run_core.py')],cwd=ROOT).returncode!=0:
        print('VERIFY_FAIL'); return 2
    if subprocess.run([sys.executable,str(ROOT/'relation_linked'/'run_controls.py')],cwd=ROOT).returncode!=0:
        print('VERIFY_FAIL'); return 3
    core=_read_csv(ROOT/'results'/'relation_linked_summary.csv')
    counts={m:sum(r['mode']==m and r['detected'].lower()=='true' for r in core) for m in ('baseline','improved','refined')}
    controls=_read_csv(ROOT/'results'/'counterfactual_summary.csv')
    held_ref=next(r for r in controls if r['split']=='heldout' and r['mode']=='refined')
    dev_ref=next(r for r in controls if r['split']=='development' and r['mode']=='refined')
    good=counts=={'baseline':10,'improved':14,'refined':17} and int(dev_ref['all_negative_fp'])==0 and int(held_ref['all_negative_fp'])==1
    print(f"\nCore positive coverage: baseline {counts['baseline']}/17; improved {counts['improved']}/17; refined {counts['refined']}/17")
    print(f"Held-out controls: refined matched {held_ref['all_negative_fp']}/34 and rejected {held_ref['all_negative_rejected']}/34")
    print('VERIFY_OK' if good else 'VERIFY_FAIL')
    return 0 if good else 4

def cmd_summary():
    print('Artifact summary\n================')
    controlled=_read_csv(ROOT/'results'/'controlled_scanner_summary.csv')
    union=next((r for r in controlled if r.get('tool')=='Union'),None)
    if union:
        print(f"Controlled scanner union: resource {union['resource_direct']}; Core {union['core_direct']}; capability probes {union['probe_direct']}; full cross-resource {union['full_cross_direct']}")
    relations=_read_csv(ROOT/'public_corpus'/'relation_annotations.csv'); counts={}
    for r in relations: counts[r['status']]=counts.get(r['status'],0)+1
    print(f"Public corpus: {len(set(r['template'] for r in relations))} relation-valid templates; {len(relations)} relation instances")
    for k in ('RISK_QUALIFIED','RELATION_ONLY','UNRESOLVED'): print(f'  {k}: {counts.get(k,0)}')
    core=_read_csv(ROOT/'results'/'relation_linked_summary.csv') if (ROOT/'results'/'relation_linked_summary.csv').exists() else []
    if core:
        for mode in ('baseline','improved','refined'):
            print(f"Relation-linked {mode}: {sum(r['mode']==mode and r['detected'].lower()=='true' for r in core)}/17")
    cs=ROOT/'results'/'counterfactual_summary.csv'
    if cs.exists():
        rows=_read_csv(cs); hr=next(r for r in rows if r['split']=='heldout' and r['mode']=='refined')
        print(f"Refined held-out controls: {hr['all_negative_fp']}/34 matched; {hr['all_negative_rejected']}/34 rejected")
    return 0

def main():
    ap=argparse.ArgumentParser(description='Reviewer helper for the CloudFormation scanner-evaluation artifact.')
    sub=ap.add_subparsers(dest='command',required=True)
    sub.add_parser('doctor'); sub.add_parser('verify'); sub.add_parser('summary')
    a=ap.parse_args()
    return {'doctor':cmd_doctor,'verify':cmd_verify,'summary':cmd_summary}[a.command]()
if __name__=='__main__': raise SystemExit(main())
