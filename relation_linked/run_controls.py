#!/usr/bin/env python3
from __future__ import annotations
import argparse, csv, hashlib, sys
from pathlib import Path
from cfn_model import load_template
from rules import evaluate

ROOT=Path(__file__).resolve().parents[1]

def read_csv(path):
    with path.open(newline='',encoding='utf-8-sig') as f:
        return list(csv.DictReader(f))

def verify_freeze():
    p=ROOT/'metadata'/'refined_code_freeze.sha256'
    for line in p.read_text(encoding='utf-8').splitlines():
        expected, rel=line.split(None,1)
        actual=hashlib.sha256((ROOT/rel.strip()).read_bytes()).hexdigest()
        if actual!=expected:
            raise RuntimeError(f"Refined code hash mismatch: {rel.strip()}")

def run_manifest(rows, mode, split):
    out=[]
    for r in rows:
        hits=evaluate(load_template(ROOT/r['file']),mode=mode)
        out.append({
            'split':split,'mode':mode,'pattern_id':r['pattern_id'],
            'control_type':r['control_type'],'file':r['file'],
            'target_fired':r['pattern_id'] in hits,'all_hits':';'.join(hits),
        })
    return out

def summarize(rows):
    out=[]
    for split in sorted({r['split'] for r in rows}):
        for mode in ('baseline','improved','refined'):
            cur=[r for r in rows if r['split']==split and r['mode']==mode]
            if not cur: continue
            nq=[r for r in cur if r['control_type']=='NQ']
            ne=[r for r in cur if r['control_type']=='NE']
            fpq=sum(r['target_fired'] for r in nq); fpe=sum(r['target_fired'] for r in ne)
            out.append({
                'split':split,'mode':mode,
                'qualifier_negative_fp':fpq,'qualifier_negative_total':len(nq),
                'edge_negative_fp':fpe,'edge_negative_total':len(ne),
                'all_negative_fp':fpq+fpe,'all_negative_total':len(nq)+len(ne),
                'all_negative_rejected':len(nq)+len(ne)-fpq-fpe,
            })
    return out

def main():
    ap=argparse.ArgumentParser(description='Evaluate paired counterfactual controls.')
    ap.add_argument('--out-dir',type=Path,default=ROOT/'results')
    args=ap.parse_args()
    verify_freeze()
    dev=read_csv(ROOT/'controls'/'development_manifest.csv')
    held=read_csv(ROOT/'controls'/'heldout_manifest.csv')
    rows=[]
    for mode in ('baseline','improved','refined'):
        rows += run_manifest(dev,mode,'development')
        rows += run_manifest(held,mode,'heldout')
    summary=summarize(rows)
    args.out_dir.mkdir(parents=True,exist_ok=True)
    with (args.out_dir/'counterfactual_results.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=rows[0].keys()); w.writeheader(); w.writerows(rows)
    with (args.out_dir/'counterfactual_summary.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=summary[0].keys()); w.writeheader(); w.writerows(summary)
    for s in summary:
        print(f"{s['split']:11} {s['mode']:8} FP {s['all_negative_fp']}/{s['all_negative_total']} "
              f"(NQ {s['qualifier_negative_fp']}/{s['qualifier_negative_total']}, "
              f"NE {s['edge_negative_fp']}/{s['edge_negative_total']})")
    print('CONTROL_REPRODUCTION_OK')

if __name__=='__main__':
    main()
