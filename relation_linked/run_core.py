#!/usr/bin/env python3
from __future__ import annotations
import argparse, csv, re
from pathlib import Path
from cfn_model import load_template
from rules import evaluate, baseline_rules

CORE_IDS = {r.pattern_id for r in baseline_rules()}
ALIASES = {
    "IAM-INSTPRIV-PATH": "EC2-IAM-PRIVESC-PATH",
    "KMS-GRANT-BROAD-ROLE": "KMS-ROLE-BROAD-GRANT",
    "S3-REPLICATION-CROSSACCT": "S3-REPLICATION",
    "SECRET-KMS-WILDCARD": "SECRET-KMS-WILDCARD-PRINCIPAL",
    "TRAIL-KMS-WILDCARD-KEY": "TRAIL-KMS-WILDCARD-PRINCIPAL",
    "VPC-PEER-ROUTE-SG": "VPC-PEERING-REACHABILITY",
}

def target_id(path: Path) -> str:
    name = path.stem
    if name.startswith("inj_"):
        name = name[4:]
    name = re.sub(r"-001$", "", name)
    return ALIASES.get(name, name)

def run_dir(path: Path, mode: str):
    rows=[]
    for f in sorted(path.glob("*")):
        if f.suffix.lower() not in {".yaml",".yml",".json",".template"}:
            continue
        tid=target_id(f)
        hits=evaluate(load_template(f), mode=mode)
        rows.append({"target":tid,"detected":tid in hits,"hits":";".join(hits),"file":f.name})
    return rows

def main():
    here=Path(__file__).resolve().parent
    root=here.parent
    ap=argparse.ArgumentParser(description="Run relation-linked coverage on the 17 Core fixtures.")
    ap.add_argument("--core17",type=Path,default=root/"benchmark"/"cross_resource"/"core")
    ap.add_argument("--out",type=Path,default=root/"results"/"relation_linked_summary.csv")
    ap.add_argument("--modes",nargs="+",choices=["baseline","improved","refined"],default=["baseline","improved","refined"])
    args=ap.parse_args()

    expected={"baseline":10,"improved":14,"refined":17}
    all_rows=[]
    for mode in args.modes:
        rows=run_dir(args.core17,mode)
        core=[r for r in rows if r["target"] in CORE_IDS]
        if len(core)!=17:
            raise RuntimeError(f"Expected 17 Core targets, got {len(core)}")
        n=sum(r["detected"] for r in core)
        print(f"{mode:8} {n}/17 core targets")
        for r in core:
            all_rows.append({"mode":mode,**r})
        if n!=expected[mode]:
            raise RuntimeError(f"Expected {expected[mode]}/17 for {mode}, got {n}/17")

    args.out.parent.mkdir(parents=True,exist_ok=True)
    with args.out.open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=["mode","target","detected","hits","file"])
        w.writeheader(); w.writerows(all_rows)
    print("REPRODUCTION_OK baseline=10/17 improved=14/17 refined=17/17")

if __name__=="__main__":
    main()
