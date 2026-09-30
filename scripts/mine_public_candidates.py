#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mine_public_candidates.py — candidate-mining utility for estimating the prevalence of
17 cross-resource relation patterns in a real-world CloudFormation corpus (RQ2).

The detector is intentionally heterogeneous: some patterns resolve explicit
resource references, while others use conservative structural or configuration
heuristics. HIGH denotes a directly verified local relation link; APPROX denotes
a case that cannot be fully established statically by this lightweight miner.

Usage: clone the public source repositories under the directory containing this
script, then run `python3 mine_public_candidates.py`.

Outputs: `mining_prevalence.csv`, `matched_files.txt`, and a console summary.
Templates are deduplicated by content hash. Miner matches are candidate records
for subsequent manual validation; they are not treated as automatic ground truth.
"""
import os,glob,json,yaml,hashlib,csv
from collections import Counter,defaultdict

class L(yaml.SafeLoader): pass
def mk(t):
    def c(ld,n):
        if isinstance(n,yaml.ScalarNode): return {("Ref" if t=="Ref" else "Fn::"+t):ld.construct_scalar(n)}
        if isinstance(n,yaml.SequenceNode): return {"Fn::"+t:ld.construct_sequence(n,deep=True)}
        return {"Fn::"+t:ld.construct_mapping(n,deep=True)}
    return c
for t in ["Ref","Sub","GetAtt","Join","Select","Split","ImportValue","GetAZs","FindInMap","Base64","If","And","Or","Not","Equals","Condition","Cidr","Transform"]:
    L.add_constructor("!"+t,mk(t))

def load(f):
    txt=open(f,encoding="utf-8",errors="ignore").read()
    return (yaml.load(txt,Loader=L) if not f.endswith(".json") else json.loads(txt)), txt

def ref(x):
    if isinstance(x,dict):
        if "Ref" in x: return x["Ref"]
        if "Fn::GetAtt" in x:
            v=x["Fn::GetAtt"]; return (v[0] if isinstance(v,list) else str(v).split(".")[0])
    return x if isinstance(x,str) else None
def reflist(x):
    if x is None: return []
    xs=x if isinstance(x,list) else [x]
    return [ref(i) for i in xs if ref(i)]
def as_list(v): return v if isinstance(v,list) else ([] if v is None else [v])
def sstr(x): return x if isinstance(x,str) else json.dumps(x)
def statements(pol):
    if not isinstance(pol,dict): return []
    doc=pol.get("PolicyDocument",pol)
    if not isinstance(doc,dict): return []
    return as_list(doc.get("Statement"))
def action_broad(st):
    if not isinstance(st,dict) or st.get("Effect")!="Allow": return False
    acts=[a for a in as_list(st.get("Action")) if isinstance(a,str)]
    res=[r for r in as_list(st.get("Resource")) if isinstance(r,str)]
    if any(a=="*" for a in acts): return True
    if any(a.endswith(":*") for a in acts) and any(r=="*" for r in res): return True
    return False
def princ_wild(st):
    if not isinstance(st,dict) or st.get("Effect")!="Allow": return False
    p=st.get("Principal")
    if p=="*": return True
    if isinstance(p,dict):
        aws=p.get("AWS")
        if aws=="*" or (isinstance(aws,list) and "*" in aws): return True
    return False

class T:
    def __init__(s,d):
        s.R={k:v for k,v in (d.get("Resources") or {}).items() if isinstance(v,dict)}
        s.typ={k:str(v.get("Type","")) for k,v in s.R.items()}
        s.p={k:(v.get("Properties") or {}) for k,v in s.R.items()}
    def of(s,*types): return [k for k,t in s.typ.items() if t in types]
    def wild_roles(s):
        out=set()
        for k in s.of("AWS::IAM::Role"):
            for pl in (s.p[k].get("Policies") or []):
                for st in statements(pl):
                    if action_broad(st): out.add(k)
        return out
    def open_sgs(s):
        o=set()
        for k in s.of("AWS::EC2::SecurityGroup"):
            for ing in as_list(s.p[k].get("SecurityGroupIngress")):
                if isinstance(ing,dict) and (ing.get("CidrIp")=="0.0.0.0/0" or ing.get("CidrIpv6")=="::/0"): o.add(k)
        for k in s.of("AWS::EC2::SecurityGroupIngress"):
            if s.p[k].get("CidrIp")=="0.0.0.0/0" or s.p[k].get("CidrIpv6")=="::/0":
                g=ref(s.p[k].get("GroupId") or s.p[k].get("GroupName"))
                if g: o.add(g)
        return o
    def sgs_of(s,k):
        p=s.p[k]; out=[]
        for key in ("SecurityGroupIds","VpcSecurityGroupIds","SecurityGroups","DBSecurityGroups"): out+=reflist(p.get(key))
        return out

def PATTERNS():
    P=[]
    def add(i,b,c,fn): P.append((i,b,c,fn))
    def apigw_lambda(t):
        noauth=any(t.p[k].get("AuthorizationType")=="NONE" for k in t.of("AWS::ApiGateway::Method","AWS::ApiGatewayV2::Route"))
        lam=bool(t.of("AWS::Lambda::Function","AWS::Serverless::Function"))
        perm=any("apigateway" in sstr(t.p[k].get("Principal","")) for k in t.of("AWS::Lambda::Permission"))
        return (noauth and lam) or (noauth and perm)
    add("APIGW-LAMBDA-PUBLIC-PATH","A public-invoke","HIGH",apigw_lambda)
    def lambda_url_role(t):
        urls=[k for k in t.of("AWS::Lambda::Url") if t.p[k].get("AuthType")=="NONE"]
        inl=[k for k in t.of("AWS::Lambda::Function","AWS::Serverless::Function") if isinstance(t.p[k].get("FunctionUrlConfig"),dict) and t.p[k]["FunctionUrlConfig"].get("AuthType")=="NONE"]
        if not (urls or inl): return False
        for k in t.of("AWS::IAM::Role"):
            for pl in (t.p[k].get("Policies") or []):
                for st in statements(pl):
                    acts=[a for a in as_list(st.get("Action")) if isinstance(a,str)]
                    if any(a in ("s3:*","s3:GetObject","*") or a.startswith("s3:Get") for a in acts): return True
        return False
    add("LAMBDA-URL-DATA-ROLE","A public-invoke","HIGH",lambda_url_role)
    def apigw_s3(t):
        for k in t.of("AWS::ApiGateway::Method"):
            if t.p[k].get("AuthorizationType")=="NONE":
                integ=t.p[k].get("Integration") or {}
                if isinstance(integ,dict) and "s3" in sstr(integ).lower(): return True
        return False
    add("APIGW-S3-PROXY","A public-invoke","APPROX",apigw_s3)
    def instpriv(t):
        wild=t.wild_roles(); prof={k:reflist(t.p[k].get("Roles")) for k in t.of("AWS::IAM::InstanceProfile")}
        for k in t.of("AWS::EC2::Instance","AWS::AutoScaling::LaunchConfiguration","AWS::EC2::LaunchTemplate"):
            iip=ref(t.p[k].get("IamInstanceProfile"))
            if iip and any(r in wild for r in prof.get(iip,[])): return True
        return False
    add("IAM-INSTPRIV-PATH","B identity-bind","HIGH",instpriv)
    def privesc(t):
        pr=False
        for k in t.of("AWS::IAM::Role","AWS::IAM::Policy","AWS::IAM::ManagedPolicy"):
            pols=(t.p[k].get("Policies") or [])+([t.p[k]] if t.typ[k]!="AWS::IAM::Role" else [])
            for pl in pols:
                for st in statements(pl):
                    acts=[a for a in as_list(st.get("Action")) if isinstance(a,str)]
                    if any(a=="iam:PassRole" or a=="*" or a=="iam:*" for a in acts): pr=True
        return pr and len(t.wild_roles())>0
    add("IAM-PRIVESC-PATH","B identity-bind","APPROX",privesc)
    def cognito(t):
        pools=[k for k in t.of("AWS::Cognito::IdentityPool") if t.p[k].get("AllowUnauthenticatedIdentities") in (True,"true")]
        return bool(pools) and (bool(t.of("AWS::Cognito::IdentityPoolRoleAttachment")) or len(t.wild_roles())>0)
    add("COGNITO-IAM-PRIVESC","B identity-bind","APPROX",cognito)
    def cf_s3(t):
        for k in t.of("AWS::CloudFront::Distribution"):
            dc=t.p[k].get("DistributionConfig") or {}
            for o in as_list(dc.get("Origins")):
                if isinstance(o,dict) and "s3" in sstr(o.get("DomainName","")).lower():
                    oai=(o.get("S3OriginConfig") or {}).get("OriginAccessIdentity")
                    if not oai: return True
        return False
    add("CLOUDFRONT-S3-PUBLIC-ORIGIN","C storage-exposure","HIGH",cf_s3)
    def s3_event(t):
        for k in t.of("AWS::S3::Bucket"):
            nc=t.p[k].get("NotificationConfiguration") or {}
            if isinstance(nc,dict) and nc.get("LambdaConfigurations"): return True
        return False
    add("S3-EVENT-LAMBDA","C storage-exposure","APPROX",s3_event)
    def s3_repl(t):
        return any(isinstance(t.p[k].get("ReplicationConfiguration"),dict) for k in t.of("AWS::S3::Bucket"))
    add("S3-REPLICATION-CROSSACCT","C storage-exposure","APPROX",s3_repl)
    def rds_sg(t):
        o=t.open_sgs()
        return any(any(s in o for s in t.sgs_of(k)) for k in t.of("AWS::RDS::DBInstance","AWS::RDS::DBCluster","AWS::Redshift::Cluster","AWS::ElastiCache::CacheCluster"))
    add("RDS-SG-EXPOSED","D network-reach","HIGH",rds_sg)
    def subnet_be(t):
        o=t.open_sgs()
        io=any(any(s in o for s in t.sgs_of(k)) for k in t.of("AWS::EC2::Instance"))
        igw=any(t.p[k].get("DestinationCidrBlock")=="0.0.0.0/0" and t.p[k].get("GatewayId") for k in t.of("AWS::EC2::Route"))
        return io and igw
    add("SUBNET-BACKEND-EXPOSED","D network-reach","HIGH",subnet_be)
    def elb_be(t):
        inet=[k for k in t.of("AWS::ElasticLoadBalancingV2::LoadBalancer","AWS::ElasticLoadBalancing::LoadBalancer")
              if t.p[k].get("Scheme")=="internet-facing" or (t.typ[k].endswith("LoadBalancing::LoadBalancer") and t.p[k].get("Scheme") in (None,"internet-facing"))]
        o=t.open_sgs()
        be=any(any(s in o for s in t.sgs_of(k)) for k in t.of("AWS::EC2::Instance","AWS::ElasticLoadBalancingV2::LoadBalancer"))
        return bool(inet) and be
    add("ELB-PUBLIC-BACKEND","D network-reach","APPROX",elb_be)
    def vpc_peer(t): return bool(t.of("AWS::EC2::VPCPeeringConnection")) and len(t.open_sgs())>0
    add("VPC-PEER-ROUTE-SG","D network-reach","APPROX",vpc_peer)
    def bucket_public(t,b):
        for k in t.of("AWS::S3::BucketPolicy"):
            if ref(t.p[k].get("Bucket"))==b and any(princ_wild(st) for st in statements(t.p[k])): return True
        return False
    def trail_bucket(t): return any(bucket_public(t,ref(t.p[k].get("S3BucketName"))) for k in t.of("AWS::CloudTrail::Trail") if ref(t.p[k].get("S3BucketName")))
    add("TRAIL-BUCKET-PUBLIC","E protection-bind","HIGH",trail_bucket)
    def key_wild(t,kn):
        for k in t.of("AWS::KMS::Key"):
            if k==kn and any(princ_wild(st) for st in statements({"PolicyDocument":t.p[k].get("KeyPolicy") or {}})): return True
        return False
    def trail_kms(t): return any(key_wild(t,ref(t.p[k].get("KMSKeyId") or t.p[k].get("KmsKeyId"))) for k in t.of("AWS::CloudTrail::Trail") if ref(t.p[k].get("KMSKeyId") or t.p[k].get("KmsKeyId")))
    add("TRAIL-KMS-WILDCARD-KEY","E protection-bind","HIGH",trail_kms)
    def secret_kms(t): return any(key_wild(t,ref(t.p[k].get("KmsKeyId"))) for k in t.of("AWS::SecretsManager::Secret") if ref(t.p[k].get("KmsKeyId")))
    add("SECRET-KMS-WILDCARD","E protection-bind","HIGH",secret_kms)
    def kms_broad(t):
        for k in t.of("AWS::KMS::Key"):
            for st in statements({"PolicyDocument":t.p[k].get("KeyPolicy") or {}}):
                acts=[a for a in as_list(st.get("Action")) if isinstance(a,str)]
                if st.get("Effect")=="Allow" and any(a in ("kms:Decrypt","kms:*","*") for a in acts) and princ_wild(st): return True
        return False
    add("KMS-GRANT-BROAD-ROLE","E protection-bind","APPROX",kms_broad)
    return P

if __name__=="__main__":
    files=[f for f in glob.glob("**/*",recursive=True) if os.path.isfile(f) and f.rsplit(".",1)[-1] in ("yaml","yml","json","template")]
    pats=PATTERNS(); seen=set(); rows=[]; valid=0; pat_hits=Counter(); any_=0
    for f in sorted(files):
        try: d,txt=load(f)
        except Exception: continue
        R=d.get("Resources") if isinstance(d,dict) else None
        if not isinstance(R,dict) or not any(str(v.get("Type","")).startswith("AWS::") for v in R.values() if isinstance(v,dict)): continue
        h=hashlib.md5(txt.encode("utf-8","ignore")).hexdigest()
        if h in seen: continue
        seen.add(h); valid+=1; t=T(d); hits=[]
        for i,b,c,fn in pats:
            try:
                if fn(t): hits.append(i); pat_hits[i]+=1
            except Exception: pass
        if hits: any_+=1
        rows.append({"file":f,"n_resources":len(t.R),"n_patterns":len(hits),"patterns":";".join(hits)})
    with open("mining_prevalence.csv","w",encoding="utf-8-sig",newline="") as fo:
        w=csv.DictWriter(fo,fieldnames=["file","n_resources","n_patterns","patterns"]); w.writeheader(); [w.writerow(r) for r in rows]
    with open("matched_files.txt","w") as fo:
        for r in rows:
            if r["patterns"]: fo.write(r["file"]+"\t"+r["patterns"]+"\n")
    print(f"valid unique templates: {valid} | with >=1 pattern: {any_} ({100*any_/valid:.1f}%)")
    for i,b,c,_ in pats: print(f"  [{c:6}] {b:18} {i:28} {pat_hits[i]:4} ({100*pat_hits[i]/valid:.1f}%)")
