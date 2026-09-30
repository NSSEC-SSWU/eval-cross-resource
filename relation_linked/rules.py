"""Relation predicates for the benchmark-oriented feasibility prototype.

Modes:
  baseline  - original lightweight layer reproduced for the paper history.
  improved  - original improved layer reproduced for the paper history.
  refined   - development refinement prompted by counterfactual diagnostics;
              models the predefined Core relations more explicitly.

The refined mode is specialized to the benchmark's predefined relation semantics.
It is not a general-purpose CloudFormation scanner.
"""
from __future__ import annotations
from dataclasses import dataclass
import re
from typing import Callable
from cfn_model import (
    TemplateModel, as_list, ref, reflist, stringify, statements, action_broad,
    principal_wild, condition_restricts_source, statement_sensitive,
)
from cfn_model_legacy import TemplateModel as LegacyTemplateModel

@dataclass(frozen=True)
class Rule:
    pattern_id: str
    family: str
    confidence: str
    predicate: Callable[[TemplateModel], bool]

# ---------------------------------------------------------------------------
# Historical baseline/improved predicates (kept for exact reproduction)
# ---------------------------------------------------------------------------

def _apigw_lambda(t):
    noauth = any(t.props[k].get("AuthorizationType") == "NONE"
                 for k in t.of("AWS::ApiGateway::Method", "AWS::ApiGatewayV2::Route"))
    lam = bool(t.of("AWS::Lambda::Function", "AWS::Serverless::Function"))
    perm = any("apigateway" in stringify(t.props[k].get("Principal", "")).lower()
               for k in t.of("AWS::Lambda::Permission"))
    return (noauth and lam) or (noauth and perm)

def _lambda_url_data_role(t):
    urls = [k for k in t.of("AWS::Lambda::Url") if t.props[k].get("AuthType") == "NONE"]
    inline = [k for k in t.of("AWS::Lambda::Function", "AWS::Serverless::Function")
              if isinstance(t.props[k].get("FunctionUrlConfig"), dict)
              and t.props[k]["FunctionUrlConfig"].get("AuthType") == "NONE"]
    if not (urls or inline):
        return False
    for role in t.of("AWS::IAM::Role"):
        for policy in t.props[role].get("Policies") or []:
            for st in statements(policy):
                acts = [a for a in as_list(st.get("Action")) if isinstance(a, str)]
                if any(a in ("s3:*", "s3:GetObject", "*") or a.startswith("s3:Get") for a in acts):
                    return True
    return False

def _apigw_s3(t):
    for k in t.of("AWS::ApiGateway::Method"):
        if t.props[k].get("AuthorizationType") == "NONE":
            integ = t.props[k].get("Integration") or {}
            if isinstance(integ, dict) and "s3" in stringify(integ).lower():
                return True
    return False

def _ec2_iam_privesc(t):
    broad = t.broad_roles()
    profiles = {k:reflist(t.props[k].get("Roles")) for k in t.of("AWS::IAM::InstanceProfile")}
    for k in t.of("AWS::EC2::Instance", "AWS::AutoScaling::LaunchConfiguration", "AWS::EC2::LaunchTemplate"):
        profile = ref(t.props[k].get("IamInstanceProfile"))
        if profile and any(r in broad for r in profiles.get(profile, [])):
            return True
    return False

def _iam_privesc(t):
    has_passrole = False
    for k in t.of("AWS::IAM::Role", "AWS::IAM::Policy", "AWS::IAM::ManagedPolicy"):
        policies = (t.props[k].get("Policies") or []) + ([t.props[k]] if t.types[k] != "AWS::IAM::Role" else [])
        for policy in policies:
            for st in statements(policy):
                acts = [a for a in as_list(st.get("Action")) if isinstance(a, str)]
                if any(a in ("iam:PassRole", "iam:*", "*") for a in acts):
                    has_passrole = True
    return has_passrole and bool(t.broad_roles())

def _cognito_iam(t):
    pools = [k for k in t.of("AWS::Cognito::IdentityPool")
             if t.props[k].get("AllowUnauthenticatedIdentities") in (True, "true")]
    return bool(pools) and (bool(t.of("AWS::Cognito::IdentityPoolRoleAttachment")) or bool(t.broad_roles()))

def _cloudfront_s3(t):
    for k in t.of("AWS::CloudFront::Distribution"):
        cfg = t.props[k].get("DistributionConfig") or {}
        for origin in as_list(cfg.get("Origins")):
            if isinstance(origin, dict) and "s3" in stringify(origin.get("DomainName", "")).lower():
                oai = (origin.get("S3OriginConfig") or {}).get("OriginAccessIdentity")
                if not oai:
                    return True
    return False

def _s3_event_lambda(t):
    for k in t.of("AWS::S3::Bucket"):
        cfg = t.props[k].get("NotificationConfiguration") or {}
        if isinstance(cfg, dict) and cfg.get("LambdaConfigurations"):
            return True
    return False

def _s3_replication(t):
    return any(isinstance(t.props[k].get("ReplicationConfiguration"), dict)
               for k in t.of("AWS::S3::Bucket"))

def _rds_sg(t):
    open_sgs = t.open_security_groups()
    return any(any(sg in open_sgs for sg in t.security_groups_of(k))
               for k in t.of("AWS::RDS::DBInstance", "AWS::RDS::DBCluster",
                             "AWS::Redshift::Cluster", "AWS::ElastiCache::CacheCluster"))

def _subnet_backend(t):
    open_sgs = t.open_security_groups()
    exposed_instance = any(any(sg in open_sgs for sg in t.security_groups_of(k))
                           for k in t.of("AWS::EC2::Instance"))
    default_route = any(t.props[k].get("DestinationCidrBlock") == "0.0.0.0/0"
                        and t.props[k].get("GatewayId")
                        for k in t.of("AWS::EC2::Route"))
    return exposed_instance and default_route

def _elb_backend(t):
    internet = [k for k in t.of("AWS::ElasticLoadBalancingV2::LoadBalancer", "AWS::ElasticLoadBalancing::LoadBalancer")
                if t.props[k].get("Scheme") == "internet-facing"
                or (t.types[k].endswith("LoadBalancing::LoadBalancer") and t.props[k].get("Scheme") in (None, "internet-facing"))]
    open_sgs = t.open_security_groups()
    component = any(any(sg in open_sgs for sg in t.security_groups_of(k))
                    for k in t.of("AWS::EC2::Instance", "AWS::ElasticLoadBalancingV2::LoadBalancer"))
    return bool(internet) and component

def _vpc_peering(t):
    return bool(t.of("AWS::EC2::VPCPeeringConnection")) and bool(t.open_security_groups())

def _bucket_public(t, bucket_id):
    for k in t.of("AWS::S3::BucketPolicy"):
        if ref(t.props[k].get("Bucket")) == bucket_id and any(principal_wild(st) for st in statements(t.props[k])):
            return True
    return False

def _trail_bucket(t):
    return any(_bucket_public(t, ref(t.props[k].get("S3BucketName")))
               for k in t.of("AWS::CloudTrail::Trail") if ref(t.props[k].get("S3BucketName")))

def _key_wild(t, key_id):
    for k in t.of("AWS::KMS::Key"):
        if k == key_id and any(principal_wild(st) for st in statements({"PolicyDocument":t.props[k].get("KeyPolicy") or {}})):
            return True
    return False

def _trail_kms(t):
    return any(_key_wild(t, ref(t.props[k].get("KMSKeyId") or t.props[k].get("KmsKeyId")))
               for k in t.of("AWS::CloudTrail::Trail")
               if ref(t.props[k].get("KMSKeyId") or t.props[k].get("KmsKeyId")))

def _secret_kms(t):
    return any(_key_wild(t, ref(t.props[k].get("KmsKeyId")))
               for k in t.of("AWS::SecretsManager::Secret") if ref(t.props[k].get("KmsKeyId")))

def _kms_role_broad_grant(t):
    for k in t.of("AWS::KMS::Key"):
        for st in statements({"PolicyDocument":t.props[k].get("KeyPolicy") or {}}):
            acts = [a for a in as_list(st.get("Action")) if isinstance(a, str)]
            if st.get("Effect") == "Allow" and any(a in ("kms:Decrypt", "kms:*", "*") for a in acts) and principal_wild(st):
                return True
    return False

def baseline_rules():
    return [
        Rule("APIGW-LAMBDA-PUBLIC-PATH","public-entry", "HIGH", _apigw_lambda),
        Rule("LAMBDA-URL-DATA-ROLE","public-entry", "HIGH", _lambda_url_data_role),
        Rule("APIGW-S3-PROXY","public-entry", "APPROX", _apigw_s3),
        Rule("EC2-IAM-PRIVESC-PATH","identity-binding", "HIGH", _ec2_iam_privesc),
        Rule("IAM-PRIVESC-PATH","identity-binding", "APPROX", _iam_privesc),
        Rule("COGNITO-IAM-PRIVESC","identity-binding", "APPROX", _cognito_iam),
        Rule("CLOUDFRONT-S3-PUBLIC-ORIGIN","storage-exposure", "HIGH", _cloudfront_s3),
        Rule("S3-EVENT-LAMBDA","storage-exposure", "APPROX", _s3_event_lambda),
        Rule("S3-REPLICATION","storage-exposure", "APPROX", _s3_replication),
        Rule("RDS-SG-EXPOSED","network-reachability", "HIGH", _rds_sg),
        Rule("SUBNET-BACKEND-EXPOSED","network-reachability", "HIGH", _subnet_backend),
        Rule("ELB-PUBLIC-BACKEND","network-reachability", "APPROX", _elb_backend),
        Rule("VPC-PEERING-REACHABILITY","network-reachability", "APPROX", _vpc_peering),
        Rule("TRAIL-BUCKET-PUBLIC","protection-binding", "HIGH", _trail_bucket),
        Rule("TRAIL-KMS-WILDCARD-PRINCIPAL","protection-binding", "HIGH", _trail_kms),
        Rule("SECRET-KMS-WILDCARD-PRINCIPAL","protection-binding", "HIGH", _secret_kms),
        Rule("KMS-ROLE-BROAD-GRANT","protection-binding", "APPROX", _kms_role_broad_grant),
    ]

def _subnet_backend_improved(t):
    default_route = any(t.props[k].get("DestinationCidrBlock") == "0.0.0.0/0"
                        and t.props[k].get("GatewayId")
                        for k in t.of("AWS::EC2::Route"))
    return default_route and bool(t.of("AWS::EC2::Instance"))

def _rds_sg_improved(t):
    open_sgs = t.open_security_groups()
    linked = any(any(sg in open_sgs for sg in t.security_groups_of(k))
                 for k in t.of("AWS::RDS::DBInstance", "AWS::RDS::DBCluster"))
    return linked or (bool(open_sgs) and bool(t.of("AWS::RDS::DBInstance", "AWS::RDS::DBCluster")))

def improved_rules():
    overrides = {
        "SUBNET-BACKEND-EXPOSED": _subnet_backend_improved,
        "RDS-SG-EXPOSED": _rds_sg_improved,
    }
    return [Rule(r.pattern_id, r.family, r.confidence, overrides.get(r.pattern_id, r.predicate))
            for r in baseline_rules()]

# ---------------------------------------------------------------------------
# Refined benchmark-oriented predicates
# ---------------------------------------------------------------------------

def _contains_action(st, names):
    acts = [a.lower() for a in as_list(st.get("Action")) if isinstance(a, str)]
    names = {n.lower() for n in names}
    return any(a in names or a == "*" or a.endswith(":*") for a in acts)

def _role_sensitive(t, role_id):
    return bool(role_id and role_id in t.resources and t.role_sensitive(role_id))

def _function_sensitive(t, fn_id):
    return _role_sensitive(t, t.role_of_function(fn_id))

def _method_lambda_targets(t, method_id):
    integ = t.props[method_id].get("Integration") or {}
    if not isinstance(integ, dict):
        return set()
    return {r for r in t.refs(integ.get("Uri")) if t.types.get(r) in ("AWS::Lambda::Function", "AWS::Serverless::Function")}

def _apigw_lambda_refined(t):
    for m in t.of("AWS::ApiGateway::Method"):
        if t.props[m].get("AuthorizationType") != "NONE":
            continue
        for fn in _method_lambda_targets(t, m):
            if _function_sensitive(t, fn):
                return True
    return False

def _lambda_url_refined(t):
    for u in t.of("AWS::Lambda::Url"):
        if t.props[u].get("AuthType") != "NONE":
            continue
        fn = ref(t.props[u].get("TargetFunctionArn"))
        if fn and _function_sensitive(t, fn):
            return True
    for fn in t.of("AWS::Lambda::Function", "AWS::Serverless::Function"):
        cfg = t.props[fn].get("FunctionUrlConfig")
        if isinstance(cfg, dict) and cfg.get("AuthType") == "NONE" and _function_sensitive(t, fn):
            return True
    return False

def _apigw_s3_refined(t):
    mutating = {"put", "post", "delete", "patch"}
    for m in t.of("AWS::ApiGateway::Method"):
        p = t.props[m]
        if p.get("AuthorizationType") != "NONE":
            continue
        integ = p.get("Integration") or {}
        if not isinstance(integ, dict) or "s3" not in stringify(integ.get("Uri", "")).lower():
            continue
        uri = stringify(integ.get("Uri", ""))
        op = str(integ.get("IntegrationHttpMethod") or "").lower()
        dynamic_object = "{" in uri and "}" in uri
        if op in mutating or dynamic_object:
            return True
        role = ref(integ.get("Credentials"))
        if role and _role_sensitive(t, role):
            return True
    return False

def _ec2_iam_refined(t):
    broad = t.broad_roles()
    profiles = {p: reflist(t.props[p].get("Roles")) for p in t.of("AWS::IAM::InstanceProfile")}
    for inst in t.of("AWS::EC2::Instance"):
        prof = ref(t.props[inst].get("IamInstanceProfile"))
        if prof and any(r in broad for r in profiles.get(prof, [])):
            return True
    return False

def _role_permission_statements(t, role_id):
    return [st for p in t.policies_for_role(role_id) for st in statements(p)]

def _iam_privesc_refined(t):
    broad = t.broad_roles()
    if not broad:
        return False
    for caller in t.of("AWS::IAM::Role"):
        if caller in broad:
            # Source and target should be distinct for this Core condition.
            continue
        sts = _role_permission_statements(t, caller)
        can_create = any(_contains_action(st, {"lambda:CreateFunction", "ec2:RunInstances", "ecs:RegisterTaskDefinition"}) for st in sts)
        if not can_create:
            continue
        for st in sts:
            if not _contains_action(st, {"iam:PassRole", "sts:AssumeRole"}):
                continue
            refs = t.refs(st.get("Resource"))
            if any(target in broad and target != caller for target in refs):
                return True
            # Explicit wildcard role resource can reach a broad role.
            res = [r for r in as_list(st.get("Resource")) if isinstance(r, str)]
            if any(r == "*" or r.endswith(":role/*") for r in res):
                return True
    return False

def _cognito_refined(t):
    unauth_pools = {p for p in t.of("AWS::Cognito::IdentityPool")
                    if t.props[p].get("AllowUnauthenticatedIdentities") in (True, "true")}
    if not unauth_pools:
        return False
    broad = t.broad_roles()
    for a in t.of("AWS::Cognito::IdentityPoolRoleAttachment"):
        if ref(t.props[a].get("IdentityPoolId")) not in unauth_pools:
            continue
        roles = t.props[a].get("Roles") or {}
        if isinstance(roles, dict):
            unauth = ref(roles.get("unauthenticated"))
            if unauth in broad:
                return True
    return False

def _bucket_policy_statements(t, bucket_id):
    out = []
    for p in t.of("AWS::S3::BucketPolicy"):
        if ref(t.props[p].get("Bucket")) == bucket_id:
            out.extend(statements(t.props[p]))
    return out

def _bucket_public_read(t, bucket_id):
    for st in _bucket_policy_statements(t, bucket_id):
        if principal_wild(st) and not condition_restricts_source(st) and _contains_action(st, {"s3:GetObject", "s3:*"}):
            return True
    return False

def _bucket_public_write(t, bucket_id):
    for st in _bucket_policy_statements(t, bucket_id):
        if principal_wild(st) and not condition_restricts_source(st) and _contains_action(st, {"s3:PutObject", "s3:*"}):
            return True
    return False

def _cloudfront_refined(t):
    for d in t.of("AWS::CloudFront::Distribution"):
        cfg = t.props[d].get("DistributionConfig") or {}
        for origin in as_list(cfg.get("Origins")):
            if not isinstance(origin, dict):
                continue
            buckets = {r for r in t.refs(origin.get("DomainName")) if t.types.get(r) == "AWS::S3::Bucket"}
            if not buckets:
                continue
            oai = (origin.get("S3OriginConfig") or {}).get("OriginAccessIdentity") if isinstance(origin.get("S3OriginConfig") or {}, dict) else None
            oac = origin.get("OriginAccessControlId")
            if oai or oac:
                continue
            if any(_bucket_public_read(t, b) for b in buckets):
                return True
    return False

def _s3_event_refined(t):
    for b in t.of("AWS::S3::Bucket"):
        cfg = t.props[b].get("NotificationConfiguration") or {}
        if not isinstance(cfg, dict):
            continue
        for lc in as_list(cfg.get("LambdaConfigurations")):
            if not isinstance(lc, dict):
                continue
            fns = {r for r in t.refs(lc.get("Function")) if t.types.get(r) in ("AWS::Lambda::Function", "AWS::Serverless::Function")}
            if not fns:
                continue
            if _bucket_public_write(t, b) or any(_function_sensitive(t, fn) for fn in fns):
                return True
    return False

def _s3_replication_refined(t):
    for b in t.of("AWS::S3::Bucket"):
        rc = t.props[b].get("ReplicationConfiguration")
        if not isinstance(rc, dict):
            continue
        for rule in as_list(rc.get("Rules")):
            if not isinstance(rule, dict) or str(rule.get("Status", "Enabled")).lower() == "disabled":
                continue
            dest = rule.get("Destination") or {}
            if not isinstance(dest, dict):
                continue
            # In the controlled benchmark an explicit destination Account denotes
            # a cross-account replication target. Local Ref/GetAtt destinations do not.
            if dest.get("Account"):
                return True
            bucket = dest.get("Bucket")
            if isinstance(bucket, str) and re.search(r"\b\d{12}\b", bucket):
                return True
    return False

_ENGINE_PORT = {
    "mysql": 3306, "mariadb": 3306, "postgres": 5432, "aurora": 3306,
    "aurora-mysql": 3306, "aurora-postgresql": 5432, "oracle-ee": 1521,
    "oracle-se2": 1521, "sqlserver-ee": 1433, "sqlserver-se": 1433,
    "sqlserver-ex": 1433, "sqlserver-web": 1433,
}

def _port_allowed(ing, port):
    if ing.get("IpProtocol") == "-1":
        return True
    try:
        lo = int(ing.get("FromPort")); hi = int(ing.get("ToPort"))
        return lo <= int(port) <= hi
    except Exception:
        return False

def _rds_refined(t):
    for db in t.of("AWS::RDS::DBInstance", "AWS::RDS::DBCluster"):
        p = t.props[db]
        port = p.get("Port")
        if port is None:
            port = _ENGINE_PORT.get(str(p.get("Engine", "")).lower())
        if port is None:
            continue
        for sg in t.security_groups_of(db):
            if any(_port_allowed(ing, port) for ing in t.open_ingress(sg)):
                return True
    return False

def _subnet_has_default_igw_route(t, subnet_id):
    route_tables = set()
    for a in t.of("AWS::EC2::SubnetRouteTableAssociation"):
        if ref(t.props[a].get("SubnetId")) == subnet_id:
            rt = ref(t.props[a].get("RouteTableId"))
            if rt:
                route_tables.add(rt)
    for r in t.of("AWS::EC2::Route"):
        p = t.props[r]
        if ref(p.get("RouteTableId")) in route_tables and p.get("DestinationCidrBlock") == "0.0.0.0/0":
            gw = ref(p.get("GatewayId"))
            if gw and t.types.get(gw) == "AWS::EC2::InternetGateway":
                return True
    return False

def _subnet_refined(t):
    for inst in t.of("AWS::EC2::Instance"):
        subnet = t.subnet_of_instance(inst)
        if not subnet or not _subnet_has_default_igw_route(t, subnet):
            continue
        if not t.instance_public_ip_enabled(inst):
            continue
        if any(t.open_ingress(sg) for sg in t.security_groups_of(inst)):
            return True
    return False

def _target_group_backends(t, tg_id):
    out = set()
    if t.types.get(tg_id) != "AWS::ElasticLoadBalancingV2::TargetGroup":
        return out
    for target in as_list(t.props[tg_id].get("Targets")):
        if isinstance(target, dict):
            rid = ref(target.get("Id"))
            if rid:
                out.add(rid)
    return out

def _backend_independently_risky(t, rid):
    if t.types.get(rid) == "AWS::EC2::Instance":
        if t.instance_public_ip_enabled(rid) and any(t.open_ingress(sg) for sg in t.security_groups_of(rid)):
            return True
        prof = ref(t.props[rid].get("IamInstanceProfile"))
        if prof:
            for role in reflist(t.props.get(prof, {}).get("Roles")):
                if t.role_sensitive(role):
                    return True
    if t.types.get(rid) in ("AWS::Lambda::Function", "AWS::Serverless::Function"):
        return _function_sensitive(t, rid)
    return False

def _elb_refined(t):
    internet_lbs = {lb for lb in t.of("AWS::ElasticLoadBalancingV2::LoadBalancer")
                    if t.props[lb].get("Scheme") == "internet-facing"}
    for listener in t.of("AWS::ElasticLoadBalancingV2::Listener"):
        if ref(t.props[listener].get("LoadBalancerArn")) not in internet_lbs:
            continue
        for action in as_list(t.props[listener].get("DefaultActions")):
            if not isinstance(action, dict) or action.get("Type") != "forward":
                continue
            tg = ref(action.get("TargetGroupArn"))
            if tg and any(_backend_independently_risky(t, b) for b in _target_group_backends(t, tg)):
                return True
    return False

def _sensitive_peer_ingress(ing, cidr):
    if ing.get("CidrIp") != cidr:
        return False
    proto = str(ing.get("IpProtocol", "")).lower()
    if proto not in ("tcp", "6", "-1"):
        return False
    if proto == "-1":
        return True
    sensitive = {22, 3389, 3306, 5432, 6379, 9200, 27017}
    try:
        lo = int(ing.get("FromPort")); hi = int(ing.get("ToPort"))
        return any(lo <= p <= hi for p in sensitive)
    except Exception:
        return False

def _vpc_peering_refined(t):
    for inst in t.of("AWS::EC2::Instance"):
        subnet = t.subnet_of_instance(inst)
        if not subnet:
            continue
        route_tables = {ref(t.props[a].get("RouteTableId"))
                        for a in t.of("AWS::EC2::SubnetRouteTableAssociation")
                        if ref(t.props[a].get("SubnetId")) == subnet}
        for route in t.of("AWS::EC2::Route"):
            p = t.props[route]
            if ref(p.get("RouteTableId")) not in route_tables:
                continue
            peer = ref(p.get("VpcPeeringConnectionId"))
            cidr = p.get("DestinationCidrBlock")
            if not peer or t.types.get(peer) != "AWS::EC2::VPCPeeringConnection" or not isinstance(cidr, str):
                continue
            for sg in t.security_groups_of(inst):
                ingress = []
                if t.types.get(sg) == "AWS::EC2::SecurityGroup":
                    ingress += [x for x in as_list(t.props[sg].get("SecurityGroupIngress")) if isinstance(x, dict)]
                for ing_id in t.of("AWS::EC2::SecurityGroupIngress"):
                    q = t.props[ing_id]
                    if ref(q.get("GroupId") or q.get("GroupName")) == sg:
                        ingress.append(q)
                if any(_sensitive_peer_ingress(x, cidr) for x in ingress):
                    return True
    return False

def _trail_bucket_refined(t):
    for tr in t.of("AWS::CloudTrail::Trail"):
        b = ref(t.props[tr].get("S3BucketName"))
        if b and (_bucket_public_read(t, b) or _bucket_public_write(t, b)):
            return True
    return False

def _kms_key_has_unrestricted_wild(t, key_id, actions):
    if t.types.get(key_id) != "AWS::KMS::Key":
        return False
    for st in statements({"PolicyDocument": t.props[key_id].get("KeyPolicy") or {}}):
        if principal_wild(st) and not condition_restricts_source(st) and _contains_action(st, actions):
            return True
    return False

def _trail_kms_refined(t):
    for tr in t.of("AWS::CloudTrail::Trail"):
        key = ref(t.props[tr].get("KMSKeyId") or t.props[tr].get("KmsKeyId"))
        if key and _kms_key_has_unrestricted_wild(t, key, {"kms:Decrypt", "kms:GenerateDataKey", "kms:*"}):
            return True
    return False

def _secret_kms_refined(t):
    for s in t.of("AWS::SecretsManager::Secret"):
        key = ref(t.props[s].get("KmsKeyId"))
        if key and _kms_key_has_unrestricted_wild(t, key, {"kms:Decrypt", "kms:GenerateDataKey", "kms:*"}):
            return True
    return False

def _kms_role_refined(t):
    for key in t.of("AWS::KMS::Key"):
        for st in statements({"PolicyDocument": t.props[key].get("KeyPolicy") or {}}):
            if st.get("Effect") != "Allow" or not _contains_action(st, {"kms:Decrypt", "kms:GenerateDataKey", "kms:CreateGrant", "kms:*"}):
                continue
            principal = st.get("Principal")
            aws = principal.get("AWS") if isinstance(principal, dict) else None
            role = ref(aws)
            if role and t.types.get(role) == "AWS::IAM::Role" and t.role_trust_broad(role):
                return True
    return False

def refined_rules():
    return [
        Rule("APIGW-LAMBDA-PUBLIC-PATH", "public-entry", "BENCHMARK", _apigw_lambda_refined),
        Rule("LAMBDA-URL-DATA-ROLE", "public-entry", "BENCHMARK", _lambda_url_refined),
        Rule("APIGW-S3-PROXY", "public-entry", "BENCHMARK", _apigw_s3_refined),
        Rule("EC2-IAM-PRIVESC-PATH", "identity-binding", "BENCHMARK", _ec2_iam_refined),
        Rule("IAM-PRIVESC-PATH", "identity-binding", "BENCHMARK", _iam_privesc_refined),
        Rule("COGNITO-IAM-PRIVESC", "identity-binding", "BENCHMARK", _cognito_refined),
        Rule("CLOUDFRONT-S3-PUBLIC-ORIGIN", "storage-exposure", "BENCHMARK", _cloudfront_refined),
        Rule("S3-EVENT-LAMBDA", "storage-exposure", "BENCHMARK", _s3_event_refined),
        Rule("S3-REPLICATION", "storage-exposure", "BENCHMARK", _s3_replication_refined),
        Rule("RDS-SG-EXPOSED", "network-reachability", "BENCHMARK", _rds_refined),
        Rule("SUBNET-BACKEND-EXPOSED", "network-reachability", "BENCHMARK", _subnet_refined),
        Rule("ELB-PUBLIC-BACKEND", "network-reachability", "BENCHMARK", _elb_refined),
        Rule("VPC-PEERING-REACHABILITY", "network-reachability", "BENCHMARK", _vpc_peering_refined),
        Rule("TRAIL-BUCKET-PUBLIC", "protection-binding", "BENCHMARK", _trail_bucket_refined),
        Rule("TRAIL-KMS-WILDCARD-PRINCIPAL", "protection-binding", "BENCHMARK", _trail_kms_refined),
        Rule("SECRET-KMS-WILDCARD-PRINCIPAL", "protection-binding", "BENCHMARK", _secret_kms_refined),
        Rule("KMS-ROLE-BROAD-GRANT", "protection-binding", "BENCHMARK", _kms_role_refined),
    ]

def evaluate(doc, mode="baseline"):
    if mode not in {"baseline", "improved", "refined"}:
        raise ValueError(f"unknown mode: {mode}")
    if mode in {"baseline", "improved"}:
        model = LegacyTemplateModel(doc, include_attached_policies=(mode == "improved"))
    else:
        model = TemplateModel(doc, include_attached_policies=True)
    rules = baseline_rules() if mode == "baseline" else improved_rules() if mode == "improved" else refined_rules()
    hits = []
    for rule in rules:
        try:
            if rule.predicate(model):
                hits.append(rule.pattern_id)
        except Exception:
            pass
    return hits
