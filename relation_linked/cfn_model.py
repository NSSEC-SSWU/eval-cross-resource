"""CloudFormation parsing helpers for the benchmark-oriented relation prototype.

This is intentionally not a complete CloudFormation interpreter.  It implements
only the reference and policy semantics needed by the predefined Core relations
used by the artifact.
"""
from __future__ import annotations
import json
import re
from typing import Any
import yaml

class CfnLoader(yaml.SafeLoader):
    pass

def _intrinsic_constructor(tag: str):
    def ctor(loader: CfnLoader, node: yaml.Node):
        key = "Ref" if tag == "Ref" else "Fn::" + tag
        if isinstance(node, yaml.ScalarNode):
            return {key: loader.construct_scalar(node)}
        if isinstance(node, yaml.SequenceNode):
            return {key: loader.construct_sequence(node, deep=True)}
        return {key: loader.construct_mapping(node, deep=True)}
    return ctor

for _tag in ["Ref","Sub","GetAtt","Join","Select","Split","ImportValue",
             "GetAZs","FindInMap","Base64","If","And","Or","Not","Equals",
             "Condition","Cidr","Transform"]:
    CfnLoader.add_constructor("!" + _tag, _intrinsic_constructor(_tag))

def load_template(path):
    text = open(path, encoding="utf-8", errors="ignore").read()
    if str(path).lower().endswith(".json"):
        return json.loads(text)
    return yaml.load(text, Loader=CfnLoader)

def as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]

def ref(value: Any):
    """Resolve a direct Ref/GetAtt to its logical resource id, if present."""
    if isinstance(value, dict):
        if "Ref" in value:
            return value["Ref"]
        if "Fn::GetAtt" in value:
            v = value["Fn::GetAtt"]
            return v[0] if isinstance(v, list) else str(v).split(".")[0]
    return value if isinstance(value, str) else None

def reflist(value: Any) -> list[str]:
    return [r for r in (ref(x) for x in as_list(value)) if r]

def stringify(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, sort_keys=True)

def all_refs(value: Any) -> set[str]:
    """Collect logical ids referenced through Ref/GetAtt/Sub recursively."""
    out: set[str] = set()
    if isinstance(value, dict):
        if "Ref" in value and isinstance(value["Ref"], str):
            out.add(value["Ref"])
        if "Fn::GetAtt" in value:
            v = value["Fn::GetAtt"]
            if isinstance(v, list) and v and isinstance(v[0], str):
                out.add(v[0])
            elif isinstance(v, str):
                out.add(v.split(".")[0])
        if "Fn::Sub" in value:
            sub = value["Fn::Sub"]
            template = sub[0] if isinstance(sub, list) and sub else sub
            if isinstance(template, str):
                for name in re.findall(r"\$\{([A-Za-z0-9]+)(?:\.[^}]*)?\}", template):
                    out.add(name)
        for v in value.values():
            out.update(all_refs(v))
    elif isinstance(value, list):
        for v in value:
            out.update(all_refs(v))
    return out

def statements(policy: Any) -> list[dict]:
    if not isinstance(policy, dict):
        return []
    doc = policy.get("PolicyDocument", policy)
    if not isinstance(doc, dict):
        return []
    return [x for x in as_list(doc.get("Statement")) if isinstance(x, dict)]

def _actions(statement: dict) -> list[str]:
    return [a for a in as_list(statement.get("Action")) if isinstance(a, str)]

def _resources(statement: dict) -> list[str]:
    return [r for r in as_list(statement.get("Resource")) if isinstance(r, str)]

def action_broad(statement: dict) -> bool:
    if statement.get("Effect") != "Allow":
        return False
    actions = _actions(statement)
    resources = _resources(statement)
    if "*" in actions:
        return True
    return any(a.endswith(":*") for a in actions) and "*" in resources

def resource_scope_broad(resource: str) -> bool:
    if resource == "*":
        return True
    # Cross-bucket / cross-resource wildcard forms used by the benchmark.
    return resource in {"arn:aws:s3:::*", "arn:aws:s3:::*/*"} or ":*" in resource

def statement_sensitive(statement: dict) -> bool:
    """Benchmark-oriented broad/sensitive IAM permission test."""
    if statement.get("Effect") != "Allow":
        return False
    acts = [a.lower() for a in _actions(statement)]
    resources = _resources(statement)
    if "*" in acts or any(a.endswith(":*") for a in acts):
        return True
    sensitive_prefixes = (
        "iam:", "sts:assumerole", "kms:decrypt", "kms:generatedatakey",
        "kms:creategrant", "secretsmanager:getsecretvalue", "s3:delete",
        "s3:put", "s3:getobject", "dynamodb:put", "dynamodb:delete",
    )
    if any(any(a.startswith(p) for p in sensitive_prefixes) for a in acts):
        return any(resource_scope_broad(r) for r in resources)
    return False

def principal_wild(statement: dict) -> bool:
    if statement.get("Effect") != "Allow":
        return False
    principal = statement.get("Principal")
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws = principal.get("AWS")
        return aws == "*" or (isinstance(aws, list) and "*" in aws)
    return False

def condition_restricts_source(statement: dict) -> bool:
    cond = statement.get("Condition")
    if not isinstance(cond, dict):
        return False
    text = stringify(cond).lower()
    return any(x in text for x in ("sourcearn", "sourceaccount", "principalarn", "principalorgid"))

class TemplateModel:
    """Resource registry plus benchmark-oriented reference helpers."""
    def __init__(self, doc: dict, include_attached_policies: bool = False):
        resources = (doc or {}).get("Resources") or {}
        self.resources = {k:v for k,v in resources.items() if isinstance(v,dict)}
        self.types = {k:str(v.get("Type", "")) for k,v in self.resources.items()}
        self.props = {k:(v.get("Properties") or {}) for k,v in self.resources.items()}
        self.include_attached_policies = include_attached_policies

    def of(self, *types: str) -> list[str]:
        return [k for k,t in self.types.items() if t in types]

    def refs(self, value: Any) -> set[str]:
        return {r for r in all_refs(value) if r in self.resources}

    def policies_for_role(self, role_id: str) -> list[dict]:
        out = []
        if role_id in self.props:
            out.extend([p for p in self.props[role_id].get("Policies") or [] if isinstance(p, dict)])
        if self.include_attached_policies:
            for pol in self.of("AWS::IAM::Policy", "AWS::IAM::ManagedPolicy"):
                if role_id in reflist(self.props[pol].get("Roles")):
                    out.append(self.props[pol])
        return out

    def role_sensitive(self, role_id: str) -> bool:
        return any(statement_sensitive(st)
                   for policy in self.policies_for_role(role_id)
                   for st in statements(policy))

    def broad_roles(self) -> set[str]:
        return {r for r in self.of("AWS::IAM::Role") if self.role_sensitive(r)}

    def role_trust_broad(self, role_id: str) -> bool:
        doc = self.props.get(role_id, {}).get("AssumeRolePolicyDocument") or {}
        for st in statements(doc):
            if principal_wild(st) and not condition_restricts_source(st):
                return True
        return False

    def role_of_function(self, fn_id: str):
        return ref(self.props.get(fn_id, {}).get("Role"))

    def open_ingress(self, sg_id: str) -> list[dict]:
        out = []
        if self.types.get(sg_id) == "AWS::EC2::SecurityGroup":
            for ing in as_list(self.props[sg_id].get("SecurityGroupIngress")):
                if isinstance(ing, dict) and (ing.get("CidrIp") == "0.0.0.0/0" or ing.get("CidrIpv6") == "::/0"):
                    out.append(ing)
        for ing_id in self.of("AWS::EC2::SecurityGroupIngress"):
            p = self.props[ing_id]
            group = ref(p.get("GroupId") or p.get("GroupName"))
            if group == sg_id and (p.get("CidrIp") == "0.0.0.0/0" or p.get("CidrIpv6") == "::/0"):
                out.append(p)
        return out

    def open_security_groups(self) -> set[str]:
        return {sg for sg in self.of("AWS::EC2::SecurityGroup") if self.open_ingress(sg)}

    def security_groups_of(self, resource_id: str) -> list[str]:
        p = self.props.get(resource_id, {})
        out = []
        for key in ("SecurityGroupIds","VpcSecurityGroupIds","VPCSecurityGroups","SecurityGroups","DBSecurityGroups"):
            out.extend(reflist(p.get(key)))
        for ni in as_list(p.get("NetworkInterfaces")):
            if isinstance(ni, dict):
                out.extend(reflist(ni.get("GroupSet")))
        return out

    def subnet_of_instance(self, instance_id: str):
        p = self.props.get(instance_id, {})
        direct = ref(p.get("SubnetId"))
        if direct:
            return direct
        for ni in as_list(p.get("NetworkInterfaces")):
            if isinstance(ni, dict):
                sid = ref(ni.get("SubnetId"))
                if sid:
                    return sid
        return None

    def instance_public_ip_enabled(self, instance_id: str) -> bool:
        p = self.props.get(instance_id, {})
        for ni in as_list(p.get("NetworkInterfaces")):
            if isinstance(ni, dict) and ni.get("AssociatePublicIpAddress") in (True, "true"):
                return True
        subnet = self.subnet_of_instance(instance_id)
        return bool(subnet and self.props.get(subnet, {}).get("MapPublicIpOnLaunch") in (True, "true"))
