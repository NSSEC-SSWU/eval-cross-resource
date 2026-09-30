"""Small CloudFormation parsing helpers used by the relation-linked case study.

This module intentionally supports only the template features needed by the
controlled benchmark. It is not a general CloudFormation interpreter.
"""
from __future__ import annotations
import json
from typing import Any, Iterable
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

def statements(policy: Any) -> list[dict]:
    if not isinstance(policy, dict):
        return []
    doc = policy.get("PolicyDocument", policy)
    if not isinstance(doc, dict):
        return []
    return [x for x in as_list(doc.get("Statement")) if isinstance(x, dict)]

def action_broad(statement: dict) -> bool:
    if statement.get("Effect") != "Allow":
        return False
    actions = [a for a in as_list(statement.get("Action")) if isinstance(a, str)]
    resources = [r for r in as_list(statement.get("Resource")) if isinstance(r, str)]
    if "*" in actions:
        return True
    return any(a.endswith(":*") for a in actions) and "*" in resources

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

class TemplateModel:
    """Resource registry plus lightweight reference helpers."""
    def __init__(self, doc: dict, include_attached_policies: bool = False):
        resources = (doc or {}).get("Resources") or {}
        self.resources = {k:v for k,v in resources.items() if isinstance(v,dict)}
        self.types = {k:str(v.get("Type", "")) for k,v in self.resources.items()}
        self.props = {k:(v.get("Properties") or {}) for k,v in self.resources.items()}
        self.include_attached_policies = include_attached_policies

    def of(self, *types: str) -> list[str]:
        return [k for k,t in self.types.items() if t in types]

    def broad_roles(self) -> set[str]:
        roles = set()
        # Inline role policies.
        for role in self.of("AWS::IAM::Role"):
            for policy in self.props[role].get("Policies") or []:
                if any(action_broad(st) for st in statements(policy)):
                    roles.add(role)
        # Paper's improved layer: include standalone policy attachments.
        if self.include_attached_policies:
            for pol in self.of("AWS::IAM::Policy", "AWS::IAM::ManagedPolicy"):
                if any(action_broad(st) for st in statements(self.props[pol])):
                    roles.update(reflist(self.props[pol].get("Roles")))
        return roles

    def open_security_groups(self) -> set[str]:
        out = set()
        for sg in self.of("AWS::EC2::SecurityGroup"):
            for ing in as_list(self.props[sg].get("SecurityGroupIngress")):
                if isinstance(ing, dict) and (ing.get("CidrIp") == "0.0.0.0/0" or ing.get("CidrIpv6") == "::/0"):
                    out.add(sg)
        for ing_id in self.of("AWS::EC2::SecurityGroupIngress"):
            p = self.props[ing_id]
            if p.get("CidrIp") == "0.0.0.0/0" or p.get("CidrIpv6") == "::/0":
                group = ref(p.get("GroupId") or p.get("GroupName"))
                if group:
                    out.add(group)
        return out

    def security_groups_of(self, resource_id: str) -> list[str]:
        p = self.props.get(resource_id, {})
        out = []
        for key in ("SecurityGroupIds","VpcSecurityGroupIds","SecurityGroups","DBSecurityGroups"):
            out.extend(reflist(p.get(key)))
        return out
