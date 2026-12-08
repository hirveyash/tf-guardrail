"""tf-guardrail: scan Terraform (AWS) for security misconfigurations. Prints findings, writes SARIF, gates CI.

Usage: python tf_guardrail.py PATH [--sarif out.sarif] [--fail-on error|warning|none]
"""

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

import hcl2

RULES = []  # (id, title, severity, nist, resource types, check function)


def rule(rid, title, severity, nist, *types):
    def add(fn):
        RULES.append((rid, title, severity, nist, types, fn))
        return fn
    return add


@dataclass
class Res:
    type: str
    name: str
    cfg: dict
    file: str
    line: int


@dataclass
class Finding:
    rule: str
    title: str
    severity: str  # "error" | "warning"
    nist: str
    file: str
    line: int
    resource: str


def clean(v):
    """python-hcl2 keeps quotes around strings; strip them and the block marker, recursively."""
    if isinstance(v, str):
        return v[1:-1] if len(v) > 1 and v[0] == v[-1] == '"' else v
    if isinstance(v, list):
        return [clean(x) for x in v]
    if isinstance(v, dict):
        return {clean(k): clean(x) for k, x in v.items() if k != "__is_block__"}
    return v


def load(path):
    """Collect every resource under path (a file or a folder of .tf files)."""
    p = Path(path)
    files = [p] if p.is_file() else sorted(p.rglob("*.tf"))
    found, providers = [], []
    for f in files:
        text = f.read_text(encoding="utf-8")
        doc = clean(hcl2.loads(text))
        for block in doc.get("resource", []):
            for rtype, named in block.items():
                for name, cfg in named.items():
                    m = re.search(rf'resource\s+"{re.escape(rtype)}"\s+"{re.escape(name)}"', text)
                    line = text[:m.start()].count("\n") + 1 if m else 1
                    found.append(Res(rtype, name, cfg, str(f), line))
        for block in doc.get("provider", []):
            for ptype, cfg in block.items():
                m = re.search(rf'provider\s+"{re.escape(ptype)}"', text)
                line = text[:m.start()].count("\n") + 1 if m else 1
                providers.append(Res("provider." + ptype, "", cfg, str(f), line))
    return found + providers


def on(v):
    return str(v).lower() == "true"


def has_companion(res, all_res, ctype):
    """True if some `ctype` resource references this resource (e.g. its bucket id)."""
    ref = f"{res.type}.{res.name}"
    return any(r.type == ctype and ref in json.dumps(r.cfg) for r in all_res)


def num(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def world(b):
    return ("0.0.0.0/0" in (b.get("cidr_blocks") or []) or "::/0" in (b.get("ipv6_cidr_blocks") or [])
            or b.get("cidr_ipv4") == "0.0.0.0/0" or b.get("cidr_ipv6") == "::/0")


def ingress_blocks(r):
    if r.type == "aws_security_group":
        return r.cfg.get("ingress") or []
    if r.type == "aws_security_group_rule" and r.cfg.get("type") == "ingress":
        return [r.cfg]
    if r.type == "aws_vpc_security_group_ingress_rule":
        return [r.cfg]
    return []


def all_ports(b):
    proto = str(b.get("protocol", b.get("ip_protocol", "")))
    return proto == "-1" or (num(b.get("from_port")) == 0 and num(b.get("to_port")) == 65535)


def covers(b, port):
    lo, hi = num(b.get("from_port")), num(b.get("to_port"))
    return lo is not None and hi is not None and lo <= port <= hi


SG = ("aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule")


@rule("TFG-S3-001", "S3 bucket ACL allows public access", "error", "AC-3, AC-6", "aws_s3_bucket", "aws_s3_bucket_acl")
def _(r, all_res):
    return r.cfg.get("acl") in ("public-read", "public-read-write", "authenticated-read")


@rule("TFG-S3-002", "S3 bucket has no server-side encryption", "warning", "SC-28", "aws_s3_bucket")
def _(r, all_res):
    return not r.cfg.get("server_side_encryption_configuration") and not has_companion(
        r, all_res, "aws_s3_bucket_server_side_encryption_configuration")


@rule("TFG-S3-003", "S3 bucket has no public access block", "warning", "AC-3, AC-4", "aws_s3_bucket")
def _(r, all_res):
    return not has_companion(r, all_res, "aws_s3_bucket_public_access_block")


@rule("TFG-SG-001", "Security group opens SSH (22) to the internet", "error", "SC-7, AC-4", *SG)
def _(r, all_res):
    return any(world(b) and not all_ports(b) and covers(b, 22) for b in ingress_blocks(r))


@rule("TFG-SG-002", "Security group opens RDP (3389) to the internet", "error", "SC-7, AC-4", *SG)
def _(r, all_res):
    return any(world(b) and not all_ports(b) and covers(b, 3389) for b in ingress_blocks(r))


@rule("TFG-SG-003", "Security group allows all ports from the internet", "error", "SC-7, AC-4", *SG)
def _(r, all_res):
    return any(world(b) and all_ports(b) for b in ingress_blocks(r))


@rule("TFG-EBS-001", "EBS volume is not encrypted", "warning", "SC-28", "aws_ebs_volume")
def _(r, all_res):
    return not on(r.cfg.get("encrypted"))


@rule("TFG-RDS-001", "RDS instance storage is not encrypted", "warning", "SC-28", "aws_db_instance")
def _(r, all_res):
    return not on(r.cfg.get("storage_encrypted"))


@rule("TFG-RDS-002", "RDS instance is publicly accessible", "error", "SC-7, AC-3", "aws_db_instance")
def _(r, all_res):
    return on(r.cfg.get("publicly_accessible"))


@rule("TFG-RDS-003", "RDS password is hardcoded in code", "error", "IA-5", "aws_db_instance")
def _(r, all_res):
    pw = r.cfg.get("password")
    return isinstance(pw, str) and "${" not in pw  # a var./data./ reference interpolates; a literal does not


@rule("TFG-IAM-001", "IAM policy allows Action \"*\" on Resource \"*\"", "error", "AC-6",
      "aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy")
def _(r, all_res):
    # shortcut: regex over the policy JSON text, not a parsed policy; misses Action lists mixing "*" with others
    # split across statements, so upgrade to parsing the jsonencode() body when that matters.
    p = str(r.cfg.get("policy", ""))
    return bool(re.search(r'"?Action"?\s*[:=]\s*\[?\s*\\?"\*\\?"', p) and re.search(r'"?Resource"?\s*[:=]\s*\[?\s*\\?"\*\\?"', p))


@rule("TFG-CT-001", "CloudTrail log file validation is off", "warning", "AU-9, AU-10", "aws_cloudtrail")
def _(r, all_res):
    return not on(r.cfg.get("enable_log_file_validation"))


@rule("TFG-KMS-001", "KMS key rotation is off", "warning", "SC-12", "aws_kms_key")
def _(r, all_res):
    return not on(r.cfg.get("enable_key_rotation"))


@rule("TFG-EC2-001", "EC2 instance does not require IMDSv2", "warning", "AC-3, SC-7", "aws_instance")
def _(r, all_res):
    meta = (r.cfg.get("metadata_options") or [{}])[0]
    return meta.get("http_tokens") != "required"


@rule("TFG-PROV-001", "AWS provider has hardcoded credentials", "error", "IA-5", "provider.aws")
def _(r, all_res):
    return any(isinstance(r.cfg.get(k), str) and "${" not in r.cfg[k] for k in ("access_key", "secret_key"))


def scan(path):
    all_res = load(path)
    return [Finding(rid, title, sev, nist, r.file, r.line, r.type + (f".{r.name}" if r.name else ""))
            for r in all_res
            for rid, title, sev, nist, types, fn in RULES
            if r.type in types and fn(r, all_res)]


def to_sarif(findings):
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "tf-guardrail", "rules": [
            {"id": rid, "shortDescription": {"text": title}, "properties": {"nist-800-53": nist}}
            for rid, title, _, nist, _, _ in RULES]}},
        "results": [{"ruleId": f.rule, "level": f.severity,
                     "message": {"text": f"{f.title} ({f.resource})"},
                     "locations": [{"physicalLocation": {
                         "artifactLocation": {"uri": Path(f.file).as_posix()},
                         "region": {"startLine": f.line}}}]} for f in findings]}]}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("path")
    ap.add_argument("--sarif", help="write SARIF 2.1.0 here (GitHub code scanning reads it)")
    ap.add_argument("--fail-on", choices=["error", "warning", "none"], default="error")
    args = ap.parse_args(argv)
    findings = scan(args.path)
    for f in findings:
        print(f"{f.file}:{f.line}  {f.severity.upper():7} {f.rule}  {f.title}  [{f.resource}] NIST {f.nist}")
    print(f"{len(findings)} finding(s)")
    if os.environ.get("GITHUB_ACTIONS"):  # inline annotations on the pull request
        for f in findings:
            print(f"::{f.severity} file={Path(f.file).as_posix()},line={f.line},title={f.rule}::{f.title} ({f.resource})")
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(to_sarif(findings), indent=2), encoding="utf-8")
    bad = {"error": {"error"}, "warning": {"error", "warning"}, "none": set()}[args.fail_on]
    return 1 if any(f.severity in bad for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
