import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import tf_guardrail as g

EX = Path(__file__).resolve().parent.parent / "examples"


def test_insecure_sample_trips_every_rule():
    assert {f.rule for f in g.scan(EX / "insecure")} == {r[0] for r in g.RULES}


def test_secure_sample_is_clean():
    assert g.scan(EX / "secure") == []


def test_provider_finding_has_real_line_and_name():
    f = next(f for f in g.scan(EX / "insecure") if f.rule == "TFG-PROV-001")
    assert (f.line, f.resource) == (1, "provider.aws")


def test_ssh_rule_ignores_private_cidr_and_other_ports(tmp_path):
    (tmp_path / "a.tf").write_text(
        'resource "aws_security_group" "s" {\n'
        '  ingress {\n    from_port = 22\n    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["10.0.0.0/8"]\n  }\n'
        '  ingress {\n    from_port = 443\n    to_port = 443\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n')
    assert g.scan(tmp_path) == []


def test_sarif_shape(tmp_path):
    out = tmp_path / "o.sarif"
    assert g.main([str(EX / "insecure"), "--sarif", str(out)]) == 1
    run = json.loads(out.read_text())["runs"][0]
    assert len(run["results"]) == 15 and run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] > 0


def test_exit_codes():
    assert g.main([str(EX / "secure")]) == 0
    assert g.main([str(EX / "insecure"), "--fail-on", "none"]) == 0
