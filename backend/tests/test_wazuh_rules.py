"""Kiểm offline luật Wazuh KB4 (deploy/wazuh/minishop_rules.xml) khớp đúng route mà app ghi vào log audit.

Không thay được wazuh-logtest trên Wazuh Server (docs/lab-setup.md §9); chỉ chặn lệch giữa regex trong luật
và mẫu route thật của FastAPI. Regex trong luật chỉ dùng cú pháp chung của PCRE2 và `re`.
"""

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from app.main import create_app

RULES = Path(__file__).resolve().parents[2] / "deploy" / "wazuh" / "minishop_rules.xml"


def _rules() -> dict[str, ET.Element]:
    root = ET.parse(RULES).getroot()
    return {r.get("id"): r for r in root.iter("rule")}


def _field(rule: ET.Element, name: str) -> ET.Element:
    return next(f for f in rule.findall("field") if f.get("name") == name)


def _routes(method: str) -> set[str]:
    # Đọc từ OpenAPI: FastAPI mới bọc router con nên app.routes không liệt kê route lá.
    paths = create_app().openapi()["paths"]
    return {path for path, ops in paths.items() if method.lower() in ops}


def test_global_login_fail_rule_counts_as_detection() -> None:
    """Tiêu chí "phát hiện" của đề cương là cảnh báo level ≥ 10 (chốt tuần 5: 100211 từ 8 lên 10)."""
    rule = _rules()["100211"]
    assert int(rule.get("level")) >= 10
    assert rule.findtext("field") == "^login_fail_global$"


def test_invalid_dpop_rule_is_not_a_login_failure_for_brute_force() -> None:
    rules = _rules()
    assert rules["100204"].findtext("field") == "^invalid_dpop$"
    # 100202 (brute force) đếm theo 100200; invalid_dpop không được lọt vào 100200.
    assert "invalid_dpop" not in rules["100200"].findtext("field")


def test_parent_rule_accepts_audit() -> None:
    pattern = _field(_rules()["100100"], "log_type").text
    assert re.search(pattern, "audit")


def test_audit_base_rule_also_accepts_suricata_parent() -> None:
    # Dòng audit có "timestamp" + "event_type" -> rule gốc 86600 bắt trước (như log behavior, 100130).
    parents = {p.strip() for p in _rules()["100150"].findtext("if_sid").split(",")}
    assert parents == {"100100", "86600"}


def test_admin_route_matches_legit_rule_only() -> None:
    rules = _rules()
    legit, escalate = _field(rules["100260"], "route"), _field(rules["100261"], "route")
    admin_route = "/api/admin/users/{id}/role"
    assert admin_route in _routes("PATCH")
    assert legit.get("negate") is None and re.search(legit.text, admin_route)
    # 100261 phủ định cùng regex: route admin không được ra cảnh báo leo quyền.
    assert escalate.get("negate") == "yes" and escalate.text == legit.text


def test_mass_assignment_route_triggers_escalation_rule() -> None:
    escalate = _field(_rules()["100261"], "route")
    assert "/api/me" in _routes("PATCH")
    assert not re.search(escalate.text, "/api/me")  # negate="yes" -> khớp luật 100261
    assert int(_rules()["100261"].get("level")) >= 12
