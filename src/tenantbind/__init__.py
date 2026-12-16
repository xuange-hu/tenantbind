"""tenantbind - cross-tenant binding / missing ownership detector.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("TB001", 'bind without admin role', "critical", 'space bind performed by non-admin principal'),
    Rule("TB002", 'no owner verification on resolve', "high", 'resolve_owner runs content without checking space ownership'),
    Rule("TB003", 'private-channel content reachable', "high", 'linked account can read from private channels'),
    Rule("TB004", 'settings applied cross-tenant', "medium", "linking applies one account's settings to another's space"),
)
RULE_BY_ID = {r.id: r for r in RULES}


ADMIN_ROLES = {"admin", "owner", "workspace_admin", "group_admin"}


def audit_text(text: str, source: str = "links.jsonl") -> Report:
    findings = []
    events = []
    for idx, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            report = build_report(findings)
            report.errors.append(f"line {idx}: invalid JSON")
            return report
        if not isinstance(ev, dict):
            report = build_report(findings)
            report.errors.append(f"line {idx}: event must be a JSON object")
            return report
        events.append((idx, ev))
    suspicious_spaces = set()
    for idx, ev in events:
        action = str(ev.get("action", "")).lower()
        role = str(ev.get("role", "")).lower()
        space = str(ev.get("space", ""))
        if action in ("bind", "link", "setup") and role not in ADMIN_ROLES:
            findings.append(make(RULE_BY_ID, source, idx, "TB001", f"actor={ev.get('actor')} action={action} space={space}"))
            suspicious_spaces.add(space)
        if action == "resolve_owner" and not ev.get("verify_owner"):
            findings.append(make(RULE_BY_ID, source, idx, "TB002", f"resolve_owner space={space} verify_owner=false"))
        if action in ("read", "fetch") and str(ev.get("channel", "")).lower() == "private" and space in suspicious_spaces:
            findings.append(make(RULE_BY_ID, source, idx, "TB003", f"read private channel in {space}"))
        if action in ("apply_settings", "link") and ev.get("cross_tenant"):
            findings.append(make(RULE_BY_ID, source, idx, "TB004", f"cross_tenant settings space={space}"))
    return build_report(findings, scanned=len(events))


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
