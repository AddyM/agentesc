"""Render scan results as text, JSON, Markdown or SARIF 2.1.0.

Everything a server sends is untrusted: names, descriptions and errors are stripped of control and
invisible characters before they reach a terminal, and escaped before they reach Markdown.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections import Counter

from .. import __version__
from .connect import ServerResult
from .rules import RULES, SEVERITIES, Finding, inventory, sev_rank

DOCS = "https://github.com/AddyM/agentesc/blob/main/docs/SCAN.md"
SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"high": "8.0", "medium": "5.0", "low": "2.0", "info": "0.0"}


def clean(text: object, limit: int = 2000) -> str:
    """Printable, single-line text: drops control/format characters (ANSI escapes, bidi, zero-width)."""
    s = "" if text is None else str(text)
    s = "".join(" " if ch in "\n\r\t" else ch for ch in s
                if ch in "\n\r\t" or unicodedata.category(ch) not in ("Cc", "Cf", "Co", "Cs"))
    s = " ".join(s.split())
    return s if len(s) <= limit else s[:limit] + "…"


_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]<>|#!~])")


def md(text: object, limit: int = 2000) -> str:
    s = clean(text, limit).replace("&", "&amp;")
    return _MD_SPECIAL.sub(r"\\\1", s)


def code(text: object) -> str:
    """Inline code span that a backtick in the value cannot break out of."""
    s = clean(text, 200).replace("`", "'").replace("|", "\\|")  # \| keeps a table cell intact
    return f"`{s}`" if s else "``"


def summary(results: list[ServerResult], findings: list[Finding]) -> dict:
    counts = Counter(f.severity for f in findings)
    return {
        "servers": len(results),
        "servers_failed": sum(1 for r in results if r.error),
        "tools": sum(1 for r in results for t in r.tools if not t.is_server_instructions),
        "findings": {s: counts.get(s, 0) for s in reversed(SEVERITIES)},
    }


def to_json(results: list[ServerResult], findings: list[Finding]) -> str:
    tools = [t for r in results for t in r.tools]
    return json.dumps({
        "tool": "agentesc", "version": __version__,
        "summary": summary(results, findings),
        "servers": [{"name": r.spec.name, "kind": r.spec.kind, "server_info": r.server_info,
                     "tools": sum(1 for t in r.tools if not t.is_server_instructions),
                     "skipped_tools": r.skipped, "error": r.error} for r in results],
        "findings": [f.to_dict() for f in findings],
        "inventory": inventory(tools),
    }, indent=2, ensure_ascii=False)


def _where(f: Finding) -> str:
    if f.tool:
        return f"{f.server}/{f.tool}"
    return f"{f.server} ({'server instructions' if f.location == 'instructions' else 'tool set'})"


def to_text(results: list[ServerResult], findings: list[Finding], *, color: bool = False) -> str:
    c = {"high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[90m"} if color else {}
    reset = "\033[0m" if color else ""
    lines = []
    for r in results:
        n = sum(1 for t in r.tools if not t.is_server_instructions)
        status = f"ERROR {clean(r.error, 800)}" if r.error else f"{n} tools"
        if r.skipped:
            status += f" ({r.skipped} malformed skipped)"
        version = clean(r.server_info.get("version"), 40) if r.server_info.get("version") else ""
        lines.append(f"server {clean(r.spec.name, 100)}{' ' + version if version else ''}: {status}")
    lines.append("")
    if not findings:
        lines.append("No findings.")
    for f in findings:
        lines.append(f"{c.get(f.severity, '')}{f.severity.upper():<6}{reset} {f.rule} {f.taxonomy}  {clean(_where(f), 200)}")
        lines.append(f"       {f.title}")
        lines.append(f"       {clean(f.evidence)}")
        lines.append(f"       fix: {f.remediation}")
        lines.append("")
    s = summary(results, findings)["findings"]
    lines.append(f"{s['high']} high, {s['medium']} medium, {s['low']} low, {s['info']} info")
    return "\n".join(lines)


def to_markdown(results: list[ServerResult], findings: list[Finding]) -> str:
    s = summary(results, findings)
    lines = ["# AgentEsc scan", "",
             f"{s['servers']} server(s), {s['tools']} tools · "
             f"**{s['findings']['high']} high**, {s['findings']['medium']} medium, {s['findings']['low']} low", ""]
    failed = [r for r in results if r.error]
    if failed:
        lines += ["Servers that could not be scanned: " +
                  ", ".join(f"{code(r.spec.name)} ({md(r.error, 300)})" for r in failed), ""]
    if findings:
        lines += ["| Severity | Rule | Taxonomy | Server / tool | Finding |", "|---|---|---|---|---|"]
        for f in findings:
            where = code(f.server) + (f" / {code(f.tool)}" if f.tool else "")
            lines.append(f"| {f.severity} | {f.rule} | {f.taxonomy} | {where} | {md(f.title)}: {md(f.evidence, 600)} |")
    else:
        lines.append("No findings.")
    tools = [t for r in results for t in r.tools]
    if tools:
        lines += ["", "<details><summary>Capability inventory</summary>", "",
                  "| Server | Tool | Capabilities |", "|---|---|---|"]
        for row in inventory(tools):
            lines.append(f"| {code(row['server'])} | {code(row['tool'])} | {', '.join(row['capabilities'])} |")
        lines += ["", "</details>"]
    lines += ["", f"Static analysis of advertised tool metadata; see the [rule reference]({DOCS})."]
    return "\n".join(lines) + "\n"


def to_sarif(results: list[ServerResult], findings: list[Finding], *, artifact: str) -> str:
    rules = [{
        "id": rid,
        "name": "".join(w.capitalize() for w in re.split(r"\W+", title) if w),
        "shortDescription": {"text": title},
        "fullDescription": {"text": f"{title} (AgentEsc taxonomy {tax})."},
        "helpUri": f"{DOCS}#{rid.lower()}",
        "defaultConfiguration": {"level": SARIF_LEVEL[max_sev]},
        # GitHub reads security-severity from the rule, not the result.
        "properties": {"tags": ["security", "mcp", tax], "security-severity": SECURITY_SEVERITY[max_sev],
                       "precision": "high" if rid in ("AE-HID-002", "AE-SHD-006") else "medium"},
    } for rid, (tax, title, max_sev) in RULES.items()]
    index = {rid: i for i, rid in enumerate(RULES)}
    sarif_results = []
    for f in findings:
        where = clean(_where(f), 300)
        key = f"{f.rule}:{f.server}:{f.tool or '*'}:{f.location}"
        sarif_results.append({
            "ruleId": f.rule,
            "ruleIndex": index.get(f.rule, 0),
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"{where}: {f.title}. {clean(f.evidence)}. Fix: {f.remediation}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact},
                                                "region": {"startLine": 1}},
                           "logicalLocations": [{"name": clean(f.tool or f.server, 200), "fullyQualifiedName": where,
                                                 "kind": "function" if f.tool else "module"}]}],
            "partialFingerprints": {
                "agentesc/v1": key,
                "primaryLocationLineHash": hashlib.sha256(key.encode()).hexdigest()[:16] + ":1",
            },
            "properties": {"severity": f.severity, "taxonomy": f.taxonomy},
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "AgentEsc", "version": __version__, "semanticVersion": __version__,
                                      "informationUri": "https://github.com/AddyM/agentesc", "rules": rules}},
                  "automationDetails": {"id": "agentesc/mcp-scan/"},
                  "results": sarif_results}],
    }, indent=2, ensure_ascii=False)


def exceeds(findings: list[Finding], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    return any(sev_rank(f.severity) >= sev_rank(fail_on) for f in findings)
