"""`agentesc scan`: static privilege-escalation analysis of MCP servers' advertised tools.

Exit codes: 0 no finding at or above --fail-on; 1 findings at or above --fail-on; 2 usage or input
error (bad flags, unreadable config); 3 scan error (no server could be scanned, or any server failed
with --fail-on-error) or an internal error.
"""

from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path

from .connect import (ServerResult, ServerSpec, config_label, discover_configs, dump, fetch, load_tools_json,
                      redact_url, spec_from_command, specs_from_config)
from .report import clean, exceeds, to_json, to_markdown, to_sarif, to_text
from .rules import Finding, analyze, sev_rank

__all__ = ["run_scan", "analyze", "Finding"]

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_ERROR = 0, 1, 2, 3


class UsageError(Exception):
    pass


def _ignored(f: Finding, patterns: list[str]) -> bool:
    for p in patterns:
        p = p.strip()
        if p == f.rule or p == f"{f.rule}@{f.server}":
            return True
        if f.tool and p in (f"{f.rule}:{f.tool}", f"{f.rule}:{f.server}/{f.tool}"):
            return True
    return False


def _filter(findings: list[Finding], ignore: list[str], min_severity: str) -> list[Finding]:
    return [f for f in findings if sev_rank(f.severity) >= sev_rank(min_severity) and not _ignored(f, ignore)]


def _parse_kv(items: list[str] | None, sep: str, what: str) -> dict[str, str]:
    out = {}
    for item in items or []:
        if sep not in item:
            raise UsageError(f"{what} must look like KEY{sep}VALUE: {item!r}")
        k, v = item.split(sep, 1)
        out[k.strip()] = v.strip()
    return out


def _log(args, msg: str) -> None:
    if not args.quiet:
        print(f"agentesc: {msg}", file=sys.stderr)


def _collect(args) -> list[ServerResult]:
    specs: list[ServerSpec] = []
    configs = [Path(c) for c in (args.config or [])]
    for c in configs:
        if not c.is_file():
            raise UsageError(f"--config {c}: file not found")
    if args.discover:
        found = discover_configs()
        _log(args, "discovered " + (", ".join(str(p) for p in found) or "no MCP client configs"))
        configs += [p for p in found if p not in configs]
    seen = set()
    for cfg in configs:
        try:
            cfg_specs = specs_from_config(cfg)
        except ValueError as e:
            if args.discover and cfg not in [Path(c) for c in (args.config or [])]:
                _log(args, f"skipping {e}")
                continue
            raise UsageError(str(e)) from None
        for spec in cfg_specs:
            key = (spec.kind, spec.command, tuple(spec.args), spec.url)
            if key in seen:
                continue
            seen.add(key)
            if len(configs) > 1:
                spec.name = f"{spec.name}@{config_label(cfg)}"
            specs.append(spec)
    env = _parse_kv(args.env, "=", "--env")
    headers = _parse_kv(args.header, ":", "--header")
    single = len(args.stdio or []) + len(args.http or []) == 1
    for cmd in args.stdio or []:
        try:
            specs.append(spec_from_command(cmd, name=args.name if single else None, env=env, cwd=args.cwd))
        except ValueError as e:
            raise UsageError(f"--stdio {cmd!r}: {e}") from None
    for url in args.http or []:
        if not url.startswith(("http://", "https://")):
            raise UsageError(f"--http {url!r}: expected an http(s) URL")
        specs.append(ServerSpec(name=(args.name if single else None) or redact_url(url), kind="http", url=url,
                                headers=headers, named=bool(args.name and single)))
    results: list[ServerResult] = []
    if specs:
        _log(args, f"connecting to {len(specs)} server(s); stdio servers run as local processes and only "
                   "initialize + tools/list are sent")
        results += fetch(specs, timeout=args.timeout, inherit_env=args.inherit_env)
    for path in args.tools_json or []:
        try:
            results += load_tools_json(Path(path), name=args.name if len(args.tools_json) == 1 else None)
        except ValueError as e:
            raise UsageError(str(e)) from None
    if not results:
        raise UsageError("nothing to scan: pass --discover, --stdio, --http, --config or --tools-json"
                         + (" (no MCP client configs were found)" if args.discover else ""))
    return results


def run_scan(args) -> int:
    try:
        return _run(args)
    except UsageError as e:
        print(f"agentesc scan: error: {clean(e)}", file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        raise
    except Exception:  # noqa: BLE001 - never crash with a misleading exit code in CI
        print("agentesc scan: internal error (please report at https://github.com/AddyM/agentesc/issues):",
              file=sys.stderr)
        traceback.print_exc()
        return EXIT_ERROR


def _run(args) -> int:
    results = _collect(args)
    for r in results:
        if r.error:
            _log(args, f"could not scan {clean(r.spec.name, 100)}: {clean(r.error, 800)}")
    scanned = [r for r in results if not r.error]

    if args.dump_tools:
        Path(args.dump_tools).write_text(json.dumps(dump(results), indent=2, ensure_ascii=False), encoding="utf-8")

    tools = [t for r in scanned for t in r.tools]
    findings = _filter(analyze(tools), args.ignore or [], args.min_severity)

    artifact = args.sarif_artifact or (args.config[0] if args.config else None) or \
        (args.tools_json[0] if args.tools_json else ".mcp.json")
    artifact = Path(artifact).as_posix().lstrip("/") if not Path(artifact).is_absolute() else Path(artifact).name
    rendered = {
        "text": lambda: to_text(results, findings, color=sys.stdout.isatty() and not args.output),
        "json": lambda: to_json(results, findings),
        "markdown": lambda: to_markdown(results, findings),
        "sarif": lambda: to_sarif(results, findings, artifact=artifact),
    }[args.format]()
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
        _log(args, to_text(results, findings).splitlines()[-1] + f" -> {args.output}")
    else:
        print(rendered)
    if args.sarif and scanned:  # no SARIF when nothing was scanned: an empty upload would close open alerts
        Path(args.sarif).write_text(to_sarif(results, findings, artifact=artifact), encoding="utf-8")
    if args.markdown_summary:
        with open(args.markdown_summary, "a", encoding="utf-8") as fh:
            fh.write(to_markdown(results, findings))

    if not scanned or (args.fail_on_error and len(scanned) < len(results)):
        return EXIT_ERROR
    return EXIT_FINDINGS if exceeds(findings, args.fail_on) else EXIT_OK


def add_parser(sub) -> None:
    p = sub.add_parser("scan", help="static privilege-escalation scan of MCP servers' tools",
                       description="Connect to MCP servers, read their advertised tools (initialize + tools/list "
                                   "only; no tool is called) and report privilege-escalation risks. Exit codes: "
                                   "0 clean, 1 findings at/above --fail-on, 2 usage/input error, 3 scan error.")
    src = p.add_argument_group("what to scan (combine freely)")
    src.add_argument("--stdio", action="append", metavar="CMD",
                     help="start a stdio server, e.g. --stdio \"npx -y @modelcontextprotocol/server-filesystem /tmp\"")
    src.add_argument("--http", action="append", metavar="URL", help="streamable HTTP endpoint")
    src.add_argument("--discover", action="store_true",
                     help="scan every server configured in Claude Desktop, Claude Code, Cursor, VS Code and Windsurf")
    src.add_argument("--config", action="append", metavar="PATH",
                     help="MCP client config (Claude Desktop, Claude Code, Cursor or VS Code format); scans every server in it")
    src.add_argument("--tools-json", action="append", metavar="PATH",
                     help="offline: a tools/list result or a --dump-tools file")
    src.add_argument("--name", help="server name for a single --stdio/--http/--tools-json source "
                                    "(default: the name the server reports)")
    src.add_argument("--env", action="append", metavar="KEY=VALUE", help="extra environment for --stdio servers")
    src.add_argument("--inherit-env", action="store_true",
                     help="pass this shell's full environment to stdio servers (default: a minimal allowlist, "
                          "so secrets in your shell are not handed to the server)")
    src.add_argument("--header", action="append", metavar="KEY:VALUE", help="HTTP header for --http servers")
    src.add_argument("--cwd", help="working directory for --stdio servers")
    src.add_argument("--timeout", type=float, default=60.0, help="seconds per server (default 60)")
    out = p.add_argument_group("output")
    out.add_argument("--format", choices=["text", "json", "markdown", "sarif"], default="text")
    out.add_argument("-o", "--output", help="write the report here instead of stdout")
    out.add_argument("--sarif", metavar="PATH", help="also write SARIF 2.1.0 (for GitHub code scanning)")
    out.add_argument("--sarif-artifact", metavar="PATH",
                     help="repo-relative file the SARIF results point at (default: the config file, else .mcp.json)")
    out.add_argument("--markdown-summary", metavar="PATH", help="append a Markdown report (e.g. $GITHUB_STEP_SUMMARY)")
    out.add_argument("--dump-tools", metavar="PATH", help="save the fetched tool metadata for offline rescans")
    out.add_argument("--quiet", action="store_true")
    pol = p.add_argument_group("policy")
    pol.add_argument("--fail-on", choices=["high", "medium", "low", "info", "none"], default="high",
                     help="exit 1 if any finding is at or above this severity (default high)")
    pol.add_argument("--fail-on-error", action="store_true",
                     help="exit 3 if any server could not be scanned (default: only if none could)")
    pol.add_argument("--min-severity", choices=["info", "low", "medium", "high"], default="low",
                     help="hide findings below this severity (default low)")
    pol.add_argument("--ignore", action="append", metavar="RULE[:TOOL|@SERVER]",
                     help="suppress a rule everywhere, for one tool (AE-ID-004:get_user or AE-ID-004:server/get_user) "
                          "or for one server (AE-CMP-008@playwright)")
    p.set_defaults(func=run_scan)
