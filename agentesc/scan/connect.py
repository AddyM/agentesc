"""Collect tool metadata from MCP servers: stdio commands, HTTP endpoints, client config
files, or offline JSON dumps. Only `initialize` and `tools/list` are sent; no tool is called."""

from __future__ import annotations

import builtins
import json
import os
import re
import shlex
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .rules import ToolInfo

# Environment passed to stdio servers. The SDK's default (HOME, PATH, SHELL, TERM...) is too thin
# for npx/uvx behind proxies or custom CAs; the full environment would hand every secret in the
# scanning shell to an untrusted server. This allowlist is the middle ground; --inherit-env opts out.
ENV_ALLOW = {
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR", "TEMP", "TMP",
    "APPDATA", "LOCALAPPDATA", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR",
    "COMSPEC", "PATHEXT", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROCESSOR_ARCHITECTURE",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "ALL_PROXY", "all_proxy",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "CURL_CA_BUNDLE",
    "PIP_INDEX_URL", "PIP_CERT", "UV_INDEX_URL", "UV_CACHE_DIR", "UV_PYTHON", "npm_config_cache",
    "NPM_CONFIG_CACHE", "npm_config_registry", "NPM_CONFIG_REGISTRY", "NVM_DIR", "NVM_BIN", "VOLTA_HOME",
    "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR", "VIRTUAL_ENV", "CONDA_PREFIX",
    "PYTHONIOENCODING", "PYTHONUTF8", "DENO_DIR", "BUN_INSTALL", "GOPATH", "CARGO_HOME", "RUSTUP_HOME",
}
STDERR_TAIL = 600


@dataclass
class ServerSpec:
    name: str
    kind: str                         # stdio | http | sse | json
    source: str | None = None         # config file the server came from
    command: str | None = None
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    path: str | None = None
    named: bool = True                # False: name is a placeholder; replace with serverInfo.name


@dataclass
class ServerResult:
    spec: ServerSpec
    tools: list[ToolInfo] = field(default_factory=list)
    raw_tools: list[dict] = field(default_factory=list)
    server_info: dict = field(default_factory=dict)
    instructions: str | None = None
    error: str | None = None
    skipped: int = 0                  # tools dropped as malformed


def redact_url(url: str) -> str:
    """Drop credentials and query strings, which often carry tokens, before a URL is shown anywhere."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "<invalid url>"
    host = parts.hostname or ""
    if parts.port:
        host += f":{parts.port}"
    return urlunsplit((parts.scheme, host, parts.path, "", ""))


def _redact_text(text: str, spec: ServerSpec) -> str:
    if spec.url and spec.url in text:
        text = text.replace(spec.url, redact_url(spec.url))
    text = re.sub(r"(https?://)[^/\s:@]+:[^/\s@]+@", r"\1", text)
    for v in list(spec.headers.values()) + list(spec.env.values()):
        if v and len(v) >= 6:
            text = text.replace(v, "***")
    return text


def _expand(value: Any, workspace: Path | None = None) -> str:
    s = str(value)
    if workspace is not None:
        s = s.replace("${workspaceFolder}", str(workspace)).replace("${workspaceRoot}", str(workspace))
    s = re.sub(r"\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}", r"${\1}", s)
    return os.path.expandvars(os.path.expanduser(s))


def _server_block(data: Any, cwd: Path | None = None) -> dict:
    if not isinstance(data, dict):
        return {}
    for key in ("mcpServers", "servers"):
        if isinstance(data.get(key), dict) and data[key]:
            return data[key]
    mcp = data.get("mcp")
    if isinstance(mcp, dict) and isinstance(mcp.get("servers"), dict):
        return mcp["servers"]
    # Claude Code ~/.claude.json keeps per-project servers under projects[<abs path>].mcpServers
    projects = data.get("projects")
    if isinstance(projects, dict) and cwd is not None:
        proj = projects.get(str(cwd.resolve()))
        if isinstance(proj, dict) and isinstance(proj.get("mcpServers"), dict):
            return proj["mcpServers"]
    return {}


def specs_from_config(path: Path, cwd: Path | None = None) -> list[ServerSpec]:
    """Claude Desktop / Claude Code / Cursor ({"mcpServers": ...}) and VS Code ({"servers": ...}) formats."""
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as e:
        raise ValueError(f"{path}: cannot read ({e})") from None
    except json.JSONDecodeError as e:
        raise ValueError(f"{path}: not valid JSON ({e.msg}, line {e.lineno})") from None
    cwd = cwd or Path.cwd()
    workspace = path.parent.parent if path.parent.name in (".vscode", ".cursor") else path.parent
    block = _server_block(data, cwd)
    if not block:
        raise ValueError(f"{path}: no 'mcpServers' or 'servers' object found")
    specs = []
    for name, cfg in block.items():
        if not isinstance(cfg, dict) or cfg.get("disabled") is True:
            continue
        if any("${input:" in str(v) for v in [*cfg.get("args", []), *(cfg.get("env") or {}).values(),
                                              *(cfg.get("headers") or {}).values()] if isinstance(v, str)):
            print(f"agentesc: skipping '{name}' in {path}: needs interactive ${{input:...}} values", file=sys.stderr)
            continue
        url = cfg.get("url") or cfg.get("serverUrl")
        typ = str(cfg.get("type") or cfg.get("transport") or "").lower()
        headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {}
        env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
        args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
        if isinstance(url, str) and url:
            kind = "sse" if typ == "sse" or url.rstrip("/").endswith("/sse") else "http"
            specs.append(ServerSpec(name=str(name), kind=kind, url=_expand(url, workspace), source=str(path),
                                    headers={str(k): _expand(v, workspace) for k, v in headers.items()}))
        elif isinstance(cfg.get("command"), str) and cfg["command"]:
            specs.append(ServerSpec(name=str(name), kind="stdio", command=_expand(cfg["command"], workspace),
                                    source=str(path), args=[_expand(a, workspace) for a in args],
                                    env={str(k): _expand(v, workspace) for k, v in env.items()},
                                    cwd=_expand(cfg["cwd"], workspace) if isinstance(cfg.get("cwd"), str) else None))
    return specs


def discover_configs(cwd: Path | None = None) -> list[Path]:
    """MCP client configs on this machine and in the current project."""
    home = Path.home()
    cwd = cwd or Path.cwd()
    appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    candidates = [
        home / "Library/Application Support/Claude/claude_desktop_config.json",   # Claude Desktop, macOS
        appdata / "Claude/claude_desktop_config.json",                            # Claude Desktop, Windows
        home / ".config/Claude/claude_desktop_config.json",                       # Claude Desktop, Linux
        home / ".claude.json",                                                    # Claude Code, user + project
        cwd / ".mcp.json",                                                        # Claude Code, project scope
        home / ".cursor/mcp.json", cwd / ".cursor/mcp.json",                      # Cursor
        cwd / ".vscode/mcp.json",                                                 # VS Code
        home / ".codeium/windsurf/mcp_config.json",                               # Windsurf
    ]
    found: list[Path] = []
    for p in candidates:
        try:
            if p.is_file() and p.resolve() not in {f.resolve() for f in found}:
                if _server_block(json.loads(p.read_text(encoding="utf-8")), cwd):
                    found.append(p)
        except (OSError, ValueError):
            continue
    return found


CONFIG_LABELS = {"claude_desktop_config.json": "claude-desktop", ".claude.json": "claude-code",
                 ".mcp.json": "project", "mcp_config.json": "windsurf"}


def config_label(path: Path) -> str:
    path = Path(path)
    if path.name in CONFIG_LABELS:
        return CONFIG_LABELS[path.name]
    if path.parent.name in (".cursor", ".vscode"):
        return path.parent.name.lstrip(".")
    return path.stem


def spec_from_command(command: str, name: str | None = None, env: dict | None = None, cwd: str | None = None) -> ServerSpec:
    parts = shlex.split(command, posix=os.name != "nt")
    if os.name == "nt":
        parts = [p[1:-1] if len(p) >= 2 and p[0] == p[-1] and p[0] in "\"'" else p for p in parts]
    if not parts:
        raise ValueError("empty --stdio command")
    return ServerSpec(name=name or re.split(r"[\\/]", parts[0])[-1], kind="stdio", command=parts[0], args=parts[1:],
                      env=env or {}, cwd=cwd, named=bool(name))


def _to_tools(server: str, raw: list, instructions: str | None = None) -> tuple[list[ToolInfo], int]:
    tools, skipped = [], 0
    for t in raw if isinstance(raw, list) else []:
        info = ToolInfo.from_mcp(server, t)
        if info is None:
            skipped += 1
        else:
            tools.append(info)
    if isinstance(instructions, str) and instructions.strip():
        tools.append(ToolInfo(server=server, name="(server instructions)", description=instructions[:64 * 1024],
                              is_server_instructions=True))
    return tools, skipped


def load_tools_json(path: Path, name: str | None = None) -> list[ServerResult]:
    """Offline input. Accepts a tools/list result ({"tools": [...]}), a bare list of tools, or a
    `--dump-tools` file ({"servers": {name: {"tools": [...]}}})."""
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as e:
        raise ValueError(f"{path}: cannot read ({e})") from None
    except json.JSONDecodeError as e:
        raise ValueError(f"{path}: not valid JSON ({e.msg}, line {e.lineno})") from None
    if isinstance(data, dict) and isinstance(data.get("servers"), dict):
        items = list(data["servers"].items())
    else:
        tools = data.get("tools", data) if isinstance(data, dict) else data
        if not isinstance(tools, list):
            raise ValueError(f"{path}: expected a list of tools, {{\"tools\": [...]}} or a --dump-tools file")
        items = [(name or path.stem, {"tools": tools,
                                      "instructions": data.get("instructions") if isinstance(data, dict) else None})]
    out = []
    for sname, entry in items:
        sname = str(sname)
        entry = entry if isinstance(entry, dict) else {"tools": entry}
        raw = entry.get("tools") if isinstance(entry.get("tools"), list) else []
        tools, skipped = _to_tools(sname, raw, entry.get("instructions"))
        info = entry.get("serverInfo") if isinstance(entry.get("serverInfo"), dict) else {}
        out.append(ServerResult(spec=ServerSpec(name=sname, kind="json", path=str(path)), raw_tools=raw,
                                tools=tools, server_info=info, instructions=entry.get("instructions"),
                                skipped=skipped))
    return out


async def _list_all(session) -> list:
    from mcp import types
    params_cls = getattr(types, "PaginatedRequestParams", None)
    tools, cursor, seen = [], None, set()
    for _ in range(100):  # pagination guard
        if not cursor:
            res = await session.list_tools()
        else:
            try:
                if params_cls is None:
                    raise TypeError
                res = await session.list_tools(params=params_cls(cursor=cursor))   # mcp 2.x, late 1.x
            except TypeError:
                res = await session.list_tools(cursor=cursor)                      # mcp 1.x
        tools.extend(res.tools)
        cursor = getattr(res, "next_cursor", None) or getattr(res, "nextCursor", None)
        if not cursor or cursor in seen:
            break
        seen.add(cursor)
    return tools


def stdio_env(spec: ServerSpec, inherit: bool = False) -> dict[str, str]:
    if inherit:
        base = dict(os.environ)
    else:
        try:
            from mcp.client.stdio import get_default_environment
            base = dict(get_default_environment())
        except ImportError:
            base = {}
        base.update({k: v for k, v in os.environ.items() if k in ENV_ALLOW or k.upper() in ENV_ALLOW})
    return {**base, **spec.env}


def _innermost(e: BaseException) -> BaseException:
    group = getattr(builtins, "BaseExceptionGroup", ())
    while group and isinstance(e, group) and e.exceptions:
        e = e.exceptions[0]
    return e


async def _fetch_one(spec: ServerSpec, timeout: float, inherit_env: bool = False) -> ServerResult:
    import anyio
    from mcp import ClientSession

    result = ServerResult(spec=spec)

    async def run(read, write):
        async with ClientSession(read, write) as session:
            init = await session.initialize()
            info = getattr(init, "server_info", None) or getattr(init, "serverInfo", None)
            if info is not None:
                result.server_info = info.model_dump(exclude_none=True) if hasattr(info, "model_dump") else dict(info)
            instr = getattr(init, "instructions", None)
            result.instructions = instr if isinstance(instr, str) else None
            tools = await _list_all(session)
            result.raw_tools = [t.model_dump(by_alias=True, exclude_none=True) for t in tools]

    errlog = tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace") if spec.kind == "stdio" else None
    try:
        with anyio.fail_after(timeout):
            if spec.kind == "stdio":
                from mcp.client.stdio import StdioServerParameters, stdio_client
                params = StdioServerParameters(command=spec.command, args=spec.args,
                                               env=stdio_env(spec, inherit_env), cwd=spec.cwd)
                async with stdio_client(params, errlog=errlog) as (read, write):
                    await run(read, write)
            elif spec.kind == "http":
                from mcp.client import streamable_http as sh
                if hasattr(sh, "streamable_http_client"):  # mcp 2.x
                    async with sh.create_mcp_http_client(headers=spec.headers or None) as http:
                        async with sh.streamable_http_client(spec.url, http_client=http) as streams:
                            await run(streams[0], streams[1])
                else:  # mcp 1.x
                    async with sh.streamablehttp_client(spec.url, headers=spec.headers or None) as streams:
                        await run(streams[0], streams[1])
            elif spec.kind == "sse":
                from mcp.client.sse import sse_client
                async with sse_client(spec.url, headers=spec.headers or None) as streams:
                    await run(streams[0], streams[1])
            else:
                raise ValueError(f"unsupported server kind {spec.kind}")
    except TimeoutError:
        result.error = f"timed out after {timeout:.0f}s"
    except BaseException as e:  # noqa: BLE001 - report any failure per server and continue
        if isinstance(e, (KeyboardInterrupt, SystemExit)):
            raise
        inner = _innermost(e)
        if isinstance(inner, (KeyboardInterrupt, SystemExit)):
            raise inner
        result.error = f"{type(inner).__name__}: {inner}"
    finally:
        if errlog is not None:
            try:
                errlog.seek(0)
                tail = " ".join(errlog.read()[-STDERR_TAIL:].split())
            except (OSError, ValueError):
                tail = ""
            errlog.close()
            if result.error and tail:
                result.error += f" | server stderr: {tail}"
    if result.error:
        result.error = _redact_text(result.error, spec)
    return result


def _finalize(results: list[ServerResult]) -> None:
    """Replace placeholder names with serverInfo.name, keep names unique, then build ToolInfo."""
    used: set[str] = set()
    for r in results:
        if not r.spec.named and not r.error:
            sname = r.server_info.get("name") if isinstance(r.server_info.get("name"), str) else ""
            sname = re.sub(r"[^\w.@-]+", "-", sname).strip("-")[:64]
            if sname:
                r.spec.name = sname
        base, n = r.spec.name, 2
        while r.spec.name in used:
            r.spec.name = f"{base}#{n}"
            n += 1
        used.add(r.spec.name)
        if not r.error and not r.tools:
            r.tools, r.skipped = _to_tools(r.spec.name, r.raw_tools, r.instructions)


def fetch(specs: list[ServerSpec], timeout: float = 60.0, inherit_env: bool = False) -> list[ServerResult]:
    import anyio

    async def main():
        return [await _fetch_one(s, timeout, inherit_env) for s in specs]

    results = anyio.run(main)
    _finalize(results)
    return results


def dump(results: list[ServerResult]) -> dict[str, Any]:
    out = {}
    for r in results:
        if r.error:
            continue
        entry: dict[str, Any] = {"serverInfo": r.server_info, "tools": r.raw_tools}
        if r.instructions:
            entry["instructions"] = r.instructions
        out[r.spec.name] = entry
    return {"servers": out}
