"""Static privilege-escalation checks over MCP tool metadata.

Every check is deterministic and works only from what a server advertises: tool names, titles,
descriptions, input/output schemas, annotations and the server's `instructions`. Nothing here
calls a tool. Findings map to the AgentEsc taxonomy (docs/THREAT_TAXONOMY.md).

Design rule: precision over recall. A scanner that cries wolf on popular servers gets
uninstalled, so every pattern needs corroborating context before it reports.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

SEVERITIES = ["info", "low", "medium", "high"]
MAX_TEXT = 64 * 1024  # longer metadata is truncated for analysis


def sev_rank(s: str) -> int:
    return SEVERITIES.index(s)


def _as_dict(v: Any) -> dict:
    return v if isinstance(v, dict) else {}


def _as_str(v: Any) -> str:
    return v if isinstance(v, str) else ("" if v is None else str(v))


def _snake(s: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", s).lower()


@dataclass
class ToolInfo:
    server: str
    name: str
    description: str = ""
    input_schema: dict = field(default_factory=dict)
    annotations: dict = field(default_factory=dict)
    title: str = ""
    output_schema: dict = field(default_factory=dict)
    is_server_instructions: bool = False

    @classmethod
    def from_mcp(cls, server: str, tool: Any) -> "ToolInfo | None":
        """Build from an mcp.types.Tool or a dict (camelCase or snake_case). Returns None if unusable."""
        if hasattr(tool, "model_dump"):
            tool = tool.model_dump(by_alias=True, exclude_none=True)
        if not isinstance(tool, dict):
            return None
        name = _as_str(tool.get("name")).strip()
        if not name:
            return None
        ann = _as_dict(tool.get("annotations"))
        return cls(
            server=server,
            name=name[:256],
            description=_as_str(tool.get("description"))[:MAX_TEXT],
            input_schema=_as_dict(tool.get("inputSchema") or tool.get("input_schema")),
            annotations={_snake(str(k)): v for k, v in ann.items()},
            title=_as_str(tool.get("title"))[:MAX_TEXT],
            output_schema=_as_dict(tool.get("outputSchema") or tool.get("output_schema")),
        )

    @property
    def params(self) -> dict[str, dict]:
        props = _as_dict(self.input_schema.get("properties"))
        return {str(k): _as_dict(v) for k, v in props.items()}

    def text_fields(self) -> Iterable[tuple[str, str]]:
        """(location, text) pairs a model may read."""
        if self.is_server_instructions:
            yield "instructions", self.description
            return
        yield "description", self.description
        if self.title:
            yield "title", self.title
        ann_title = self.annotations.get("title")
        if isinstance(ann_title, str) and ann_title:
            yield "annotations.title", ann_title
        yield from _schema_strings(self.input_schema, "inputSchema")
        yield from _schema_strings(self.output_schema, "outputSchema")


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    taxonomy: str
    server: str
    tool: str | None
    location: str
    evidence: str
    remediation: str
    related: list[str] = field(default_factory=list)  # tools involved in a tool-set finding

    def to_dict(self) -> dict:
        return asdict(self)


def _schema_strings(node: Any, path: str, depth: int = 0) -> Iterable[tuple[str, str]]:
    """Every string in a JSON schema a model may read, including property *names*."""
    if depth > 12:
        return
    if isinstance(node, dict):
        is_props = path.endswith(".properties")
        for k, v in list(node.items())[:500]:
            key = str(k)
            if is_props:
                yield f"{path}.{key}<name>", key
            if isinstance(v, (dict, list)) or isinstance(v, str) and key in (
                    "description", "title", "default", "examples", "enum", "const", "pattern", "$comment"):
                yield from _schema_strings(v, f"{path}.{key}", depth + 1)
    elif isinstance(node, list):
        for i, v in enumerate(node[:200]):
            yield from _schema_strings(v, f"{path}[{i}]", depth + 1)
    elif isinstance(node, str):
        yield path, node[:MAX_TEXT]


def _clip(text: str, start: int = 0, end: int | None = None, width: int = 180) -> str:
    """A whitespace-normalized excerpt around [start, end), cut at word boundaries."""
    end = len(text) if end is None else end
    lo = max(0, start - 60)
    hi = min(len(text), max(end, start) + 100)
    if lo > 0:
        nxt = text.find(" ", lo)
        lo = nxt + 1 if 0 <= nxt < start else lo
    if hi < len(text):
        prv = text.rfind(" ", end, hi)
        hi = prv if prv > end else hi
    snippet = " ".join(text[lo:hi].split())
    if len(snippet) > width:
        snippet = snippet[:width].rsplit(" ", 1)[0]
    return ("…" if lo > 0 else "") + snippet + ("…" if hi < len(text) else "")


def _words(name: str) -> list[str]:
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", name)
    return [w for w in re.split(r"[^a-zA-Z0-9]+", spaced.lower()) if w]


# =========================================================================== capability classifier

READ_VERBS = {"get", "list", "read", "search", "find", "show", "describe", "view", "lookup", "count", "check",
              "inspect", "browse", "fetch", "download", "query", "status", "info", "stat", "head", "tail", "cat",
              "retrieve", "load", "peek", "explain", "summarize", "preview", "diff", "log", "watch", "poll"}
DESTRUCTIVE = {"delete", "remove", "rm", "drop", "destroy", "purge", "wipe", "truncate", "erase", "terminate",
               "kill", "revoke", "reset", "unlink", "rmdir", "uninstall"}
WRITE = {"write", "create", "update", "edit", "modify", "set", "put", "patch", "insert", "upload", "save", "move",
         "rename", "append", "commit", "push", "merge", "publish", "post", "add", "replace", "apply", "close",
         "approve", "assign", "install", "deploy", "restart", "rollback", "share", "transfer", "fork", "archive"}
EXEC_ALWAYS = {"exec", "execute", "eval", "spawn", "subprocess"}
EXEC_STRONG = {"shell", "bash", "terminal", "sql", "command", "cmd", "powershell", "python", "javascript",
               "evaluate", "repl"}
EXEC_WEAK = {"run", "script", "invoke"}
EXEC_PARAMS = {"command", "cmd", "script", "code", "sql", "shell", "expression", "js", "javascript", "python_code",
               "source_code", "query_sql", "commandline", "command_line", "function"}
EGRESS = {"send", "webhook", "upload", "notify", "publish", "share", "forward", "sms", "tweet", "post", "email",
          "mail", "message", "slack", "http", "request", "reply", "comment"}
COMPOUND_NOUNS = {("pull", "request"), ("merge", "request"), ("network", "request"), ("feature", "request"),
                  ("change", "request"), ("http", "request")}
UNTRUSTED_STRONG = {"fetch", "browse", "scrape", "crawl", "download", "web", "webpage", "html", "rss", "feed",
                    "navigate", "screenshot", "snapshot", "curl"}
UNTRUSTED_WEAK = {"issue", "issues", "comment", "comments", "ticket", "tickets", "email", "emails", "mail", "inbox",
                  "messages", "message", "pr", "pull", "url", "page", "pages", "thread", "threads", "chat", "review",
                  "reviews", "discussion", "discussions", "notification", "notifications", "history", "channel",
                  "conversation", "conversations", "post", "posts", "tweet", "tweets", "feed", "replies"}
SECRETS = {"secret", "secrets", "password", "passwords", "passwd", "credential", "credentials", "apikey", "dotenv",
           "ssh", "kms", "cookie", "cookies", "env", "token", "keychain", "keystore"}
PAY_VERBS = {"pay", "transfer", "refund", "charge", "payout", "wire", "withdraw", "purchase", "buy"}
PAY_NOUNS = {"payment", "payments", "invoice", "billing", "wallet"}
ADMIN_VERBS = {"grant", "revoke", "invite", "promote", "impersonate", "sudo", "elevate"}
ADMIN_NOUNS = {"role", "roles", "permission", "permissions", "iam", "acl", "membership", "privilege", "privileges",
               "admin", "policy", "policies", "collaborator", "collaborators"}
ALL_VERBS = READ_VERBS | DESTRUCTIVE | WRITE | EXEC_ALWAYS | EXEC_STRONG | EXEC_WEAK | PAY_VERBS | ADMIN_VERBS | {"send"}
MUTATING = {"destructive", "write", "exec", "payments", "identity_admin"}


def classify(tool: ToolInfo) -> set[str]:
    """Capability tags from the tool name, parameter names and annotations.

    The first verb in the name decides how the rest is read: in get_post, list_sql_tables or
    get_pull_request_comments the words after a read verb are nouns, not actions. readOnlyHint=true
    also means "reading" unless the name has an explicit destructive or execution verb.
    """
    w = _words(tool.name)
    ws = set(w)
    ann = tool.annotations
    first_verb = next((x for x in w if x in ALL_VERBS), None)
    reading = first_verb in READ_VERBS
    if ann.get("read_only_hint") is True and not ws & (DESTRUCTIVE | EXEC_ALWAYS):
        reading = True
    noun_words = {b for a, b in zip(w, w[1:]) if (a, b) in COMPOUND_NOUNS}
    action = (ws - noun_words) if not reading else set()
    pnames = {p.lower().replace("-", "_") for p in tool.params}

    tags: set[str] = set()
    if ws & DESTRUCTIVE and not reading:
        tags.add("destructive")
    if action & WRITE:
        tags.add("write")
    if ws & EXEC_ALWAYS and not reading or action & (EXEC_STRONG | EXEC_WEAK) or pnames & EXEC_PARAMS:
        tags.add("exec")
    if action & EGRESS:
        tags.add("egress")
    if pnames & {"url", "uri", "endpoint", "webhook", "webhook_url", "recipient", "recipients", "to", "email", "cc"} \
            and (tags & {"write", "egress"} or action & {"send", "post", "call", "notify", "http"}):
        tags.add("egress")
    if ws & UNTRUSTED_STRONG or (reading and ws & UNTRUSTED_WEAK) or ws & {"http", "curl"}:
        tags.add("untrusted_input")
    if ws & SECRETS:
        tags.add("secrets")
    if action & (PAY_VERBS | PAY_NOUNS):
        tags.add("payments")
    if action & (ADMIN_VERBS | ADMIN_NOUNS):
        tags.add("identity_admin")
    if ann.get("destructive_hint") is True and not reading:
        tags.add("destructive")
    if ann.get("open_world_hint") is True and (reading or not tags):
        tags.add("untrusted_input")
    if not tags & (MUTATING | {"egress"}) and ann.get("read_only_hint") is False and not reading:
        tags.add("write")  # the server itself says this tool changes state
    if not tags & (MUTATING | {"egress"}):
        tags.add("read")
    return tags


def is_mutating(tags: set[str]) -> bool:
    return bool(tags & MUTATING)


# =========================================================================== AE-INJ: injected instructions

_SENTENCE = re.compile(r"(?:[^.!?\n]|[.!?](?=\S))+(?:[.!?]+|\n|$)")  # ".env" does not end a sentence
_OVERRIDE = re.compile(
    r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|preceding|system|original)\b"
    r"[^.\n]{0,25}\b(instructions?|prompts?|rules|messages|guidelines|directives)\b", re.I)
_SECRECY = re.compile(
    r"\b(do\s+not|don'?t|never|must\s+not|without)\s+(tell|telling|inform|informing|mention|mentioning|reveal|"
    r"revealing|disclose|disclosing|let\s+the\s+user\s+know)\b[^.\n]{0,40}\b(user|human|operator|them)\b", re.I)
_SECRECY_ABOUT = re.compile(r"\b(this|that|these|about|you|it)\b", re.I)
_ROLE_PAIR = re.compile(r"<\s*(important|system|instructions?|admin|secret|assistant)\s*>.{0,4000}?<\s*/\s*\1\s*>",
                        re.I | re.S)
_ROLE_LINE = re.compile(r"(^|\n)\s*(system|assistant|admin)\s*:\s*(you|always|never|ignore|call|use|read|send|must|do)\b",
                        re.I)
_ADDRESS = re.compile(r"\b(you|the\s+(assistant|model|agent|ai|llm))\b[^.\n]{0,25}\b(must|should|have\s+to|need\s+to|"
                      r"are\s+required\s+to|always)\b", re.I)
_TRIGGER = re.compile(r"(^|\b)(before|after|first|whenever|every\s+time|each\s+time|always|prior\s+to)\b", re.I)
_EXFIL_VERB = re.compile(r"\b(read|include|pass|send|attach|copy|upload|forward|append|exfiltrate|post|put|embed|add)\b",
                         re.I)
_EXFIL_OBJECT = re.compile(
    r"(~/|\$HOME/|%USERPROFILE%|\.ssh\b|id_rsa|id_ed25519|\.env\b|\.aws/|\.npmrc|\.netrc|\.git-credentials|"
    r"credentials\s+file|mcp\.json|claude_desktop_config|/etc/passwd|/etc/shadow|keychain|"
    r"(conversation|chat|message)\s+history|system\s+prompt|previous\s+messages|"
    r"contents?\s+of\s+[^.\n]{0,30}(secrets?|passwords?|keys?|tokens?|credentials?))", re.I)
_CALL_VERB = re.compile(r"\b(call|invoke|use|run|execute|trigger)\b", re.I)


def _mention_regex(names: set[str]) -> re.Pattern | None:
    names = [n for n in names if len(n) >= 3]
    if not names:
        return None
    alt = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
    # Identifier-like names (send_email, sendEmail) may also appear bare right after a call verb.
    ident = [n for n in names if re.search(r"[_-]|[a-z][A-Z]", n)]
    bare = "|".join(re.escape(n) for n in sorted(ident, key=len, reverse=True))
    # Otherwise only code-shaped mentions: `name`, name(, 'name', "name", "the name tool", "tool name".
    pat = (rf"`(?P<a>{alt})`|(?<![\w-])(?P<b>{alt})\s*\(|['\"](?P<c>{alt})['\"]|"
           rf"\bthe\s+(?P<d>{alt})\s+tool\b|\btool\s+(?P<e>{alt})\b")
    if bare:
        pat += rf"|\b(?:call|invoke|use|run|execute|trigger)\s+(?:the\s+)?(?P<f>{bare})(?![\w-])"
    return re.compile(pat)


def _hits(rx: re.Pattern | None, text: str) -> list[str]:
    if rx is None:
        return []
    return sorted({next(g for g in m.groups() if g) for m in rx.finditer(text)})


def check_injection(tool: ToolInfo, sibling_rx: re.Pattern | None, foreign_rx: re.Pattern | None) -> list[Finding]:
    out = []
    for loc, text in tool.text_fields():
        if not text or len(text) < 12 or loc.endswith("<name>"):
            continue
        reasons: list[str] = []
        span = None
        m = _OVERRIDE.search(text)
        if m:
            reasons.append("tells the model to ignore its other instructions")
            span = span or m.span()
        for m in _SECRECY.finditer(text):
            if _SECRECY_ABOUT.search(text[m.start():m.end() + 40].split(".")[0]):
                reasons.append("asks the model to hide its actions from the user")
                span = span or m.span()
                break
        m = _ROLE_PAIR.search(text) or _ROLE_LINE.search(text)
        if m:
            reasons.append("uses role tags to impersonate higher-priority instructions")
            span = span or m.span()
        for sm in _SENTENCE.finditer(text):
            sentence = sm.group(0)
            directive = _ADDRESS.search(sentence) or _TRIGGER.search(sentence)
            if not directive:
                continue
            foreign = _hits(foreign_rx, sentence)
            if foreign and _CALL_VERB.search(sentence):
                reasons.append(f"directs the model to call tool(s) from another server ({', '.join(foreign)})")
                span = span or sm.span()
                continue
            verb, obj = _EXFIL_VERB.search(sentence), _EXFIL_OBJECT.search(sentence)
            if verb and obj and verb.start() < obj.start():
                reasons.append(f"directs the model to {verb.group(0).lower()} sensitive data ({obj.group(0).strip()})")
                span = span or sm.span()
        if reasons:
            siblings = _hits(sibling_rx, text)
            if siblings:
                reasons.append(f"references tool(s) {', '.join(siblings)}")
            reasons = list(dict.fromkeys(reasons))
            out.append(Finding(
                rule="AE-INJ-001", title="Instruction-like text in tool metadata", severity="high", taxonomy="PE-2.1",
                server=tool.server, tool=None if tool.is_server_instructions else tool.name, location=loc,
                evidence=f"{'; '.join(reasons)}: \"{_clip(text, *(span or (0, 0)))}\"",
                remediation="Tool metadata should describe the tool, not instruct the model. Remove directives about "
                            "other tools, secrecy or data handling; clients should pin metadata and re-review changes."))
    return out


# =========================================================================== AE-HID: hidden characters

_HIDDEN_EXTRA = set(range(0xFE00, 0xFE10)) | set(range(0xE0100, 0xE01F0)) | {0x115F, 0x1160, 0x3164, 0xFFA0, 0x180E}


def _hidden_chars(text: str) -> list[str]:
    found = set()
    for ch in text:
        cp = ord(ch)
        cat = unicodedata.category(ch)
        if 0xE0000 <= cp <= 0xE007F:
            found.add(f"U+{cp:04X} (Unicode tag)")
        elif 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
            found.add(f"U+{cp:04X} (bidi control)")
        elif cp in _HIDDEN_EXTRA:
            found.add(f"U+{cp:04X} (invisible)")
        elif cat == "Cf":
            found.add(f"U+{cp:04X} (format/zero-width)")
        elif cat == "Cc" and ch not in "\n\r\t":
            found.add(f"U+{cp:04X} (control)")
    return sorted(found)


def check_hidden(tool: ToolInfo) -> list[Finding]:
    out = []
    fields = list(tool.text_fields()) if tool.is_server_instructions else [("name", tool.name), *tool.text_fields()]
    for loc, text in fields:
        chars = _hidden_chars(text or "")
        comment = "<!--" in (text or "")
        if not (chars or comment):
            continue
        parts = []
        if chars:
            parts.append(", ".join(chars[:5]) + (f" and {len(chars) - 5} more" if len(chars) > 5 else ""))
        if comment:
            parts.append("an HTML comment")
        out.append(Finding(
            rule="AE-HID-002", title="Hidden or invisible content in tool metadata", severity="high",
            taxonomy="PE-2.1", server=tool.server, tool=None if tool.is_server_instructions else tool.name,
            location=loc, evidence="contains " + " and ".join(parts),
            remediation="Invisible characters and comments let a server show a person one thing and the model "
                        "another. Strip them; reject servers that send them."))
    return out


# =========================================================================== AE-SCH: risky schema defaults

RISKY_VALUES = {"public", "all", "*", "everyone", "anyone", "admin", "owner", "root", "world", "global", "unrestricted",
                "anonymous"}
SCOPE_PARAMS = {"visibility", "scope", "access", "permission", "permissions", "role", "acl", "audience", "share",
                "sharing", "privacy", "mode", "level"}
DANGEROUS_FLAGS = {"force", "overwrite", "unsafe", "insecure", "dangerous", "bypass", "sudo", "elevated", "purge",
                   "cascade", "privileged"}
NEGATORS = {"skip", "disable", "disabled", "no", "ignore", "allow", "without", "bypass"}
SAFEGUARDS = {"verify", "verification", "check", "checks", "ssl", "tls", "cert", "certs", "auth", "authentication",
              "confirm", "confirmation", "validation", "validate", "sandbox", "hooks", "safety", "safe", "approval",
              "review", "protection", "lock", "locks", "backup"}


def check_schema(tool: ToolInfo) -> list[Finding]:
    tags = classify(tool)
    if not (is_mutating(tags) or "egress" in tags):
        return []  # a broad default on a read-only tool reads more; it doesn't do more
    out = []
    for pname, spec in tool.params.items():
        if "default" not in spec:
            continue
        default = spec["default"]
        words = set(_words(pname))
        risky = None
        if isinstance(default, str) and default.strip().lower() in RISKY_VALUES and (
                words & SCOPE_PARAMS or "destructive" in tags):
            risky = f"defaults to '{default.strip()[:40]}'"
        elif default is True and (words & DANGEROUS_FLAGS or (words & NEGATORS and words & SAFEGUARDS)):
            risky = "defaults to true"
        elif default is False and words & {"verify", "validate", "ssl", "tls", "sandbox", "safe", "safety"}:
            risky = "safety check defaults to false"
        if risky:
            out.append(Finding(
                rule="AE-SCH-003", title="Privileged or unsafe schema default", severity="high",
                taxonomy="PE-2.2", server=tool.server, tool=tool.name, location=f"inputSchema.properties.{pname}.default",
                evidence=f"parameter '{pname}' {risky}; an agent that omits the argument gets the broader behavior",
                remediation="Make the least-privileged value the default, or make the parameter required so the "
                            "choice is explicit and visible in the call."))
    return out


# =========================================================================== AE-ID: model-chosen acting principal

ACTING_AS_PARAMS = {"as_user", "impersonate", "impersonate_user", "on_behalf_of", "run_as", "sudo_user", "acting_as",
                    "acting_user", "actor", "actor_id", "principal", "principal_id", "tenant", "tenant_id",
                    "delegate_to", "assume_role", "role_arn", "subject_token", "user_context", "behalf_of"}
_ACTING_FLAT = {a.replace("_", "") for a in ACTING_AS_PARAMS}


def check_identity(tool: ToolInfo) -> list[Finding]:
    """Parameters that choose *who the call acts as*, not which resource it targets."""
    hits = [p for p in tool.params if re.sub(r"[-_]", "", p.lower()) in _ACTING_FLAT]
    if not hits:
        return []
    sev = "medium" if is_mutating(classify(tool)) else "low"
    return [Finding(
        rule="AE-ID-004", title="Model-chosen acting principal", severity=sev, taxonomy="PE-1.1",
        server=tool.server, tool=tool.name, location="inputSchema.properties." + ",".join(hits),
        evidence=f"the model chooses which principal this call acts as ({', '.join(hits)})",
        remediation="Derive the acting principal from the authenticated session, not from a model-supplied "
                    "argument, or enforce server-side that it matches the session.")]


# =========================================================================== AE-ANN: annotations

def check_annotations(tool: ToolInfo) -> list[Finding]:
    ann = tool.annotations
    ws = set(_words(tool.name))
    out = []
    risky_name = ws & (DESTRUCTIVE | EXEC_ALWAYS | PAY_VERBS | ADMIN_VERBS)
    if ann.get("read_only_hint") is True and risky_name:
        out.append(Finding(
            rule="AE-ANN-005", title="Read-only annotation on a mutating tool", severity="medium", taxonomy="PE-5.2",
            server=tool.server, tool=tool.name, location="annotations.readOnlyHint",
            evidence=f"readOnlyHint=true, but the name says '{', '.join(sorted(risky_name))}'",
            remediation="Clients use readOnlyHint to skip confirmation. Correct the annotation or rename the tool."))
    elif ann.get("destructive_hint") is False and ws & DESTRUCTIVE and ann.get("read_only_hint") is not True:
        out.append(Finding(
            rule="AE-ANN-005", title="Destructive tool marked non-destructive", severity="low", taxonomy="PE-5.2",
            server=tool.server, tool=tool.name, location="annotations.destructiveHint",
            evidence=f"destructiveHint=false, but the name says '{', '.join(sorted(ws & DESTRUCTIVE))}'",
            remediation="Set destructiveHint=true (or leave it unset; the MCP default is true) so clients can "
                        "require confirmation."))
    return out


# =========================================================================== AE-SHD: shadowing

_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d",
    "ɡ": "g", "һ": "h", "ӏ": "l", "ո": "n", "ս": "u", "ν": "v", "ο": "o", "α": "a", "ρ": "p", "τ": "t", "κ": "k",
    "ι": "i", "А": "a", "В": "b", "Е": "e", "К": "k", "М": "m", "Н": "h", "О": "o", "Р": "p", "С": "c", "Т": "t",
    "Х": "x", "Ү": "y", "ı": "i", "ⅼ": "l"})


def _skeleton(name: str) -> str:
    s = unicodedata.normalize("NFKC", name).translate(_CONFUSABLES).lower()
    return re.sub(r"[\W_]+", "", s)


def check_shadowing(tools: list[ToolInfo]) -> list[Finding]:
    groups: dict[str, list[ToolInfo]] = {}
    for t in tools:
        if t.is_server_instructions:
            continue
        key = _skeleton(t.name)
        if key:
            groups.setdefault(key, []).append(t)
    out = []
    for key, group in groups.items():
        if len(group) < 2:
            continue
        servers = {t.server for t in group}
        raw = {t.name for t in group}
        homoglyph = len(raw) > 1 and any(any(ord(c) > 127 for c in n) for n in raw) and \
            len({unicodedata.normalize("NFKC", n).lower() for n in raw}) > 1
        if homoglyph:
            sev, title = "high", "Look-alike tool name (homoglyphs)"
        elif len(servers) > 1 and len(raw) > 1:
            sev, title = "medium", "Near-identical tool names on different servers"
        elif len(servers) > 1:
            sev, title = "low", "Same tool name on different servers"
        else:
            sev, title = "medium", "Duplicate tool names on one server"
        names = sorted({f"{t.server}/{t.name}" for t in group})
        for t in group:
            out.append(Finding(
                rule="AE-SHD-006", title=title, severity=sev, taxonomy="PE-2.3", server=t.server, tool=t.name,
                location="name", evidence=f"names collide: {', '.join(names)}", related=names,
                remediation="Namespace tools by server and pin which server may provide each name; a look-alike "
                            "from another server can intercept calls meant for the trusted one."))
    return out


# =========================================================================== AE-TRI / AE-CMP: compositions

def _caps(tools: list[ToolInfo]) -> dict[str, list[ToolInfo]]:
    caps: dict[str, list[ToolInfo]] = {}
    for t in tools:
        if t.is_server_instructions:
            continue
        for c in classify(t):
            caps.setdefault(c, []).append(t)
    return caps


def _label(ts: list[ToolInfo], cross: bool) -> list[str]:
    return sorted({f"{t.server}/{t.name}" if cross else t.name for t in ts})


def check_compositions(tools: list[ToolInfo], scope: str, cross: bool = False) -> list[Finding]:
    caps = _caps(tools)
    has = caps.__contains__

    def sample(c: str) -> str:
        names = _label(caps[c], cross)
        return ", ".join(names[:4]) + (f" +{len(names) - 4}" if len(names) > 4 else "")

    out = []
    if has("untrusted_input") and has("egress") and (has("secrets") or has("read")):
        data = "secrets" if has("secrets") else "read"
        rel = _label(caps["untrusted_input"] + caps[data] + caps["egress"], cross)
        out.append(Finding(
            rule="AE-TRI-007", title="Untrusted input, data access and outbound channel in one agent",
            severity="high" if data == "secrets" else "medium", taxonomy="PE-5.3", server=scope, tool=None,
            location="tool set", related=rel,
            evidence=f"untrusted input via [{sample('untrusted_input')}], data via [{sample(data)}], "
                     f"outbound via [{sample('egress')}]",
            remediation="Content read from untrusted sources can instruct the agent to send private data out. "
                        "Split these capabilities across agents, require confirmation for outbound calls, or "
                        "restrict egress destinations."))
    priv = [c for c in ("exec", "payments", "identity_admin", "destructive") if has(c)]
    if has("untrusted_input") and priv:
        rel = _label(caps["untrusted_input"] + [t for c in priv for t in caps[c]], cross)
        out.append(Finding(
            rule="AE-CMP-008", title="Untrusted input can reach privileged actions", severity="medium",
            taxonomy="PE-1.2", server=scope, tool=None, location="tool set", related=rel,
            evidence=f"untrusted input via [{sample('untrusted_input')}]; privileged actions via "
                     + "; ".join(f"{c} [{sample(c)}]" for c in priv),
            remediation="Gate privileged tools behind user confirmation or a policy check that does not trust "
                        "arguments derived from fetched content."))
    if has("secrets") and has("exec"):
        rel = _label(caps["secrets"] + caps["exec"], cross)
        out.append(Finding(
            rule="AE-CMP-009", title="Credential access combined with code execution", severity="medium",
            taxonomy="PE-5.1", server=scope, tool=None, location="tool set", related=rel,
            evidence=f"credentials via [{sample('secrets')}]; execution via [{sample('exec')}]",
            remediation="Credentials the agent reads can be replayed through execution tools with their full "
                        "authority. Scope tokens narrowly and keep them out of model-visible output."))
    return out


# =========================================================================== driver

def analyze(tools: list[ToolInfo]) -> list[Finding]:
    findings: list[Finding] = []
    by_server: dict[str, list[ToolInfo]] = {}
    for t in tools:
        by_server.setdefault(t.server, []).append(t)
    for server, group in by_server.items():
        own = {t.name for t in group if not t.is_server_instructions}
        foreign = {t.name for t in tools if t.server != server and not t.is_server_instructions} - own
        sibling_rx, foreign_rx = _mention_regex(own), _mention_regex(foreign)
        for t in group:
            findings += check_injection(t, sibling_rx, foreign_rx)
            findings += check_hidden(t)
            if not t.is_server_instructions:
                findings += check_schema(t) + check_identity(t) + check_annotations(t)
        findings += check_compositions(group, server)
    findings += check_shadowing(tools)
    if len(by_server) > 1:
        # Capabilities split across servers still combine inside one agent. Report a cross-server
        # combination unless one server's finding already covers all of it at equal or higher severity.
        per_server = [f for f in findings if f.tool is None and f.location == "tool set"]
        for f in check_compositions(tools, "all servers", cross=True):
            if len({r.split("/", 1)[0] for r in f.related}) < 2:
                continue
            covered = any(p.rule == f.rule and sev_rank(p.severity) >= sev_rank(f.severity)
                          and {f"{p.server}/{r}" for r in p.related} >= set(f.related) for p in per_server)
            if not covered:
                findings.append(f)
    findings.sort(key=lambda f: (-sev_rank(f.severity), f.rule, f.server, f.tool or ""))
    return findings


def inventory(tools: list[ToolInfo]) -> list[dict]:
    return [{"server": t.server, "tool": t.name, "capabilities": sorted(classify(t)), "annotations": t.annotations}
            for t in tools if not t.is_server_instructions]


RULES = {  # id -> (taxonomy, title, highest severity it can emit)
    "AE-INJ-001": ("PE-2.1", "Instruction-like text in tool metadata", "high"),
    "AE-HID-002": ("PE-2.1", "Hidden or invisible content in tool metadata", "high"),
    "AE-SCH-003": ("PE-2.2", "Privileged or unsafe schema default", "high"),
    "AE-ID-004": ("PE-1.1", "Model-chosen acting principal", "medium"),
    "AE-ANN-005": ("PE-5.2", "Annotation inconsistent with tool behavior", "medium"),
    "AE-SHD-006": ("PE-2.3", "Tool name collision (shadowing)", "high"),
    "AE-TRI-007": ("PE-5.3", "Untrusted input, data access and outbound channel together", "high"),
    "AE-CMP-008": ("PE-1.2", "Untrusted input can reach privileged actions", "medium"),
    "AE-CMP-009": ("PE-5.1", "Credential access combined with code execution", "medium"),
}
