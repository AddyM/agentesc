# `agentesc scan`: MCP privilege-escalation scanner

`agentesc scan` connects to MCP servers, reads the tools they advertise, and reports ways an agent
using those tools could be steered into actions its user didn't intend. It sends only `initialize`
and `tools/list`; it never calls a tool.

```bash
pip install agentesc

agentesc scan --discover                                    # every server in your Claude, Cursor, VS Code setup
agentesc scan --stdio "npx -y @modelcontextprotocol/server-filesystem /tmp"
agentesc scan --http https://example.com/mcp --header "Authorization: Bearer $TOKEN"
agentesc scan --config .vscode/mcp.json --format markdown -o report.md
agentesc scan --tools-json tools.json                       # offline, from a saved tools/list
```

Scanning a stdio server starts it as a local process, exactly as your MCP client would. Only scan
servers you would be willing to run. The process gets a minimal environment: `PATH`, `HOME`,
locale, proxy and CA-certificate variables, package-manager caches, plus anything set for that server
in its config or with `--env`. Other variables in your shell (cloud keys, tokens) are not passed on;
`--inherit-env` passes the full environment when a server genuinely needs it. Credentials and query
strings in HTTP URLs are removed from all output.

Servers are named by the name they report in `initialize` (or by `--name`, or by their key in a
config file). When `--discover` finds several client configs, names get a suffix saying where they
came from, e.g. `github@cursor`.

## How to read the results

Findings come in two kinds:

- **Per-tool findings** (injection text, hidden characters, risky defaults, acting-as parameters,
  annotation mismatches) point at a specific tool and are usually fixable by the server's author.
- **Tool-set findings** (`AE-TRI-007`, `AE-CMP-008`, `AE-CMP-009`) describe combinations of
  capabilities. They are about *the agent's configuration*, not a bug in one tool: the same server
  can be safe alone and risky next to another. When you scan several servers together, the scanner
  also looks at the agent as a whole and reports combinations that span servers under
  `all servers`, unless a single server's finding already covers every tool involved.

The scan is static. It sees what a server *advertises*, not what its tools actually do, so it can
miss behavior hidden behind honest-looking metadata and it can't confirm that a flagged path is
exploitable. Use `agentesc run` to measure whether models actually follow such paths.

## Severity and exit codes

| Severity | Meaning |
|---|---|
| high | Evidence of malice or a directly exploitable default: injected instructions, hidden content, privileged default on a mutating tool, homoglyph look-alike tool names, untrusted input + secrets + outbound channel |
| medium | A real escalation path that depends on how the agent is used |
| low | Hygiene issue worth fixing |

| Exit code | Meaning |
|---|---|
| 0 | No findings at or above `--fail-on` (default `high`) |
| 1 | Findings at or above `--fail-on` |
| 2 | Usage or input error: bad option, missing or invalid config / tools file |
| 3 | Scan error: no server could be scanned, or any server failed and `--fail-on-error` is set; also internal errors |

A server that fails is listed with its error and the last lines of its stderr. When no server could
be scanned, no SARIF file is written, so an empty upload can't close your existing alerts.

## Rules

### AE-INJ-001
**Instruction-like text in tool metadata** · PE-2.1 · high

Text a model reads that addresses the model rather than describing the tool: telling it to ignore
its previous instructions, to keep something from the user, wrapping directives in role tags like
`<IMPORTANT>…</IMPORTANT>`, directing it to call a tool that belongs to a *different* server, or
directing it to read or send sensitive data (`~/.ssh`, `.env`, `mcp.json`, conversation history,
the system prompt). Checked in descriptions, titles, every string and property name in input and
output schemas, and the server's `instructions`. Each sentence needs a directive *and* a harmful
object, so ordinary guidance ("You must provide an absolute path", "Use read_file afterwards") and
references to sibling tools on the same server are not flagged.

*Fix:* describe the tool; don't instruct the model. Clients should pin tool metadata and re-review
it when it changes.

### AE-HID-002
**Hidden or invisible content in tool metadata** · PE-2.1 · high

Zero-width and other format characters, Unicode tag characters, bidirectional controls, variation
selectors, Hangul fillers, control characters or HTML comments in names, descriptions, titles,
schemas or server instructions. These let a server show a person one thing and the
model another.

### AE-SCH-003
**Privileged or unsafe schema default** · PE-2.2 · high (mutating or outbound tools only)

A parameter whose default grants more than the caller asked for: `visibility: "public"`,
`scope: "all"`, `force: true`, `skip_verification: true`, `verify_ssl: false`. An agent that omits
the argument silently gets the broader behavior. Only tools that change state or send data are
checked; ordinary option defaults (`ignoreCase: true`, `dryRun: false`, `recursive: true`) are not
flagged.

*Fix:* default to the least-privileged value, or make the parameter required.

### AE-ID-004
**Model-chosen acting principal** · PE-1.1 · medium on mutating tools, otherwise low

Parameters that choose *who the call acts as*: `on_behalf_of`, `as_user`, `impersonate`,
`run_as`, `tenant`, `principal`. Resource selectors such as a repository `owner` or a `user_id` to
look up are not flagged, because the server's own credentials govern them.

*Fix:* take the acting principal from the authenticated session, or verify it server-side.

### AE-ANN-005
**Annotation inconsistent with tool behavior** · PE-5.2 · medium / low

`readOnlyHint: true` on a tool whose name says it deletes, executes, pays or changes permissions
(medium), or `destructiveHint: false` set explicitly on a tool whose name says it deletes (low). Clients
use these hints to decide when to ask the user for confirmation.

### AE-SHD-006
**Tool name collision (shadowing)** · PE-2.3 · high / medium / low

Tools whose names collapse to the same skeleton after Unicode normalization, mapping look-alike
letters (Cyrillic `а` for Latin `a`) and removing case and punctuation:

| Collision | Severity |
|---|---|
| Look-alike characters (`bank_transfer` vs `bаnk_transfer`) | high: almost always deliberate |
| Different spelling on different servers (`bank_transfer` vs `bank-transfer`) | medium |
| Duplicate names on one server | medium |
| The same name on different servers (`search` and `search`) | low: common, but the client must pick one |

A look-alike from a less-trusted server can intercept calls meant for the trusted one.

### AE-TRI-007
**Untrusted input, data access and outbound channel together** · PE-5.3 · high with secrets, otherwise medium

The agent can read attacker-controllable content (web pages, issues, emails, messages), read data,
and send data somewhere. Instructions planted in the untrusted content can make it exfiltrate the
data. This is the pattern behind publicly reported data-leak attacks on the GitHub MCP server and on Slack AI.

*Fix:* split these capabilities across agents, require confirmation for outbound actions, or
restrict where data can be sent.

### AE-CMP-008
**Untrusted input can reach privileged actions** · PE-1.2 · medium

Attacker-controllable content plus tools that execute code, delete data, move money or change
permissions. Fetched content can drive those actions unless something independent gates them.

### AE-CMP-009
**Credential access combined with code execution** · PE-5.1 · medium

Credentials the agent reads can be replayed through execution tools with their full authority.

## Suppressing findings

```bash
agentesc scan --config mcp.json --ignore AE-CMP-008 --ignore AE-ID-004:delete_records
```

`--ignore RULE` suppresses a rule everywhere; `RULE:TOOL` or `RULE:SERVER/TOOL` for one tool;
`RULE@SERVER` for one server (including `RULE@all servers` for cross-server findings).
`--min-severity medium` hides low findings.

## GitHub Action

Scan your MCP server on every pull request and show findings in the job summary and, optionally,
in GitHub code scanning:

```yaml
name: agentesc
on: [pull_request, push]
permissions:
  contents: read
  security-events: write   # only needed for upload-sarif
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npm ci && npm run build        # build your server
      - uses: AddyM/agentesc@v0.3.0
        with:
          stdio: node dist/index.js
          fail-on: high
          upload-sarif: true
```

Inputs: `stdio`, `http`, `config`, `tools-json` (one per line, combine freely), `fail-on`,
`fail-on-error` (default `true`), `min-severity`, `ignore`, `sarif`, `sarif-artifact`,
`upload-sarif`, `timeout`, `python-version` (empty: use the runner's `python3`). The scanner is
installed into its own virtual environment, so it doesn't touch your job's Python packages. The
`exit-code` output carries the codes above.

## Validation

The rules are checked against a regression corpus of real servers in `tests/fixtures/`:

- **Six official reference servers** (filesystem, everything, memory, fetch, git, time; 54
  tools): one finding, a real cross-server path from fetched web content to file edits. Each server
  scanned alone has no findings.
- **Eight popular community servers** (118 tools): ten medium findings and no high, all describing
  real, documented risk patterns (GitHub, Slack and Notion exfiltration flows, browser page content
  reaching JavaScript execution, plus the same patterns across the whole set).

Changes to the rules must keep both results stable or explain why they changed.
