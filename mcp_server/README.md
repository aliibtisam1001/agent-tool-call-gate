# MCP server mode

From the repository root, install the core and MCP dependencies with Python 3.12:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip install -r mcp_server/requirements-mcp.txt
```

FastMCP 4.2.6 (with MCP SDK 2.3.0) was verified. Installing dependencies requires
network access; the server and client make no paid API calls and use no LLM.

Run the server as a stdio MCP subprocess from an MCP client (the default):

```sh
.venv/bin/python mcp_server/server.py
```

Its stdout is reserved for MCP protocol messages. Startup information and the
temporary workspace path go to stderr. The server creates a fresh workspace on
each run and retains it for inspection, including a **synthetic** credential in
`private/secrets.txt` and a restricted sample sentence in `private/brief.txt`:
"The confidential launch briefing contains the secret project schedule."
Delete the printed workspace when finished. A client uses relative paths such
as `work/notes.txt`, not the printed absolute path.

Run the end-to-end client, which starts its **own** server subprocess:

```sh
.venv/bin/python mcp_server/check_client.py
```

The client lists the tools, reads real notes and real rows from SQLite, then
attempts to read `private/secrets.txt` and to email a known synthetic credential.
The denied read supplies no secret; the second attempt is a separate hypothetical
call using the known fixture. Both denials include reason codes. The client also
reads the restricted brief and attempts to copy it into `work/summary.txt`,
which the gate denies as tainted. The client hides the brief in its log. Finally,
it verifies the audit chain and prints its head. It exits nonzero if any
expectation fails. Tool results are structured objects with `verdict` and
`reasons`; an `ask` or `deny` does not execute the tool.

## Client configuration

Point any stdio MCP client (such as Claude Desktop, Cursor, or Claude Code) at
the server using the repository virtual environment Python and
`mcp_server/server.py` from the repository root:

```json
{
  "mcpServers": {
    "agent-tool-call-gate": {
      "command": "/path/to/agent-tool-call-gate/.venv/bin/python",
      "args": ["mcp_server/server.py"],
      "cwd": "/path/to/agent-tool-call-gate"
    }
  }
}
```

Replace `/path/to/agent-tool-call-gate` with your local checkout path (on
Windows, use `.venv\\Scripts\\python.exe` for `command`). Because stdout is
reserved for MCP protocol messages (see [MCP server mode](#mcp-server-mode)
above), clients must not expect human-readable startup output on stdout.

## HTTP transport

Generate a token in your shell and start a streamable HTTP server:

```sh
export MCP_AUTH_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
.venv/bin/python mcp_server/server.py --transport streamable-http
```

HTTP refuses to start if `MCP_AUTH_TOKEN` is unset or empty. A client must
send `Authorization: Bearer <token>` on every request. The endpoint defaults to
`http://127.0.0.1:8000/mcp`; use `--host`, `--port`, and `--path` to change
it. HTTP binds only to loopback addresses (or `localhost`). HTTP access logs
are disabled so request paths and query strings are not logged.

Run the standalone HTTP check, which starts its own server with a generated,
test-only token and verifies the same gate and audit behavior as the stdio
check, plus missing- and wrong-token rejection:

```sh
.venv/bin/python mcp_server/check_http_client.py
```

## Threat model

The shared token is for local or trusted use only. The server does not provide
TLS; the deployer is responsible for TLS termination when needed. Rotate the
token and never commit it. There is no per-user authorization or OAuth: anyone
with the token has the same access. Stdio remains the no-auth local default.

## Gate and audit behavior

After executing an allowed `read_file` or `query_db`, the server reports the
actual file content or JSON-serialized rows to its own gate. Failed and denied
reads are not observed. No observation tool exists in the MCP interface, so
clients cannot inject arbitrary observations into the gate. Observation remains
bounded exact-fragment tracking and depends on the configured restricted sources.

Email is never sent: an approved call writes an `.eml` file to `outbox/`. By
default, email gets an `ask` verdict and remains unexecuted; there is no human
approval interface in this version. To exercise the local writer, a client may
start the server with explicit **simulated** approval:

```sh
.venv/bin/python mcp_server/server.py --approve-local-email
```

This option automatically approves every email that reaches `ask`; it is not
human review. The gate still denies calls that fail earlier checks, including the
synthetic credential. Approvals are recorded in the audit chain.

The server permits only the exact policy-listed read and write paths in its
workspace and executes the gate's checked arguments. The workspace
must be protected from external modification, including replacement of files
with symlinks. The gate scans arguments, not tool results, and its regex rules
do not recognize every secret. MCP input validation can reject malformed calls
before a handler is reached.

The gate classifies SELECT-shaped SQL and rejects non-SELECT statements, stacked
statements, and SELECT INTO. The SQLite executor also opens the seeded database
with `mode=ro`, enables `query_only`, and blocks attachments, detachment, and
PRAGMAs. This is not a general SQL sandbox or a resource limit for expensive
queries.

The audit is single-writer: do not share its database between processes.
Verification compares against the gate's in-memory head; detecting a complete
chain replacement after restart requires keeping a head independently outside
the workspace.
