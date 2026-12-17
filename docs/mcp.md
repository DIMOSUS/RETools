# MCP server (Claude Code, Codex)

`mcp_server.py` serves the same calls as the CLI over MCP (stdio). It uses the standard library only, starts the bridge itself
and keeps the connection. Without MCP an agent can call the CLI through Bash: `<RETools>/rt -p <project> decomp 0x...`.

## Registration

Claude Code, in the folder of the project you work on (next to its CLAUDE.md), `.mcp.json`:

```json
{"mcpServers": {"retools": {
  "command": "<RETools>/.venv/Scripts/python.exe",
  "args": ["-X", "utf8", "<RETools>/mcp_server.py"],
  "env": {"RT_PROJECT": "game"}}}}
```

`<RETools>` is the RETools folder with forward slashes. `setup.py` writes such a `.mcp.json` (without `env`) into the RETools
folder: copy the block. Codex, `%USERPROFILE%\.codex\config.toml` or a project's `.codex/config.toml`:

```toml
[mcp_servers.retools]
command = "<RETools>/.venv/Scripts/python.exe"
args = ["-X", "utf8", "<RETools>/mcp_server.py"]
tool_timeout_sec = 800

[mcp_servers.retools.env]
RT_PROJECT = "game"
```

The server switches stdin and stdout to UTF-8 itself; `-X utf8` is a safety margin. Restart the session after registering: the
`re_*` tools appear.

## Project selection

Without `RT_PROJECT` and without the `project` argument a tool uses the current project (`rt use`, the `.current` file) shared by
all chats: someone else's `rt use` changes it for you. When several chats or games use RETools, pass `project` in every call or
set `RT_PROJECT` in the registration.

## Tools

- Reading: `re_projects`, `re_info`, `re_decomp`, `re_dis`, `re_resolve`, `re_data`, `re_xrefs`, `re_callers`, `re_callees`,
  `re_functions`, `re_names`, `re_strings`, `re_bytes`, `re_search`, `re_type`, `re_summary`, `re_vtable`, `re_gaps`, `re_icalls`,
  `re_abi`, `re_cases`, `re_deps`, `re_read`, `re_insn`, `re_find`, `re_notes`, `re_health`, `re_progress`, `re_coverage`
  (of / stats / list / import).
- Writing: `re_rename`, `re_comment` (both with `dry`), `re_undo`, `re_note`, `re_signature`, `re_callsig`, `re_merge`,
  `re_settype`, `re_declare`, `re_field`, `re_mkfunc`, `re_mark`, `re_header` (writes a file).
- Not over MCP: `rt coverage collect` (launches programs), `rt net`/`rt xnb`/`rt fx`, `rt equiv`, `rt vsproj`, `rt match`. An agent
  calls the CLI for those.

Every tool has an optional `project` parameter. Every tool in `tools/list` has `annotations`: reads `readOnlyHint`; writes
`destructiveHint` (overwrites what was there: `re_rename`, `re_comment`, `re_signature`, `re_mkfunc` with a name ...; append-only:
`re_note`) and `idempotentHint`. This is a hint for the client, not protection.

## Timeouts and retries

The bridge's cold start is allowed up to 180 s (4-10 s in practice); an answer up to `RT_TIMEOUT` (600 s; for `decomp` at least
its `timeout` + 30 s). Set the client's tool-call timeout with room for both. There is no cancellation or progress for long
operations (the server ignores MCP cancellation): the bridge runs requests one at a time, and if the client stopped waiting the
request finishes in the bridge and is saved as usual. **After a timeout do not repeat a write blindly**: look at the database
first (`re_resolve`, `re_undo list=true`: the last request is there if it got through).

## Protocol strictness

`jsonrpc` must be `"2.0"`, `id` a string or integer (not a bool); notifications get no answer, not even an error. Arguments are
checked against `inputSchema` (unknown, required, types, `enum`, `minimum`) with error `-32602`. `limit`, `len` and `timeout`
below 1 are refused (the CLI and bridge refuse them too); `count` of `dis` of 0 means the whole function.

RenderDoc has its own server: [renderdoc.md](renderdoc.md).
