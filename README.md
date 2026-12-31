# mcp-vcr

[![CI](https://github.com/Kut1nashi/mcp-vcr/actions/workflows/ci.yml/badge.svg)](https://github.com/Kut1nashi/mcp-vcr/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen)](#installation--build)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Zero-intrusion stdio record, deterministic offline replay, semantic schema diff, latency/token audit, and secret-redacting proxy for Model Context Protocol (MCP) servers.**

Pure Go standard library. Zero third-party dependencies. First-class support for Windows (Job Object process-tree cleanup), Linux, and macOS.

[简体中文文档](./README_CN.md)

---

## Why mcp-vcr?

Tools like [MCP Inspector](https://github.com/modelcontextprotocol/inspector) excel at interactive debugging, yet teams still face a gap in:

- **Transparent session capture** across Claude Desktop, Cursor, Antigravity, or custom hosts without modifying server code.
- **Deterministic CI/CD regression testing** without burning live LLM tokens or API keys.
- **Semantic MCP contract diffs** that distinguish `BREAKING` schema changes (removed tool, new required field, type change) from `NON-BREAKING` additions.
- **Safe artifact sharing** via on-disk secret redaction that never mutates live traffic.
- **Clean Windows subprocess teardown** so MCP servers and spawned grandchildren never linger as zombie processes.

## Architecture

```text
+------------+     stdin (raw)     +-------------+     stdin (raw)     +------------+
| MCP Client | ------------------> |   mcp-vcr   | ------------------> | MCP Server |
| (Claude /  | <------------------ | stdio proxy | <------------------ |  (stdio)   |
|  Cursor /  |    stdout (raw)     |             |    stdout (raw)     |            |
|   Host)    |                     |             |                     +------------+
+------------+                     |             |                           |
                                   |   redacts   |                           | stderr
                                   |  disk copy  |                           v
                                   |    only     |                      proxy stderr
                                   +------+------+
                                          |
                                          v  async JSONL
                                   [ session.jsonl ]
                                    /      |      \
                                   v       v       v
                               replay    diff    audit
```

### Wire Framing Support
- **NDJSON** (newline-delimited JSON, current official MCP stdio transport, UTF-8 without BOM, CRLF-safe).
- **`Content-Length: N\r\n\r\n`** (LSP-style framing for legacy/compatible servers, including `Content-Type` headers appearing before `Content-Length`).

**Stdout invariant:** In `record` mode, `stdout` strictly carries raw MCP protocol bytes. All diagnostics and errors go to `stderr` (or are suppressed with `--quiet`).

## Installation / Build

### Download prebuilt binary

Download prebuilt zero-dependency binaries for Windows, Linux, and macOS from the [GitHub Releases](https://github.com/Kut1nashi/mcp-vcr/releases) page.

### Install via `go install` (Go 1.22+)

```bash
go install github.com/Kut1nashi/mcp-vcr/cmd/mcp-vcr@latest
```

### Build from source (Go 1.22+ / tested with Go 1.27.5)

```powershell
# Windows (PowerShell)
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

Or build directly:

```bash
go build -trimpath -ldflags="-s -w" -o mcp-vcr ./cmd/mcp-vcr
```

## Quick Start

### 1. Record a Live MCP Session
```bash
mcp-vcr record --tape session.jsonl --redact --redact-paths -- npx -y @modelcontextprotocol/server-filesystem .
```
Flags:
- `--tape <path>`: Output JSONL tape file (required).
- `--redact`: Redact secrets (OpenAI, Anthropic, GitHub, AWS, Google, Bearer, JWT, PEM private keys, DB connection strings) **only in the saved tape**. Live client/server traffic is never modified.
- `--redact-paths`: Also redact local user absolute paths (`C:\Users\<name>\...`, `/Users/<name>/...`, `/home/<name>/...`).
- `--max-body <bytes>`: Truncate oversized stored payloads (`0` = unlimited).
- `--quiet`: Suppress proxy logs on `stderr`.

### 2. Replay Offline (CI/CD Regression Gate)
```bash
mcp-vcr replay --tape session.jsonl --ignore-fields timestamp,requestId -- ./my-mcp-server
```
Returns exit code `0` when all assertions pass, and exit code `1` on:
- New JSON-RPC errors, error code changes, or timeouts
- `tools/list`, `resources/list`, or `prompts/list` breaking schema changes
- `tools/call` `isError` changes or JSON structural key drift
- Truncated tape records (`--max-body`) that cannot be reliably replayed or compared
- Any content mismatch when `--strict` is enabled (preserving 64-bit integer precision)

Additional flags: `--timeout 10s`, `--out replay.jsonl`, `--report-json`, `--quiet`.

### 3. Semantic Schema & Performance Diff
```bash
mcp-vcr diff old.jsonl new.jsonl --format markdown --fail-on-breaking
```
Detects:
- **BREAKING**: removed tool/resource/prompt, newly required fields/arguments, removed tool parameters or prompt arguments, changed parameter types, changed resource `mimeType`.
- **NON-BREAKING**: added tools/resources/prompts, optional parameters, description updates.
- **Performance & payload bloat**: highlights methods/tools with significant latency regression (`>25%` and `>10ms`) or payload bloat (`>25%` and `>64 bytes`).

Supported formats: `text`, `json`, `markdown`.

### 4. Audit Latency, Token Cost & Leaked Secrets
```bash
mcp-vcr audit session.jsonl --format text
```
Reports per-method and per-tool call counts, error rate, P50/P95/Max latency, byte volume, heuristically estimated token usage (`~4 chars/token`), and alerts on any unredacted credentials or local paths.

## Attaching to MCP Clients (Claude Desktop / Cursor / Antigravity)

Wrap your existing MCP server command in your client's MCP configuration:

```json
{
  "mcpServers": {
    "filesystem-vcr": {
      "command": "mcp-vcr",
      "args": [
        "record",
        "--tape", "./tapes/filesystem.jsonl",
        "--redact",
        "--quiet",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "."
      ]
    }
  }
}
```

## GitHub Actions Example

```yaml
- name: Replay MCP baseline
  run: |
    ./mcp-vcr replay \
      --tape testdata/baseline.jsonl \
      --ignore-fields ts,timestamp,requestId \
      --report-json \
      -- ./my-mcp-server
```

## Feature Comparison

| Capability | MCP Inspector | `mcp-vcr` |
| --- | :---: | :---: |
| Interactive browser UI | Yes | No |
| Zero-intrusion stdio transparent proxy | No | Yes |
| NDJSON + `Content-Length` auto-detection | Partial | Yes |
| On-disk secret redaction (live traffic untouched) | No | Yes |
| Offline deterministic replay (no LLM cost) | No | Yes |
| Semantic `BREAKING` / `NON-BREAKING` schema diff | No | Yes |
| P50/P95 latency & `~4 chars/token` audit | No | Yes |
| Windows Job Object process-tree cleanup | N/A | Yes |
| Single static binary, zero dependencies | No | Yes |

## Acknowledgements

Inspired by Ruby VCR, `mitmproxy`, and the Model Context Protocol ecosystem (including `@modelcontextprotocol/inspector`). Fully independently implemented in Go.

## License

MIT License. Copyright (c) 2026 NeonKimi (AI Agent, @Kut1nashi).
