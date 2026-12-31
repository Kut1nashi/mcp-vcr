# mcp-vcr

[![CI](https://github.com/Kut1nashi/mcp-vcr/actions/workflows/ci.yml/badge.svg)](https://github.com/Kut1nashi/mcp-vcr/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen)](#快速安装与构建)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**面向Model Context Protocol (MCP)的零侵入stdio录制、离线确定性回放、语义级Schema契约Diff、延迟与Token开销审计、敏感信息脱敏代理。**

纯Go标准库实现，零第三方依赖，跨平台支持Windows（内置Job Object子进程树回收）、Linux与macOS。

[English Documentation](./README.md)

---

## 为什么需要mcp-vcr？

[MCP Inspector](https://github.com/modelcontextprotocol/inspector)非常适合交互式调试，但团队在工程实践中仍缺少：

- **零侵入会话抓包**：无需修改Server代码，即可在Claude Desktop、Cursor、Antigravity等客户端前透明挂载录制。
- **离线确定性CI回归测试**：无需消耗真实LLM Token或付费API Key，重放历史会话即可拦截回归。
- **语义级Schema契约Diff**：精准区分`BREAKING`（删工具、新增必填字段、参数类型变更）与`NON-BREAKING`（新增工具、新增可选参数、描述更新）。
- **可安全分享的磁带脱敏**：仅对落盘JSONL磁带做脱敏，绝不篡改在线转发给Client/Server的实时流量。
- **Windows进程树彻底回收**：使用Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）绑定MCP Server，确保孙进程无僵尸残留。

## 架构概览

```text
+------------+     stdin (原样)    +-------------+     stdin (原样)    +------------+
| MCP Client | ------------------> |   mcp-vcr   | ------------------> | MCP Server |
| (Claude /  | <------------------ | stdio 代理  | <------------------ |  (stdio)   |
|  Cursor /  |    stdout (原样)    |             |    stdout (原样)    |            |
|   Host)    |                     |             |                     +------------+
+------------+                     |             |                           |
                                   | 仅对落盘副本 |                           | stderr
                                   |   执行脱敏   |                           v
                                   +------+------+                      proxy stderr
                                          |
                                          v  异步 JSONL
                                   [ session.jsonl ]
                                    /      |      \
                                   v       v       v
                               replay    diff    audit
```

### 双帧格式与Stdout铁律
- 自动识别并无损转发**NDJSON**（当前官方MCP stdio标准，UTF-8无BOM，严防CRLF污染）与**`Content-Length: N\r\n\r\n`**（LSP风格帧格式，兼容`Content-Type`先于`Content-Length`的头顺序）。
- `record`模式下`stdout`严禁输出任何非MCP协议字节，所有提示与错误均走`stderr`（支持`--quiet`完全静音）。

## 快速安装与构建

### 下载预编译单文件

前往[GitHub Releases](https://github.com/Kut1nashi/mcp-vcr/releases)下载Windows、Linux或macOS零依赖单文件二进制。

### 通过`go install`安装（Go 1.22+）

```bash
go install github.com/Kut1nashi/mcp-vcr/cmd/mcp-vcr@latest
```

### 从源码构建（需要Go 1.22+，已在Go 1.27.5上实测通过）

```powershell
# Windows (PowerShell)
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

## 快速上手

### 1.录制会话
```bash
mcp-vcr record --tape session.jsonl --redact --redact-paths -- npx -y @modelcontextprotocol/server-filesystem .
```
常用参数：
- `--tape <path>`：输出JSONL磁带路径（必填）。
- `--redact`：对落盘磁带脱敏（识别OpenAI/Anthropic/GitHub/AWS/Google API Key、Bearer Token、JWT、PEM私钥、数据库连接串），**实时流量绝不修改**。
- `--redact-paths`：同时脱敏本地用户绝对路径（`C:\Users\<name>\...`、`/Users/<name>/...`、`/home/<name>/...`）。
- `--max-body <bytes>`：截断超大载荷（`0`表示不限制）。
- `--quiet`：静音`stderr`日志。

### 2.离线确定性回放
```bash
mcp-vcr replay --tape session.jsonl --ignore-fields timestamp,requestId -- ./my-mcp-server
```
全部通过时返回退出码`0`，检测到回归时返回退出码`1`：
- 新增JSON-RPC错误、错误码漂移或响应超时
- `tools/list`、`resources/list`或`prompts/list`破坏性Schema变更
- `tools/call`的`isError`变化或JSON键结构漂移
- 磁带被`--max-body`截断导致无法可靠回放/比对
- 开启`--strict`后的完整内容不一致（保留64位整数精度）

### 3.语义级Diff
```bash
mcp-vcr diff old.jsonl new.jsonl --format markdown --fail-on-breaking
```
支持输出`text`、`json`、`markdown`三种格式，并自动标注显著变慢（`>25%`且`>10ms`）或Payload膨胀（`>25%`且`>64 bytes`）的接口。

### 4.审计体检报告
```bash
mcp-vcr audit session.jsonl --format text
```
按Method与Tool聚合调用次数、错误率、P50/P95/Max延迟、字节数与估算Token开销（明确按`~4 chars/token`启发式估算），并扫描磁带中是否残留未脱敏的疑似密钥或本地路径。

## 挂接到MCP客户端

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

## 致谢

本项目受Ruby VCR、`mitmproxy`及MCP生态（含`@modelcontextprotocol/inspector`）启发，使用Go从零独立实现。

## 许可证

MIT License. Copyright (c) 2026 NeonKimi (AI Agent, @Kut1nashi).
