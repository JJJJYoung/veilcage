# VeilCage — GitHub Trending Top 3 Launch Playbook

## 1. Record the 15-Second Killer Demo GIF
Use [VHS](https://github.com/charmbracelet/vhs) or [asciinema + agg](https://github.com/asciinema/agg) to record `veilcage demo` in a 120×34 dark terminal:
- **0–3s:** `veilcage demo` launches — TUI shows `.env` cloaked on disk + 4 armed shadow secrets
- **3–6s:** `[SWAP]` OpenAI Bearer key swapped & echoed secret `[SCRUB]`ed back to shadow
- **6–9s:** `[SIGV4 RE-SIGN]` AWS Bedrock HMAC-SHA256 cryptographically re-signed in flight (`200 OK`)
- **9–14s:** Prompt-injected agent corrupts `app.rs`, drops `backdoor.sh`, and attempts Base64 exfiltration → red **`KILL-SWITCH FIRED in ~50µs`** banner → process terminated → **`ROLLBACK workspace healed: 1 file restored, 1 rogue file deleted`**

Embed the GIF at the very top of `README.md` right below the tagline.

---

## 2. Create GitHub Repo & Cut `v0.1.0` Release
```bash
git remote add origin https://github.com/JJJJYoung/veilcage.git
git push -u origin main
git tag v0.1.0
git push origin v0.1.0
```
GitHub Actions (`.github/workflows/release.yml`) will automatically build and attach single binaries for Linux, macOS (Apple Silicon + Intel), and Windows.

---

## 3. Simultaneous 48-Hour Launch Posts (Best window: Tue–Thu, 14:00 UTC)

### Show HN (Hacker News)
**Title:**
> Show HN: VeilCage – Rust shadow-secret sandbox & DB/MCP firewall for AI coding agents

**First Comment:**
> Hi HN! I built VeilCage in Rust because sandboxing an AI coding agent's filesystem isn't enough when `.env`, AWS keys, `DATABASE_URL`, and third-party MCP servers can still walk secrets straight out the network or run `DROP TABLE`.
>
> Instead of putting real credentials in the child process, VeilCage:
> 1. Injects format-preserving shadow tokens (`sk-proj-SHDW_...`, `AKIASHADW...`) and optionally cloaks `.env` on disk (`--cloak-env`) with RAII restore.
> 2. Swaps shadow → real in-flight exclusively for allowlisted HTTPS hosts — including full cryptographic **AWS SigV4 (`AWS4-HMAC-SHA256`) on-the-fly re-signing** (S3/Bedrock/STS) and **inbound reverse scrubbing** if an API echoes your key back.
> 3. Runs a multi-encoding canary detector (plaintext, all 3 Base64 byte-alignment offsets, Base64URL, Hex, URL-encoded, reversed, SNI subdomain tunneling) that fires an OS process-tree kill-switch (Win32 Job Object / Unix PGID) in ~50µs + **auto-rolls back modified/dropped workspace files** (`--rollback-on-kill`).
> 4. Proxies **PostgreSQL (`SCRAM-SHA-256` + cleartext)** and **Redis** (`--guard-db`) with a wire-level destructive query firewall (`DROP TABLE`, `TRUNCATE`, unscoped `DELETE`/`UPDATE`, `COPY ... PROGRAM`, `FLUSHALL`).
> 5. Wraps third-party MCP `stdio` servers (`veilcage mcp -- npx ...`) to strip poisoned tools and invisible Unicode Tag smuggling (`U+E0000..U+E007F`) before the LLM sees `tools/list`.
>
> Zero API keys required to try it — `cargo run -- demo` runs a full self-contained offline TLS attack simulation right in your terminal. Would love brutal security feedback!

### Reddit (`r/netsec`, `r/rust`, `r/LocalLLaMA`, `r/ClaudeAI`)
Highlight the 50µs Base64 kill-switch + AWS SigV4 re-signer + Postgres `DROP TABLE` wire block + `veilcage demo` one-liner.

### X / Twitter Thread (3 Tweets)
1. 15-second Demo GIF + hook: *"Your AI coding agent doesn't need your real `.env`, AWS secret key, or Postgres password. I built an open-source Rust sandbox that gives agents fake shadow tokens, swaps & re-signs AWS SigV4 in flight, blocks `DROP TABLE`, and kills Base64 exfil in 50µs."* + GitHub link.
2. Architecture diagram + why 3-alignment Base64 detection & Reverse Scrubbing matter.
3. One-liner to try it offline (`veilcage demo`) + `mcp_config.json` snippet for `veilcage mcp`.
