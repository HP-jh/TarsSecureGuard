🌐 **Languages**: [🇨🇳 简体中文（完整版）](README.md) · [🇺🇸 English (summary)](README.en.md) · [🇯🇵 日本語（概要版）](README.ja.md) · [🇰🇷 한국어(요약)](README.ko.md) · [🇫🇷 Français (résumé)](README.fr.md) · [🇷🇺 Русский (кратко)](README.ru.md) · [🇸🇦 العربية (ملخص)](README.ar.md)

---

<div align="center">

# 🛡️ TarsSecureGuard

### A router for the AI era, with a seatbelt welded on

<b>Unzip and run</b> · <b>Security core cannot be disabled</b> · <b>Zero dependencies</b> · <b>Seven platforms</b> · <b>Connects everything</b>

</div>

> **This is a summary, not a full translation.** The Chinese README is the
> source of truth — every capability claim, every known limitation and the
> command to verify it lives there. If the two ever disagree, the Chinese one
> is right.

## What it is

A local gateway — one binary, about 10 MB — that sits between your AI clients
and every model endpoint (local GGUF, LM Studio, Ollama, 24 cloud providers +
7 local runtimes), and inspects traffic in both directions.

## What is actually unusual here

1. **WAF density** — path traversal, command injection, SQLi, XSS, prompt
   injection, PII, scanner UAs, sensitive-path probing, Host-header injection,
   CRLF/NULL header injection, HTTP request smuggling (CL+TE), oversized bodies.
   Pre-filtered by ASCII trigger bytes plus one merged regex, so plain CJK text
   skips the regex entirely.
2. **More than one layer** — a shadow pipeline that records but never blocks,
   honeypot routes that answer with fake data, and decode-perturbation rescans
   over URL/base64/HTML encodings.
3. **A verifiable audit chain** — every entry carries `prevHash + SHA-256`, split
   by day, resumable across restarts. Change one line and the chain reports
   exactly which index broke.
4. **Semantic guard** — static deny rules plus a local small model for the gray
   zone, fail-close by design.
5. **tripwire on the chat path** — inbound prompt-injection scan before PII
   masking, outbound exfiltration scan before the reply leaves. Both wired in
   v4.3.1; before that the 1,770 lines existed but were never called.
6. **One binary, several entrances** — HTTP, OpenAI-compatible `/v1`, Anthropic
   `/v1/messages`, Gemini `/v1beta`, MCP stdio, CLI.
7. **Measured, not claimed** — about **81k lines of Go, 453 files, 172 routes,
   918 test functions**, and an empty `go.sum` (zero third-party dependencies).

## Known limits — read before trusting it

| Claim | Reality |
|---|---|
| "Two layers of WAF" | Only one layer blocks (`waf.go`). The shadow pipeline records and never blocks — by design, not a gap. |
| mTLS | Implemented and wired, but **off by default**; needs `mtls.enabled` and server cert/key present. |
| Honey tokens | Implemented in `dynadef.go` and **wired since v7** (HTML injection + request detection). |
| Experimental code | `crownext/` (agent mesh, MCP server, threat modeling, vault) is a **separate Go module**, not built into the main binary. |

## Run it

```bash
# macOS / Linux
./tars-secure-guard

# Windows
tars-secure-guard.exe
```

Open <http://127.0.0.1:18889>, set your API key on first run.

## Help wanted (no keys required)

Development currently depends on AI agents for code review, test writing and
edge-case hunting. If you can lend one — or just file bugs, write tests, or
translate this README properly — see the Chinese README's
「如果你愿意帮一把」section.

## Docs

- Full Chinese README: [README.md](README.md)
- Architecture notes: [`docs/`](docs/)
- Kingdom taxonomy (33 nodes): [`kingdom/README.md`](kingdom/README.md)

## License

MIT. See [LICENSE](LICENSE).
