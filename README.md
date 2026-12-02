# GLOBOO AI — Deterministic Pre-Execution Payout Firewall & MCP Server (v3.9.1)

Zero-egress, ~0.04ms deterministic 6-layer execution guardrail and Model Context Protocol (MCP) server for autonomous AI agents interacting with Stripe, SAP S/4HANA, Oracle NetSuite, and ERP payout rails.

## Live Endpoints & Documentation
- Live Browser Sandbox:
  https://globooai.com
- Technical Documentation:
  https://globooai.comdocs/
- API & MCP Specification:
  https://globooai.comapi/
- Agent Skill Manifest:
  https://globooai.comskill.md

## 1. Zero-Signup Live HTTP Endpoint (Test Immediately)

You can test the deterministic guardrail right now with zero signup or API key required:

```bash
curl -s -X POST "https://supabase.co" \
  -H "Content-Type: application/json" \
  -d '{"transaction_id":"tx_demo_01","amount":"2500.00","recipient_iban":"DE89370400440532013000","memo":"Vendor invoice"}'
```

## 2. Local MCP Stdio Server (Zero External Dependencies)

```bash
pip install git+https://github.com
globoo-mcp
```

## 3. Six Deterministic Guardrail Layers

1. **L1 — Strict ASCII Decimal & Atomic 24h Velocity Cap:** Rejects float drift, `NaN`/`Infinity`, and TOCTOU burst splits via SQLite compare-and-set minor units.
2. **L2 — ISO-13616 Mod-97 IBAN Checksum & Allow-List:** Blocks unverified beneficiaries before rail execution.
3. **L3 — Persistent UNIQUE Idempotency Lock:** Prevents duplicate transaction and quorum nonce replays.
4. **L4 — NFKC Unicode & Prompt-Injection Filter:** Blocks BiDi override smuggling in payment memos.
5. **L5 — Pure-Python RFC-8032 Ed25519 CFO Quorum:** Verifies executive cryptographic signatures bound to canonical payout bytes (`tx_id|amount|iban|nonce|expiry`).
6. **L6 — Tamper-Evident HMAC-SHA256 Audit Chain:** Hash-chained immutable proof verifiable via `verify_chain()`.

## 4. Run Security Test Suite

```bash
pytest -v
```

