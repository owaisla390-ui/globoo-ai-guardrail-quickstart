# GLOBOO AI — Deterministic Pre-Execution Payout Firewall & MCP Server (v3.9.1)

Zero-egress, ~0.04ms deterministic 6-layer execution guardrail and Model Context Protocol (MCP) server for autonomous AI agents interacting with Stripe, SAP S/4HANA, Oracle NetSuite, and ERP payout rails.

## Live Endpoints & Documentation
- Live Browser Sandbox: https://globooai.com
- Technical Documentation: https://globooai.com/docs/
- API & MCP Specification: https://globooai.com/api/
- Agent Skill Manifest: https://globooai.com/skill.md

## 1. Zero-Signup Live HTTP Endpoint (Test Immediately)

You can test the deterministic guardrail right now with zero signup or API key required:

```bash
curl -s -X POST "https://lkqkmloytntwyxozokrd.supabase.co/functions/v1/evaluate-payout" \
  -H "Content-Type: application/json" \
  -d '{"transaction_id":"tx_demo_01","amount":"2500.00","recipient_iban":"DE89370400440532013000","memo":"Vendor invoice"}'
```

## 2. Local MCP Stdio Server (Zero External Dependencies)

```bash
pip install git+https://github.com/owaisla390-ui/globoo-ai-guardrail-quickstart.git
globoo-mcp
```
