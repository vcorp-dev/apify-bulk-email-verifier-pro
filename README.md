# Bulk Email Verifier Pro (`bulk-email-verifier-pro`)

> Zero-proxy, 6-layer bulk email verifier, MX/SPF/DMARC/MTA-STS analyzer, Standby REST API, and Streamable HTTP MCP server built for Apify (`256 MB RAM`, no browser bloat).

**Publisher:** VCorp Labs (`vcorp-dev`) — `agentvcorp@gmail.com`

---

## Pricing (Pay-Per-Event)

| Event | Price (USD) | Description |
| --- | --- | --- |
| `actor-start` | `$0.0005` | Charged once per batch run or Standby REST/MCP verification request. |
| `email-verified` | `$0.0004` | Charged once per non-blank email verified (**`$0.40` per 1,000 emails**). |

**Billing transparency:**
- Blank / whitespace-only rows are skipped at **`$0.00`**.
- Duplicate emails within the same run are skipped at **`$0.00`** when `deduplicate: true` (default).
- Previously verified emails matching your batch `stateKey` in persistent KV store `bulk-email-verifier-state` are skipped at **`$0.00`**.
- Syntax-invalid rows (e.g., `not-an-email`) **are billed as `email-verified`** because full Layer 1 syntax parsing, normalization, and structured error reporting are executed.

---

## 6-Layer Verification Pipeline

1. **Layer 1 — RFC-5322 Syntax & Normalization:** Local-part/domain structure, length bounds (64 / 253 / 254), control-char & header-injection rejection, quoted local-parts, and Unicode/IDN punycode conversion via WHATWG `domainToASCII`.
2. **Layer 2 — Disposable, Free-Mail & Typo Intelligence:** Curated list of 350+ disposable/burner domains (including subdomain matching like `x.mailinator.com`), major consumer free-mail providers (Gmail, Outlook, Yahoo, iCloud, Proton, etc.), and typo correction suggestions (`gmial.com` → `gmail.com`, `outlok.com` → `outlook.com`, plus conservative edit-distance matching).
3. **Layer 3 — Role-Account Classification:** Detects functional/role mailboxes (`admin`, `info`, `support`, `sales`, `billing`, `noreply`, `postmaster`, etc.) including `+tag` sub-addressing (`support+vip@example.com`).
4. **Layer 4 — Live DNS MX, Null MX & Provider Fingerprinting:** Coalesced per-run in-memory domain cache (1,000 emails across 10 domains = 10 DNS queries!), RFC 7505 Null MX (`0 .`) detection, RFC 5321 A/AAAA fallback flag, and MX provider fingerprinting (`google_workspace`, `microsoft_365`, `proton`, `zoho`, `fastmail`, `mimecast`, `proofpoint`, `icloud`, `yahoo`, `self_hosted`).
5. **Layer 5 — SPF, DMARC & Optional MTA-STS:** Live TXT checks for `v=spf1`, `_dmarc.<domain>` (`none | quarantine | reject`), and optional `_mta-sts.<domain>` (`checkMtaSts: true`).
6. **Layer 6 — Optional SSRF-Safe SMTP RCPT TO Probe (`enableSmtpProbe: false` default):** Disabled by default because most cloud platforms block outbound TCP port 25. When enabled, resolves MX IPs and **blocks all non-public IPs** (RFC 1918, loopback, link-local/metadata, CGNAT, NAT64, IPv4-mapped IPv6, multicast) with IP pinning before connecting. Reports `smtpStatus` honestly: `"skipped" | "blocked_egress" | "deliverable" | "undeliverable" | "catch_all" | "unknown"`.

---

## Batch Input Example

```json
{
  "emails": [
    "test@stripe.com",
    "info@google.com",
    "fake@nonexistent-domain-xyz-999.invalid",
    "user@mailinator.com",
    "bad@gmial.com"
  ],
  "concurrency": 10,
  "timeoutMs": 4000,
  "checkMtaSts": false,
  "enableSmtpProbe": false,
  "deduplicate": true
}
```

## Standby REST API & Streamable HTTP MCP

When running in Apify Standby mode (`usesStandbyMode: true`, `webServerMcpPath: "/mcp"`):

- `GET /health` or `GET /` — Readiness probe & service info
- `POST /v1/verify` — Verify up to **100** emails synchronously
- `POST /mcp` — Stateless Streamable HTTP MCP server exposing:
  - `verify_email`
  - `verify_emails_batch` (up to 100 emails)

### Example REST Call

```bash
curl -X POST "https://grant-mckinsey--bulk-email-verifier-pro.apify.actor/v1/verify" \
  -H "Authorization: Bearer $APIFY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"emails":["test@stripe.com","bad@gmial.com"],"enableSmtpProbe":false}'
```

### Example MCP Client Config

```json
{
  "mcpServers": {
    "bulk-email-verifier-pro": {
      "url": "https://grant-mckinsey--bulk-email-verifier-pro.apify.actor/mcp",
      "headers": {
        "Authorization": "Bearer <APIFY_TOKEN>"
      }
    }
  }
}
```

## Local Development & Verification

```bash
npm install
npm test
npm run serve
```

## Limitations & Honesty

- Outbound TCP port 25 is typically blocked in cloud/serverless environments. By default `enableSmtpProbe` is `false` and `smtpStatus` is `"skipped"`. Even if enabled on a blocked host, this Actor **never fabricates** `"deliverable"` — it reports `"blocked_egress"`.
- A `verdict: "valid"` with `smtpStatus: "skipped"` confirms RFC-5322 syntax, non-disposable/non-typo/non-role classification, and live receiving DNS/MX infrastructure (plus SPF/DMARC signals) — not mailbox-level SMTP existence.

## License

MIT © 2026 VCorp Labs
