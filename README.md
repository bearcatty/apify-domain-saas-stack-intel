# Domain SaaS & AI Stack Intel (DNS + HTML)

Zero-proxy, WAF-immune B2B GTM enrichment Actor that uncovers hidden internal SaaS, AI adoption, identity, CRM, marketing, and email infrastructure from live public DNS records (`TXT`, recursive `SPF`, `MX`, `_dmarc`) plus graceful passive HTML/HTTP header inspection.

## Why DNS-First Tech Stack Intelligence?

Frontend-only tech detectors only see marketing tags on a company's public homepage—and fail completely when a site sits behind a strict WAF (HTTP 403/429).

Companies leave verifiable domain-ownership and mail-routing proofs in public DNS records whenever they deploy internal tools like **OpenAI**, **Anthropic**, **Cursor**, **Okta**, **1Password**, **Atlassian**, **Notion**, **Salesforce**, **HubSpot**, **Proofpoint**, **Mimecast**, **Brex**, or **DocuSign**.

- **Layer-2 Primary Engine (Cloudflare DoH + Google DoH Fallback)**: Queries `TXT`, `MX`, and `_dmarc.<domain>`, recursively expands `SPF include:` chains (cycle-safe, max 15 lookups), and matches against 75+ precision B2B SaaS fingerprints. Works even when the website returns HTTP 403.
- **Layer-1 Auxiliary Engine (Passive HTML & Headers)**: Optional lightweight HTTP scan (`8s` timeout, `512KB` cap) with strict SSRF protection (`dns.lookup` private/loopback/metadata IPv4/IPv6 blocking + manual per-hop redirect validation). Gracefully degrades on `403`/`429`/timeout without losing any DNS results.
- **Exact Evidence Provenance**: Every detected tool includes `{ name, category, confidence, source, evidence }` containing the exact matched raw TXT/SPF/MX/Header/HTML snippet.

## Input

```json
{
  "domains": ["stripe.com", "https://linear.app", "gusto.com"],
  "includeHtmlScan": true,
  "maxSpfDepth": 3,
  "concurrency": 5
}
```

## Output Schema (Per Domain)

- `domain`: Normalized root domain (e.g. `gusto.com`)
- `saasCount`: Total unique SaaS/infrastructure vendors detected
- `aiSignals`: Detected AI/LLM tools (e.g. `OpenAI`, `Anthropic`, `Cursor`)
- `emailProvider`: Classified primary mail provider from MX (e.g. `Google Workspace`, `Microsoft 365`, `Fastmail`, `Zoho Mail`)
- `emailSecurityGateway`: Classified MX security gateway (e.g. `Proofpoint`, `Mimecast`, `Barracuda`, `Cloudflare Email Routing`)
- `saasStack`: Array of `{ name, category, confidence, source, evidence }`
- `saasByCategory`: Category breakdown counts
- `dnsSummary`: Counts of TXT/MX records, DMARC policy, SPF recursion depth/lookups, and DoH provider used
- `htmlStatus`, `wafDetected`, `htmlLayerStatus`: Graceful Layer-1 telemetry

## License

MIT
