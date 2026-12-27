# `searxng-citations-mcp`

**Zero-dependency MCP server wrapping local SearXNG retrieval with hop-by-hop HTTP redirect SSRF blocking, hidden-DOM prompt-injection scrubbing, and deterministic `<= 1,600`-token SHA-256 citation map-reduce.**

Standard web-fetch MCP tools trust whatever URLs a search engine returns — leaving local AI workstations open to two silent attacks:
1. **Redirect SSRF against Private Enclaves:** A seemingly normal public result URL returns `302 Found -> http://169.254.169.254/latest/meta-data/`, `http://127.0.0.1:11434/api/tags`, `http://192.168.1.10:8000/`, or a Tailscale CGNAT peer (`100.64.0.0/10`) to probe local endpoints.
2. **Context Bloating & Hidden CSS Prompt Injection:** Dumping raw 40,000-token web pages into an agent's context burns KV prefix caches and exposes the model to invisible `<span style="display:none">` or Unicode bidirectional (`CVE-2021-42574`) instruction overrides.

`searxng-citations-mcp` enforces **hop-by-hop DNS & IP validation on every redirect hop** (`citations_mcp.py`, pure Python 3.9+ stdlib, zero `pip` packages) and condenses verified public prose into compact `[CITE-N]` excerpts signed with 16-hex SHA-256 digests.

- **Architecture & Private Enclave Advisory:** [freeholdlabs.org](https://freeholdlabs.org) · [freeholdlabs.org/advisory](https://freeholdlabs.org/advisory)

---

## Security & Retrieval Guarantees

- **Hop-by-Hop Public Egress Firewall (`validate_public_egress_url` + `fetch_public_url_safely`):**
  - Blocks `file://`, `ftp://`, `gopher://`, `data:`, and embedded URL credentials (`user:pass@host`).
  - Blocks internal suffixes (`.local`, `.internal`, `.localhost`, `.lan`, `.home.arpa`, `.ts.net`).
  - Resolves every A and AAAA record on the initial request **and on every `301/302/303/307/308` redirect hop**, unwrapping IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`) and blocking:
    - Loopback (`127.0.0.0/8`, `::1`)
    - RFC 1918 & IPv6 Unique Local (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`)
    - Link-Local & Cloud Instance Metadata (`169.254.0.0/16`, `fe80::/10`)
    - Tailscale & Carrier-Grade NAT (`100.64.0.0/10`)
- **Hidden Prompt-Injection & Trojan-Source Scrubber:** Strips `display:none`, `visibility:hidden`, `opacity:0`, `font-size:0` elements, HTML comments, and bidirectional Unicode control characters before extraction.
- **Deterministic Token Budget (`<= 1,600` tokens default, `1,800` hard ceiling):** Keeps multi-turn agent KV caches lean while preserving exact source provenance (`[CITE-1] .. [CITE-6]`).
- **SEP-1865 Citations & SSRF Firewall HUD (`ui://searxng-citations/audit-hud.html`):** Live inline and Antigravity `aux_pane` view tracking verified citations, blocked SSRF hops, scrubbed hidden DOM nodes, and token footprint.

---

## Quick Start

### Antigravity / MCP Configuration

**`stdio` mode:**
```json
{
  "mcpServers": {
    "searxng-citations": {
      "command": "python3",
      "args": ["/path/to/searxng-citations-mcp/citations_mcp.py", "--searxng-url", "http://127.0.0.1:8888"]
    }
  }
}
```

**Streamable HTTP mode (`python3 citations_mcp.py --http 8795`):**
Antigravity's `~/.gemini/config/mcp_config.json` and `.agents/mcp_config.json` require **`"serverUrl"`** (not `"url"`):
```json
{
  "mcpServers": {
    "searxng-citations": {
      "serverUrl": "http://127.0.0.1:8795/mcp"
    }
  }
}
```

### Run Unit Tests
```bash
python3 -m unittest discover -s tests -v
```

---

## Licence & Provenance

MIT Licence · Copyright (c) 2026 FreeholdLabs.

*For independent third-party air-gap attestation, custom sovereign MCP connectors, or private enclave deployment: [freeholdlabs.org/advisory](https://freeholdlabs.org/advisory) · `advisory@freeholdlabs.org`.*
