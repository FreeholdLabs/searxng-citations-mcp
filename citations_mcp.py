#!/usr/bin/env python3
"""
searxng-citations-mcp — Local SearXNG retrieval & deterministic citation map-reduce MCP server
with hop-by-hop HTTP redirect SSRF blocking (RFC1918, loopback, 169.254.169.254 link-local,
Tailscale CGNAT 100.64.0.0/10, and IPv4-mapped IPv6), hidden-DOM prompt-injection scrubbing,
and an SEP-1865 Citation & SSRF Firewall HUD.

By FreeholdLabs (https://github.com/FreeholdLabs) | MIT Licence
Zero external dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import argparse
import hashlib
import html as html_lib
import http.server
import ipaddress
import json
import os
import re
import socket
import socketserver
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

SERVER_NAME = "searxng-citations-mcp"
SERVER_VERSION = "1.0.0"
HUD_URI = "ui://searxng-citations/audit-hud.html"
HUD_MIME = "text/html;profile=mcp-app"

TAILSCALE_CGNAT_V4 = ipaddress.ip_network("100.64.0.0/10")
INTERNAL_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home.arpa", ".ts.net")

BIDI_AND_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
DROP_BLOCK_TAGS_RE = re.compile(
    r"<(script|style|noscript|svg|iframe|template|nav|footer|header)\b[^>]*>.*?</\1>",
    re.IGNORECASE | re.DOTALL,
)
HIDDEN_STYLE_ELEM_RE = re.compile(
    r"<([a-zA-Z0-9]+)\b[^>]*(?:hidden\b|aria-hidden\s*=\s*['\"]true['\"]|"
    r"style\s*=\s*['\"][^'\"]*(?:display\s*:\s*none|visibility\s*:\s*hidden|"
    r"opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0(?:px|em|rem|%)?\b)[^'\"]*['\"])[^>]*>.*?</\1>",
    re.IGNORECASE | re.DOTALL,
)
PARA_BREAK_RE = re.compile(r"</?(?:p|div|li|article|section|h[1-6]|blockquote|tr|br)\b[^>]*>", re.IGNORECASE)
ANY_TAG_RE = re.compile(r"<[^>]+>")
TOKEN_WORD_RE = re.compile(r"[A-Za-z0-9_.-]{3,}")

STOPWORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
    "have", "has", "had", "not", "but", "you", "your", "can", "will", "into",
    "what", "when", "where", "which", "how", "why", "who", "all", "any", "its",
})

INLINE_HUD_META: dict[str, Any] = {
    "ui": {
        "resourceUri": HUD_URI,
        "visibility": ["model", "app"],
    },
    "ui/resourceUri": HUD_URI,
}

PANE_HUD_META: dict[str, Any] = {
    "ui": {
        "resourceUri": HUD_URI,
        "visibility": ["model", "app"],
    },
    "ui/resourceUri": HUD_URI,
    "com.google.antigravity/ui": {
        "entrypoints": [
            {"type": "aux_pane", "title": "Citations & SSRF HUD"},
            {"type": "global", "title": "Citations & SSRF HUD"},
        ]
    },
}

APP_ONLY_META: dict[str, Any] = {
    "ui": {
        "visibility": ["app"],
    }
}


def est_tokens(text: str) -> int:
    if not text:
        return 0
    return max(1, (len(text.encode("utf-8", errors="replace")) + 3) // 4)


# ---------------------------------------------------------------------------
# Hop-by-Hop Public Egress & SSRF Firewall
# ---------------------------------------------------------------------------

class SSRFBlockedError(ValueError):
    def __init__(self, code: str, message: str, url: str, resolved_ips: list[str] | None = None) -> None:
        super().__init__(f"[{code}] {message} ({url})")
        self.code = code
        self.reason = message
        self.url = url
        self.resolved_ips = resolved_ips or []


def default_dns_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    seen: list[str] = []
    for info in infos:
        addr = str(info[4][0]).split("%", 1)[0]
        if addr not in seen:
            seen.append(addr)
    return seen


def classify_ip_safety(ip_str: str) -> tuple[bool, str, str]:
    """Return (allowed, code, explanation) for a single IPv4 or IPv6 address."""
    raw = ip_str.split("%", 1)[0].strip()
    ip_obj = ipaddress.ip_address(raw)

    # Unwrap IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or ::ffff:169.254.169.254) and 6to4
    candidates = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            candidates.append(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None:
            candidates.append(ip_obj.sixtofour)

    for cand in candidates:
        if isinstance(cand, ipaddress.IPv4Address) and cand in TAILSCALE_CGNAT_V4:
            return False, "BLOCKED_SSRF_CGNAT_TAILSCALE", f"Tailscale / Carrier-Grade NAT range 100.64.0.0/10 blocked ({ip_str})"
        if cand.is_loopback:
            return False, "BLOCKED_SSRF_LOOPBACK", f"Loopback address blocked ({ip_str})"
        if cand.is_link_local:
            return False, "BLOCKED_SSRF_LINK_LOCAL_METADATA", f"Link-local / cloud metadata range blocked ({ip_str})"
        if cand.is_private:
            return False, "BLOCKED_SSRF_PRIVATE_LAN", f"RFC1918 / IPv6 ULA private network address blocked ({ip_str})"
        if cand.is_multicast or cand.is_unspecified or cand.is_reserved or not cand.is_global:
            return False, "BLOCKED_SSRF_NON_GLOBAL", f"Non-global reserved address blocked ({ip_str})"

    return True, "ALLOW_PUBLIC", f"Verified public global IP ({ip_str})"


def validate_public_egress_url(
    url: str,
    resolver: Callable[[str, int], list[str]] = default_dns_resolver,
) -> dict[str, Any]:
    """Validate URL syntax, host suffix, and every resolved A/AAAA record against SSRF targets."""
    parsed = urllib.parse.urlsplit((url or "").strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SSRFBlockedError("BLOCKED_SCHEME", f"Unsupported scheme '{scheme or 'empty'}'; only http/https allowed", url)

    if parsed.username or parsed.password:
        raise SSRFBlockedError("BLOCKED_EMBEDDED_CREDENTIALS", "Embedded URL userinfo credentials are prohibited", url)

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SSRFBlockedError("BLOCKED_EMPTY_HOST", "Missing hostname in URL", url)

    if host == "localhost" or host.endswith(INTERNAL_HOST_SUFFIXES):
        raise SSRFBlockedError("BLOCKED_INTERNAL_HOSTNAME", f"Internal hostname '{host}' is blocked", url)

    port = parsed.port or (443 if scheme == "https" else 80)

    # Literal IP check first before DNS lookup
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        ips = [host.split("%", 1)[0]]
    except ValueError:
        try:
            ips = resolver(host, port)
        except OSError as exc:
            raise SSRFBlockedError("BLOCKED_DNS_FAILURE", f"DNS resolution failed for '{host}': {exc}", url) from exc

    if not ips:
        raise SSRFBlockedError("BLOCKED_DNS_EMPTY", f"No A/AAAA records returned for '{host}'", url)

    for ip_str in ips:
        ok, code, reason = classify_ip_safety(ip_str)
        if not ok:
            raise SSRFBlockedError(code, reason, url, resolved_ips=ips)

    return {
        "allowed": True,
        "code": "ALLOW_PUBLIC",
        "url": url,
        "host": host,
        "port": port,
        "resolved_ips": ips,
    }


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _default_single_hop_fetcher(url: str, timeout_s: float, max_bytes: int) -> tuple[int, dict[str, str], bytes]:
    opener = urllib.request.build_opener(_NoRedirectHandler())
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "FreeholdLabs-SearXNGCitationsMCP/1.0",
            "Accept": "text/html,text/plain,application/xhtml+xml;q=0.9,*/*;q=0.5",
        },
    )
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            status = int(getattr(resp, "status", 200))
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(max_bytes)
            return status, hdrs, body
    except urllib.error.HTTPError as err:
        hdrs = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
        body = err.read(4096) if err.fp else b""
        return int(err.code), hdrs, body


def fetch_public_url_safely(
    url: str,
    max_redirects: int = 4,
    timeout_s: float = 8.0,
    max_bytes: int = 350_000,
    resolver: Callable[[str, int], list[str]] = default_dns_resolver,
    hop_fetcher: Callable[[str, float, int], tuple[int, dict[str, str], bytes]] = _default_single_hop_fetcher,
) -> dict[str, Any]:
    """Fetch a public URL while validating EVERY redirect hop against private/SSRF targets."""
    current = url
    hops: list[dict[str, Any]] = []

    for hop_idx in range(max_redirects + 1):
        check = validate_public_egress_url(current, resolver=resolver)
        status, headers, raw_body = hop_fetcher(current, timeout_s, max_bytes)
        hops.append({
            "hop": hop_idx,
            "url": current,
            "resolved_ips": check["resolved_ips"],
            "status": status,
        })

        if status in (301, 302, 303, 307, 308):
            loc = headers.get("location", "").strip()
            if not loc:
                raise SSRFBlockedError("BLOCKED_EMPTY_REDIRECT", f"HTTP {status} redirect missing Location header", current)
            if hop_idx >= max_redirects:
                raise SSRFBlockedError("BLOCKED_MAX_REDIRECTS", f"Exceeded {max_redirects} redirect hops", current)
            current = urllib.parse.urljoin(current, loc)
            continue

        text = raw_body.decode("utf-8", errors="replace")
        return {
            "final_url": current,
            "status": status,
            "hops": hops,
            "hop_count": len(hops) - 1,
            "content_type": headers.get("content-type", "text/html"),
            "text": text,
        }

    raise SSRFBlockedError("BLOCKED_MAX_REDIRECTS", f"Exceeded {max_redirects} redirect hops", current)


# ---------------------------------------------------------------------------
# Hidden Prompt-Injection Stripper & Deterministic Citation Map-Reduce
# ---------------------------------------------------------------------------

def extract_clean_passages(raw_html: str) -> tuple[str, list[str], int]:
    """
    Strip scripts, hidden CSS prompt-injection blocks, HTML comments, and Trojan-Source bidi chars.
    Returns (title, paragraphs, stripped_hazard_count).
    """
    src = raw_html or ""
    hazards = 0

    bidi_hits = len(BIDI_AND_ZERO_WIDTH_RE.findall(src))
    if bidi_hits:
        hazards += bidi_hits
        src = BIDI_AND_ZERO_WIDTH_RE.sub("", src)

    hidden_hits = len(HIDDEN_STYLE_ELEM_RE.findall(src))
    if hidden_hits:
        hazards += hidden_hits
        src = HIDDEN_STYLE_ELEM_RE.sub(" ", src)

    src = HTML_COMMENT_RE.sub(" ", src)

    title_m = re.search(r"<title\b[^>]*>(.*?)</title>", src, flags=re.IGNORECASE | re.DOTALL)
    title = html_lib.unescape(ANY_TAG_RE.sub("", title_m.group(1))).strip() if title_m else ""
    title = re.sub(r"\s+", " ", title)[:160]

    src = DROP_BLOCK_TAGS_RE.sub(" ", src)
    chunks = PARA_BREAK_RE.split(src)
    paragraphs: list[str] = []
    seen_hashes: set[str] = set()

    for ch in chunks:
        clean = html_lib.unescape(ANY_TAG_RE.sub(" ", ch))
        clean = re.sub(r"\s+", " ", clean).strip()
        if len(clean) < 48:
            continue
        digest = hashlib.sha256(clean.lower().encode("utf-8")).hexdigest()[:16]
        if digest in seen_hashes:
            continue
        seen_hashes.add(digest)
        paragraphs.append(clean)

    return title, paragraphs, hazards


def query_terms(query: str) -> list[str]:
    terms = [w.lower() for w in TOKEN_WORD_RE.findall(query or "")]
    return [t for t in terms if t not in STOPWORDS] or terms


def score_passage(passage: str, q_terms: list[str]) -> float:
    low = passage.lower()
    words = max(12, len(low.split()))
    hits = 0.0
    unique_hits = 0
    for term in set(q_terms):
        cnt = low.count(term)
        if cnt > 0:
            unique_hits += 1
            hits += min(cnt, 3) * 1.4
    numeric_bonus = 0.35 if re.search(r"\b\d+(?:\.\d+)?\s*(?:ms|gb|gib|mib|tok/s|%|x|ghz|mhz)\b", low) else 0.0
    return (unique_hits * 2.5 + hits + numeric_bonus) / (words ** 0.25)


def map_reduce_citations(
    query: str,
    documents: list[dict[str, Any]],
    max_tokens: int = 1600,
    max_citations: int = 6,
) -> dict[str, Any]:
    """Deterministically rank, deduplicate, cap to <= max_tokens, and SHA-256-sign `[CITE-N]` excerpts."""
    budget = max(200, min(int(max_tokens), 1800))
    q_terms = query_terms(query)
    candidates: list[dict[str, Any]] = []

    for doc in documents:
        title = doc.get("title") or doc.get("final_url") or "Untitled"
        url = doc.get("final_url") or doc.get("url") or ""
        for idx, para in enumerate(doc.get("passages") or []):
            excerpt = para[:460].rsplit(" ", 1)[0] + ("…" if len(para) > 460 else "")
            sc = score_passage(excerpt, q_terms) + max(0.0, 0.3 - idx * 0.03)
            sha16 = hashlib.sha256(excerpt.encode("utf-8")).hexdigest()[:16]
            candidates.append({
                "score": round(sc, 4),
                "title": title,
                "url": url,
                "excerpt": excerpt,
                "sha256_16": sha16,
                "hop_count": int(doc.get("hop_count", 0)),
            })

    candidates.sort(key=lambda c: (-c["score"], c["sha256_16"]))

    selected: list[dict[str, Any]] = []
    used_tokens = 48  # Header reserve
    seen_sha: set[str] = set()

    for cand in candidates:
        if len(selected) >= max_citations:
            break
        if cand["sha256_16"] in seen_sha:
            continue
        cite_id = f"CITE-{len(selected) + 1}"
        line = f"[{cite_id}] {cand['title']} ({cand['url']}) [sha256:{cand['sha256_16']}]\n  \"{cand['excerpt']}\""
        line_tok = est_tokens(line)
        if used_tokens + line_tok > budget and selected:
            break
        seen_sha.add(cand["sha256_16"])
        item = dict(cand)
        item["cite_id"] = cite_id
        item["tokens"] = line_tok
        selected.append(item)
        used_tokens += line_tok

    return {
        "query": query,
        "token_budget": budget,
        "estimated_tokens": used_tokens,
        "citations_count": len(selected),
        "citations": selected,
    }


# ---------------------------------------------------------------------------
# SEP-1865 Citation & SSRF Firewall HUD
# ---------------------------------------------------------------------------

AUDIT_HUD_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>SearXNG Citations &amp; SSRF Firewall HUD · FreeholdLabs</title>
<style>
  :root {
    --bg: #070a10;
    --panel: #0d131f;
    --border: #1e293b;
    --cyan: #38bdf8;
    --green: #22c55e;
    --red: #ef4444;
    --amber: #f59e0b;
    --text: #f8fafc;
    --muted: #94a3b8;
    --dim: #64748b;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--text);
    font-family: 'Geist', var(--font-sans, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif);
    padding: 14px; line-height: 1.45;
  }
  .mono { font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace; }
  .shell { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
  .top {
    display: flex; justify-content: space-between; align-items: center; gap: 10px;
    padding-bottom: 12px; border-bottom: 1px solid var(--border); flex-wrap: wrap;
  }
  .eyebrow { color: var(--cyan); font-size: 10.5px; font-weight: 700; letter-spacing: 0.12em; text-transform: uppercase; }
  .title { font-size: 16px; font-weight: 800; margin-top: 2px; }
  .pill {
    padding: 4px 10px; border-radius: 999px; font-size: 11.5px; font-weight: 700;
    background: rgba(34,197,94,0.14); color: var(--green); border: 1px solid rgba(34,197,94,0.38);
  }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 9px; margin-top: 12px; }
  @media (max-width: 680px) { .grid { grid-template-columns: repeat(2, 1fr); } }
  .card { background: #070b13; border: 1px solid var(--border); border-radius: 9px; padding: 9px 11px; }
  .k { font-size: 10px; color: var(--dim); font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; }
  .v { font-size: 16px; font-weight: 800; margin-top: 3px; }
  .section { margin-top: 12px; border-top: 1px solid var(--border); padding-top: 10px; }
  .cite {
    background: #070b13; border: 1px solid var(--border); border-radius: 8px;
    padding: 9px 11px; margin-bottom: 7px; font-size: 12px;
  }
  .blocked {
    background: rgba(239,68,68,0.08); border: 1px solid rgba(239,68,68,0.35); border-radius: 8px;
    padding: 8px 10px; margin-bottom: 6px; font-size: 11.5px; color: #fecaca;
  }
</style>
</head>
<body>
<div class="shell">
  <div class="top">
    <div>
      <div class="eyebrow">FreeholdLabs · Hop-by-Hop SSRF Firewall &amp; Citation Map-Reduce</div>
      <div class="title">SearXNG Verified Citations HUD</div>
    </div>
    <span class="pill mono" id="guardPill">SSRF FIREWALL ACTIVE</span>
  </div>

  <div class="grid">
    <div class="card"><div class="k">Verified Citations</div><div class="v mono" id="mCites" style="color:var(--cyan);">0</div></div>
    <div class="card"><div class="k">SSRF Hops Blocked</div><div class="v mono" id="mBlocked" style="color:var(--red);">0</div></div>
    <div class="card"><div class="k">Hidden DOM Scrubbed</div><div class="v mono" id="mScrub" style="color:var(--amber);">0</div></div>
    <div class="card"><div class="k">Context Footprint</div><div class="v mono" id="mTok" style="color:var(--green);">0 / 1,600 tok</div></div>
  </div>

  <div class="section" id="blockedBox"></div>
  <div class="section" id="citesBox">
    <div class="mono" style="font-size:11.5px;color:var(--dim);">Standing by for SearXNG citation query…</div>
  </div>
</div>

<script>
(function() {
  let rpcId = 1;
  const pending = new Map();

  function post(msg) {
    if (window.parent && window.parent !== window) window.parent.postMessage(msg, "*");
  }

  function sendRequest(method, params) {
    const id = rpcId++;
    return new Promise((resolve, reject) => {
      pending.set(id, {resolve, reject});
      post({jsonrpc: "2.0", id, method, params: params || {}});
      setTimeout(() => {
        if (pending.has(id)) { pending.delete(id); reject(new Error("RPC timeout")); }
      }, 4000);
    });
  }

  function notifySize() {
    const h = Math.ceil(document.documentElement.scrollHeight || document.body.scrollHeight || 260);
    const w = Math.ceil(document.documentElement.scrollWidth || 640);
    post({jsonrpc: "2.0", method: "ui/notifications/size-changed", params: {width: w, height: h}});
  }

  function esc(s) {
    return String(s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  function render(sc) {
    if (!sc) return;
    const ledger = sc.ledger || {};
    document.getElementById("mCites").textContent = String(ledger.total_citations || (sc.citations || []).length || 0);
    document.getElementById("mBlocked").textContent = String(ledger.ssrf_blocks || (sc.blocked_targets || []).length || 0);
    document.getElementById("mScrub").textContent = String(ledger.hidden_dom_scrubbed || 0);
    const est = sc.estimated_tokens || ledger.last_tokens || 0;
    const cap = sc.token_budget || 1600;
    document.getElementById("mTok").textContent = `${est} / ${cap} tok`;

    const blocked = sc.blocked_targets || ledger.recent_blocks || [];
    const bBox = document.getElementById("blockedBox");
    if (blocked.length) {
      bBox.innerHTML = blocked.slice(-4).map(b =>
        `<div class="blocked mono"><strong>[${esc(b.code)}]</strong> ${esc(b.url)} — ${esc(b.reason)}</div>`
      ).join("");
    } else {
      bBox.innerHTML = "";
    }

    const cites = sc.citations || ledger.recent_citations || [];
    const cBox = document.getElementById("citesBox");
    if (cites.length) {
      cBox.innerHTML = cites.map(c =>
        `<div class="cite">` +
        `<div class="mono" style="color:var(--cyan);font-size:11px;font-weight:700;">[${esc(c.cite_id)}] sha256:${esc(c.sha256_16)} · ${esc(c.url)}</div>` +
        `<div style="font-weight:700;margin:3px 0;">${esc(c.title)}</div>` +
        `<div style="color:var(--muted);">"${esc(c.excerpt)}"</div>` +
        `</div>`
      ).join("");
    }
    notifySize();
  }

  window.addEventListener("message", (ev) => {
    const msg = ev.data;
    if (!msg || msg.jsonrpc !== "2.0") return;
    if (msg.id !== undefined && (msg.result !== undefined || msg.error !== undefined)) {
      const p = pending.get(msg.id);
      if (p) {
        pending.delete(msg.id);
        if (msg.error) p.reject(msg.error);
        else p.resolve(msg.result);
      }
      return;
    }
    if (msg.method === "ping") {
      post({jsonrpc: "2.0", id: msg.id, result: {}});
      return;
    }
    if (msg.method === "ui/notifications/tool-result" && msg.params && msg.params.structuredContent) {
      render(msg.params.structuredContent);
    }
  });

  if (typeof ResizeObserver !== "undefined") {
    new ResizeObserver(() => notifySize()).observe(document.body);
  }

  sendRequest("ui/initialize", {
    protocolVersion: "2026-01-26",
    appInfo: {name: "SearXNG Citations HUD", version: "1.0.0"},
    appCapabilities: {}
  }).then(() => {
    post({jsonrpc: "2.0", method: "ui/notifications/initialized", params: {}});
    notifySize();
  }).catch(() => notifySize());
})();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# SearXNG Citations MCP Server
# ---------------------------------------------------------------------------

def _default_searxng_query(searxng_url: str, query: str, limit: int, timeout_s: float = 8.0) -> list[dict[str, str]]:
    base = searxng_url.rstrip("/")
    params = urllib.parse.urlencode({"q": query, "format": "json"})
    req = urllib.request.Request(
        f"{base}/search?{params}",
        headers={"User-Agent": "FreeholdLabs-SearXNGCitationsMCP/1.0", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        payload = json.loads(resp.read(500_000).decode("utf-8", errors="replace"))
    out: list[dict[str, str]] = []
    for item in (payload.get("results") or [])[:limit]:
        out.append({
            "url": str(item.get("url") or ""),
            "title": str(item.get("title") or ""),
            "content": str(item.get("content") or ""),
        })
    return out


class SearXNGCitationsMCPServer:
    def __init__(
        self,
        searxng_url: str = "http://127.0.0.1:8888",
        resolver: Callable[[str, int], list[str]] = default_dns_resolver,
        hop_fetcher: Callable[[str, float, int], tuple[int, dict[str, str], bytes]] = _default_single_hop_fetcher,
        searxng_fetcher: Callable[[str, str, int], list[dict[str, str]]] | None = None,
    ) -> None:
        self.searxng_url = searxng_url
        self.resolver = resolver
        self.hop_fetcher = hop_fetcher
        self.searxng_fetcher = searxng_fetcher or (lambda u, q, lim: _default_searxng_query(u, q, lim))
        self._lock = threading.Lock()
        self.ssrf_blocks = 0
        self.total_citations = 0
        self.hidden_dom_scrubbed = 0
        self.last_tokens = 0
        self.recent_blocks: list[dict[str, str]] = []
        self.recent_citations: list[dict[str, Any]] = []

    def _ledger_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "searxng_url": self.searxng_url,
                "ssrf_blocks": self.ssrf_blocks,
                "total_citations": self.total_citations,
                "hidden_dom_scrubbed": self.hidden_dom_scrubbed,
                "last_tokens": self.last_tokens,
                "recent_blocks": list(self.recent_blocks[-6:]),
                "recent_citations": list(self.recent_citations[-6:]),
            }

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "search_and_cite",
                "title": "Search Local SearXNG & Extract SSRF-Verified Citations",
                "description": (
                    "Query a local SearXNG JSON endpoint, fetch top public result pages through a hop-by-hop HTTP redirect "
                    "SSRF blocker (blocking RFC1918, loopback, 169.254.169.254 link-local, and Tailscale 100.64.0.0/10 CGNAT), "
                    "scrub hidden CSS/bidi prompt injections, and emit SHA-256-signed `[CITE-N]` passages capped at <= 1,600 tokens."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "Search query to execute against local SearXNG."},
                        "max_results": {"type": "integer", "default": 4, "description": "Top public pages to inspect (1-8)."},
                        "max_tokens": {"type": "integer", "default": 1600, "description": "Hard token budget cap (max 1800)."},
                    },
                    "required": ["query"],
                },
                "_meta": INLINE_HUD_META,
            },
            {
                "name": "fetch_verified_passage",
                "title": "Fetch & Sanitise One Public URL with Hop-by-Hop SSRF Guard",
                "description": (
                    "Fetch a single public http/https URL while checking every redirect hop against private, loopback, "
                    "cloud-metadata, and Tailscale CGNAT IPs, then extract clean SHA-256-signed citations."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": {"type": "string", "description": "Public http/https URL to fetch."},
                        "focus_query": {"type": "string", "default": "", "description": "Optional topic keywords for passage ranking."},
                        "max_tokens": {"type": "integer", "default": 1200},
                    },
                    "required": ["url"],
                },
                "_meta": INLINE_HUD_META,
            },
            {
                "name": "audit_url_ssrf_safety",
                "title": "Audit URL & DNS Resolution Against SSRF Firewall",
                "description": "Dry-run inspect a candidate URL's scheme, hostname suffix, and resolved A/AAAA IPs without fetching it.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": {"type": "string", "description": "Candidate URL to inspect."},
                    },
                    "required": ["url"],
                },
                "_meta": INLINE_HUD_META,
            },
            {
                "name": "open_citation_hud",
                "title": "Citations & SSRF HUD",
                "description": "Open the SEP-1865 SearXNG Verified Citations & SSRF Firewall HUD.",
                "inputSchema": {"type": "object", "properties": {}},
                "_meta": PANE_HUD_META,
            },
            {
                "name": "refresh_citation_ledger",
                "title": "Refresh Citation Ledger",
                "description": "App-only ledger snapshot helper.",
                "inputSchema": {"type": "object", "properties": {}},
                "_meta": APP_ONLY_META,
            },
        ]

    def handle_rpc(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        method = msg.get("method", "")
        msg_id = msg.get("id")
        params = msg.get("params") or {}

        if msg_id is None and method.startswith("notifications/"):
            return None

        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"listChanged": False},
                        "extensions": {
                            "io.modelcontextprotocol/ui": {
                                "mimeTypes": [HUD_MIME],
                            }
                        },
                    },
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            }

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": self.list_tools()}}

        if method == "resources/list":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "resources": [
                        {
                            "uri": HUD_URI,
                            "name": "SearXNG Citations & SSRF Firewall HUD",
                            "description": "SEP-1865 citation digest ledger and hop-by-hop SSRF block monitor.",
                            "mimeType": HUD_MIME,
                            "_meta": {"ui": {"prefersBorder": False}},
                        }
                    ]
                },
            }

        if method == "resources/read":
            uri = params.get("uri")
            if uri != HUD_URI:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32602, "message": f"Unknown resource URI: {uri}"},
                }
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "contents": [
                        {
                            "uri": HUD_URI,
                            "mimeType": HUD_MIME,
                            "text": AUDIT_HUD_HTML,
                            "_meta": {"ui": {"prefersBorder": False}},
                        }
                    ]
                },
            }

        if method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments") or {}

            if name in ("open_citation_hud", "refresh_citation_ledger"):
                snap = self._ledger_snapshot()
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": (
                                    f"Citations & SSRF HUD: {snap['total_citations']} verified citations, "
                                    f"{snap['ssrf_blocks']} SSRF attempts blocked."
                                ),
                            }
                        ],
                        "structuredContent": {"tool": name, "ledger": snap},
                    },
                }

            if name == "audit_url_ssrf_safety":
                target = str(args.get("url") or "")
                try:
                    verdict = validate_public_egress_url(target, resolver=self.resolver)
                    txt = f"SSRF Audit [ALLOW_PUBLIC]: {target} -> {', '.join(verdict['resolved_ips'])}"
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "content": [{"type": "text", "text": txt}],
                            "structuredContent": {"tool": name, "verdict": verdict, "ledger": self._ledger_snapshot()},
                        },
                    }
                except SSRFBlockedError as exc:
                    block_rec = {"code": exc.code, "url": exc.url, "reason": exc.reason}
                    with self._lock:
                        self.ssrf_blocks += 1
                        self.recent_blocks.append(block_rec)
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "content": [{"type": "text", "text": f"SSRF Audit [{exc.code}]: {exc.reason} ({exc.url})"}],
                            "structuredContent": {
                                "tool": name,
                                "verdict": {"allowed": False, **block_rec},
                                "blocked_targets": [block_rec],
                                "ledger": self._ledger_snapshot(),
                            },
                        },
                    }

            if name == "fetch_verified_passage":
                target = str(args.get("url") or "")
                focus = str(args.get("focus_query") or target)
                max_tok = int(args.get("max_tokens", 1200))
                try:
                    fetched = fetch_public_url_safely(target, resolver=self.resolver, hop_fetcher=self.hop_fetcher)
                except SSRFBlockedError as exc:
                    block_rec = {"code": exc.code, "url": exc.url, "reason": exc.reason}
                    with self._lock:
                        self.ssrf_blocks += 1
                        self.recent_blocks.append(block_rec)
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "content": [{"type": "text", "text": f"Blocked by SSRF Firewall [{exc.code}]: {exc.reason}"}],
                            "isError": True,
                            "structuredContent": {"tool": name, "blocked_targets": [block_rec], "ledger": self._ledger_snapshot()},
                        },
                    }

                title, passages, hazards = extract_clean_passages(fetched["text"])
                reduced = map_reduce_citations(
                    focus,
                    [{"title": title or fetched["final_url"], "final_url": fetched["final_url"], "passages": passages, "hop_count": fetched["hop_count"]}],
                    max_tokens=max_tok,
                )
                with self._lock:
                    self.total_citations += reduced["citations_count"]
                    self.hidden_dom_scrubbed += hazards
                    self.last_tokens = reduced["estimated_tokens"]
                    self.recent_citations = reduced["citations"]

                lines = [f"Verified Passage Fetch ({fetched['final_url']}) · {reduced['citations_count']} citations · {reduced['estimated_tokens']} tok:"]
                for c in reduced["citations"]:
                    lines.append(f"[{c['cite_id']}] {c['title']} ({c['url']}) [sha256:{c['sha256_16']}]\n  \"{c['excerpt']}\"")
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": "\n".join(lines)}],
                        "structuredContent": {
                            "tool": name,
                            **reduced,
                            "hops": fetched["hops"],
                            "ledger": self._ledger_snapshot(),
                        },
                    },
                }

            if name == "search_and_cite":
                query = str(args.get("query") or "").strip()
                max_results = max(1, min(int(args.get("max_results", 4)), 8))
                max_tok = int(args.get("max_tokens", 1600))
                t0 = time.perf_counter()

                try:
                    hits = self.searxng_fetcher(self.searxng_url, query, max_results)
                except Exception as exc:
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "content": [{"type": "text", "text": f"Local SearXNG query failed ({self.searxng_url}): {exc}"}],
                            "isError": True,
                            "structuredContent": {"tool": name, "ledger": self._ledger_snapshot()},
                        },
                    }

                docs: list[dict[str, Any]] = []
                blocked_targets: list[dict[str, str]] = []
                scrubbed_total = 0

                for hit in hits:
                    u = hit.get("url", "").strip()
                    if not u:
                        continue
                    try:
                        fetched = fetch_public_url_safely(u, resolver=self.resolver, hop_fetcher=self.hop_fetcher)
                        title, passages, hazards = extract_clean_passages(fetched["text"])
                        scrubbed_total += hazards
                        if not passages and hit.get("content"):
                            _, snippet_p, sn_h = extract_clean_passages(f"<p>{hit['content']}</p>")
                            passages = snippet_p
                            scrubbed_total += sn_h
                        docs.append({
                            "title": title or hit.get("title") or fetched["final_url"],
                            "final_url": fetched["final_url"],
                            "passages": passages,
                            "hop_count": fetched["hop_count"],
                        })
                    except SSRFBlockedError as exc:
                        rec = {"code": exc.code, "url": exc.url, "reason": exc.reason}
                        blocked_targets.append(rec)
                    except Exception:
                        continue

                reduced = map_reduce_citations(query, docs, max_tokens=max_tok)
                with self._lock:
                    self.ssrf_blocks += len(blocked_targets)
                    self.recent_blocks.extend(blocked_targets)
                    self.total_citations += reduced["citations_count"]
                    self.hidden_dom_scrubbed += scrubbed_total
                    self.last_tokens = reduced["estimated_tokens"]
                    self.recent_citations = reduced["citations"]

                lines = [
                    f"SearXNG Verified Brief for '{query}' · {reduced['citations_count']} citations ({reduced['estimated_tokens']}/{reduced['token_budget']} tok) · "
                    f"{len(blocked_targets)} SSRF redirect/target(s) blocked · {round((time.perf_counter() - t0)*1000, 1)} ms"
                ]
                for b in blocked_targets:
                    lines.append(f"- [SSRF BLOCKED: {b['code']}] {b['url']} ({b['reason']})")
                for c in reduced["citations"]:
                    lines.append(f"\n[{c['cite_id']}] {c['title']} ({c['url']}) [sha256:{c['sha256_16']}]\n  \"{c['excerpt']}\"")

                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": "\n".join(lines)}],
                        "structuredContent": {
                            "tool": name,
                            **reduced,
                            "blocked_targets": blocked_targets,
                            "ledger": self._ledger_snapshot(),
                        },
                    },
                }

            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Unknown tool: {name}"},
            }

        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_http_handler(mcp_server: SearXNGCitationsMCPServer):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/health":
                raw = json.dumps({"status": "ok", "server": SERVER_NAME, "version": SERVER_VERSION}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if self.path.startswith("/ui"):
                raw = AUDIT_HUD_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_error(405, "Use POST /mcp or GET /ui")

        def do_POST(self) -> None:
            if not self.path.startswith("/mcp"):
                self.send_error(404, "Endpoint is /mcp")
                return
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            if isinstance(body, list):
                responses = [r for m in body if (r := mcp_server.handle_rpc(m)) is not None]
                if not responses:
                    self.send_response(202)
                    self.end_headers()
                    return
                raw = json.dumps(responses, ensure_ascii=False).encode("utf-8")
            else:
                resp = mcp_server.handle_rpc(body)
                if resp is None:
                    self.send_response(202)
                    self.end_headers()
                    return
                raw = json.dumps(resp, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    return Handler


def run_stdio(mcp_server: SearXNGCitationsMCPServer) -> int:
    for line in sys.stdin:
        s = line.strip()
        if not s:
            continue
        try:
            msg = json.loads(s)
        except json.JSONDecodeError:
            continue
        resp = mcp_server.handle_rpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="searxng-citations-mcp — SSRF-hardened local SearXNG citation map-reduce MCP server.")
    ap.add_argument("--searxng-url", default=os.environ.get("SEARXNG_URL", "http://127.0.0.1:8888"), help="Local SearXNG base URL")
    ap.add_argument("--http", type=int, default=None, help="Serve Streamable HTTP on 127.0.0.1:<port>/mcp (+ /ui)")
    ap.add_argument("--host", default="127.0.0.1", help="Bind host for --http mode")
    args = ap.parse_args()

    srv = SearXNGCitationsMCPServer(searxng_url=args.searxng_url)
    if args.http is not None:
        httpd = ThreadedHTTPServer((args.host, args.http), make_http_handler(srv))
        sys.stderr.write(f"{SERVER_NAME} v{SERVER_VERSION} listening on http://{args.host}:{args.http}/mcp (SearXNG: {args.searxng_url})\n")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            httpd.server_close()
        return 0

    return run_stdio(srv)


if __name__ == "__main__":
    raise SystemExit(main())
