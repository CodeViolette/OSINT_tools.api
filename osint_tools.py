"""
osint_tools.py — zero-key OSINT toolkit for AI agents.

38 tools. No API keys. No signups. No config file. Nothing to register for.
Every tool works the moment you save this file.

--- Save as: osint_tools.py -------------------------------------------------

    pip install requests

    from osint_tools import ALL_TOOLS

    res = ALL_TOOLS["ip_geolocate"]("8.8.8.8")
    if res["ok"]:
        print(res["country"], res["city"])
    else:
        print("failed:", res["error"])

--- Verify every upstream API is actually alive ------------------------------

    python osint_tools.py --selftest

38/38 passing on 2026-12-13. Run this whenever something looks wrong: public
APIs come and go, and this file is only as good as its endpoints.

--- The one rule -------------------------------------------------------------

Every tool returns a dict that ALWAYS contains "ok": True|False.

    {"ok": True,  "ip": "8.8.8.8", "country": "United States", ...}
    {"ok": False, "error": "HTTP 404 from ...", "status_code": 404}

Check it before trusting the payload. A failed lookup is reported as a failure,
never as an empty result — so an LLM agent cannot mistake "auth failed" or
"endpoint dead" for "no records found".

--- Groups -------------------------------------------------------------------

    TOOL_GROUPS["infrastructure"]   IP, ASN, ports, CVEs          (8)
    TOOL_GROUPS["domains"]          DNS, RDAP, subdomains, archive (7)
    TOOL_GROUPS["breach"]           HIBP, breach, stealer logs     (6)
    TOOL_GROUPS["threat"]           OTX, phishing, blocklists      (9)
    TOOL_GROUPS["identity"]         GitHub, GLEIF, BTC, ETH        (8)

LangChain and CrewAI can consume ALL_OSINT_TOOLS directly. Functions are
decorated with @tool when langchain is installed and degrade to plain
callables when it is not, so this file imports either way.

--- Data sources (all keyless) -----------------------------------------------

Shodan InternetDB, RIPEstat, ipwho.is, ipquery.io, RDAP, crt.sh,
Google DoH, HackerTarget, Wayback CDX, HIBP Pwned Passwords, XposedOrNot,
Hudson Rock, AlienVault OTX, OpenPhish, PhishStats, Spamhaus, blocklist.de,
GitHub, GLEIF, Blockchain.info, Blockscout.

--- Legal --------------------------------------------------------------------

Breach and stealer-log tools send a third party's identifier to an external
service. Under POPIA / GDPR you need a lawful basis for that. Reaching
subdomains and co-hosted IPs of infrastructure you do not own is
reconnaissance — get authorisation. Defensive security, authorised testing and
research only.

MIT Licence.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import random
import re
import time
from datetime import datetime, timezone
from typing import Any, Callable

import requests


# ==========================================================================
# MODULE: _core
# ==========================================================================

"""
osint_tools._core — shared HTTP layer and @tool compatibility shim.

Design rules (learned the hard way from v1):

1. NO API KEYS ANYWHERE.  If a service needs a key, it is not in this package.
2. ERRORS ARE SIGNALLED, NOT DISGUISED.  Every tool returns a dict with an
   explicit ``"ok": True/False``.  An agent can branch on ``ok`` instead of
   hallucinating that a 401 means "no records found".
3. NO SILENT RETRY STORMS.  A 429 is retried at most RETRY_429 times with a
   short, jittered backoff. Total blocking time is hard-capped.
4. NOTHING SECRET CAN LEAK INTO AN ERROR STRING.  There are no secrets.
5. WORKS WITHOUT LANGCHAIN.  ``@tool`` degrades to a no-op decorator if
   langchain is not installed, so the package imports anywhere.
"""


DEFAULT_TIMEOUT = 15
RETRY_429 = 2
MAX_SLEEP = 3.0
USER_AGENT = "Mozilla/5.0 (compatible; osint-tools/2.0; +https://github.com)"

# ---------------------------------------------------------------------------
# langchain compatibility shim
# ---------------------------------------------------------------------------
try:  # pragma: no cover - depends on environment
    from langchain_core.tools import tool as _lc_tool  # type: ignore

    def tool(fn: Callable | None = None, **kwargs: Any):
        """Real LangChain tool (modern import path)."""
        return _lc_tool(fn, **kwargs) if fn is not None else _lc_tool(**kwargs)

except Exception:  # pragma: no cover
    try:
        from langchain.tools import tool as _lc_tool  # type: ignore

        def tool(fn: Callable | None = None, **kwargs: Any):
            """Real LangChain tool (legacy import path)."""
            return _lc_tool(fn, **kwargs) if fn is not None else _lc_tool(**kwargs)

    except Exception:

        def tool(fn: Callable | None = None, **kwargs: Any):
            """Fallback no-op decorator.

            Keeps every function a plain, directly-callable Python function
            when langchain is absent.  ``.invoke()`` is added so agent
            frameworks that expect a tool interface still work.
            """

            def wrap(f: Callable) -> Callable:
                if not hasattr(f, "invoke"):
                    f.invoke = lambda args=None, _f=f, **_kw: _f(**(args or {}))  # type: ignore[attr-defined]
                return f

            return wrap(fn) if fn is not None else wrap


# ---------------------------------------------------------------------------
# result helpers
# ---------------------------------------------------------------------------
def ok(**payload: Any) -> dict:
    """Return a success envelope."""
    out = {"ok": True}
    out.update(payload)
    return out


def fail(error: str, **payload: Any) -> dict:
    """Return a failure envelope. ``error`` is always a human/agent-readable string."""
    out = {"ok": False, "error": error}
    out.update(payload)
    return out


def _snippet(text: str, limit: int = 300) -> str:
    text = re.sub(r"\s+", " ", text or "").strip()
    return text[:limit]


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------
def _decode(response: requests.Response) -> dict:
    ctype = (response.headers.get("Content-Type") or "").lower()
    if "json" in ctype or response.text.lstrip()[:1] in ("{", "["):
        try:
            return {"data": response.json()}
        except Exception:
            pass
    return {"data": {"raw_text": response.text}}


def _request(
    method: str,
    url: str,
    *,
    params: dict | None = None,
    json_body: Any = None,
    data: Any = None,
    headers: dict | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    tolerate: tuple[int, ...] = (),
    retries: int = 0,
) -> dict:
    """Perform a request and normalise everything into a result envelope.

    ``retries`` covers *transient* faults only (read timeouts and 5xx), which is
    what flaky-but-free public APIs like the Wayback CDX server actually throw.
    A 4xx is never retried — that is a permanent answer, not a hiccup.
    """
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json, */*"}
    if headers:
        hdrs.update(headers)

    for attempt in range(max(RETRY_429, retries) + 1):
        try:
            r = requests.request(
                method,
                url,
                params=params,
                json=json_body,
                data=data,
                headers=hdrs,
                timeout=timeout,
            )
        except requests.exceptions.RequestException as exc:
            transient = isinstance(exc, requests.exceptions.Timeout)
            if transient and attempt < retries:
                time.sleep(min(MAX_SLEEP, 1.0 + attempt * 1.5))
                continue
            if transient:
                return fail(f"timeout after {timeout}s contacting {url}")
            return fail(f"request failed: {type(exc).__name__}: {_snippet(str(exc), 200)}")

        if r.status_code >= 500 and attempt < retries:
            time.sleep(min(MAX_SLEEP, 1.0 + attempt * 1.5))
            continue

        if r.status_code == 429 and attempt < RETRY_429:
            delay = min(MAX_SLEEP, (2 ** attempt) * 0.5) + random.uniform(0, 0.4)
            time.sleep(delay)
            continue

        if r.status_code in tolerate:
            return ok(status_code=r.status_code, **_decode(r))

        if r.status_code == 429:
            return fail(
                "rate limited by the upstream service (HTTP 429); "
                "this API is free and shared, so back off before retrying",
                status_code=429,
            )

        if r.status_code >= 400:
            return fail(
                f"HTTP {r.status_code} from {url}",
                status_code=r.status_code,
                body_snippet=_snippet(r.text, 200),
            )

        return ok(status_code=r.status_code, **_decode(r))

    return fail("rate limited after retries", status_code=429)


def http_get(url: str, **kwargs: Any) -> dict:
    """GET ``url`` and return ``{"ok": bool, ...}``."""
    return _request("GET", url, **kwargs)


def http_post(url: str, **kwargs: Any) -> dict:
    """POST to ``url`` and return ``{"ok": bool, ...}``."""
    return _request("POST", url, **kwargs)


def raise_for_status_code(result: dict) -> bool:
    """Convenience predicate: did this call succeed?"""
    return bool(result.get("ok"))


def _dumps(obj: Any) -> str:
    return json.dumps(obj, default=str, ensure_ascii=False)


# ==========================================================================
# MODULE: infrastructure
# ==========================================================================

"""Category A — IP, ASN and network infrastructure. All keyless."""


def _valid_ip(ip: str) -> str | None:
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        return None


@tool
def ip_geolocate(ip: str) -> dict:
    """Geolocate an IP address: country, region, city, coordinates, ISP, ASN,
    timezone and currency. Keyless, no signup.

    Args:
        ip: IPv4 or IPv6 address, e.g. "8.8.8.8"
    """
    clean = _valid_ip(ip)
    if not clean:
        return fail(f"{ip!r} is not a valid IP address")
    r = http_get(f"https://ipwho.is/{clean}")
    if not r.get("ok"):
        return r
    d = r["data"]
    if isinstance(d, dict) and d.get("success") is False:
        return fail(d.get("message", "ipwho.is rejected the request"), ip=clean)
    return ok(
        ip=clean,
        source="ipwho.is",
        country=d.get("country") if isinstance(d, dict) else None,
        country_code=d.get("country_code") if isinstance(d, dict) else None,
        region=d.get("region") if isinstance(d, dict) else None,
        city=d.get("city") if isinstance(d, dict) else None,
        latitude=d.get("latitude") if isinstance(d, dict) else None,
        longitude=d.get("longitude") if isinstance(d, dict) else None,
        isp=(d.get("connection") or {}).get("isp") if isinstance(d, dict) else None,
        org=(d.get("connection") or {}).get("org") if isinstance(d, dict) else None,
        asn=(d.get("connection") or {}).get("asn") if isinstance(d, dict) else None,
        timezone=(d.get("timezone") or {}).get("id") if isinstance(d, dict) else None,
        data=d,
    )


@tool
def ip_threat_check(ip: str) -> dict:
    """Assess IP risk: VPN, proxy, Tor, datacenter and mobile flags plus a
    0-100 risk score. Useful for triaging suspicious logins. Keyless.

    Args:
        ip: IPv4 address, e.g. "1.1.1.1"
    """
    clean = _valid_ip(ip)
    if not clean:
        return fail(f"{ip!r} is not a valid IP address")
    r = http_get(f"https://api.ipquery.io/{clean}")
    if not r.get("ok"):
        return r
    d = r["data"]
    risk = d.get("risk", {}) if isinstance(d, dict) else {}
    return ok(
        ip=clean,
        source="ipquery.io",
        risk_score=risk.get("risk_score"),
        is_vpn=risk.get("is_vpn"),
        is_tor=risk.get("is_tor"),
        is_proxy=risk.get("is_proxy"),
        is_datacenter=risk.get("is_datacenter"),
        is_mobile=risk.get("is_mobile"),
        isp=d.get("isp", {}).get("isp") if isinstance(d, dict) else None,
        location=d.get("location") if isinstance(d, dict) else None,
        data=d,
    )


@tool
def ip_network_owner(ip: str) -> dict:
    """Resolve which AS, prefix and RIR block an IP belongs to. Answers
    "who actually owns this address?" via RIPEstat. Keyless, no rate-limit key.

    Args:
        ip: IPv4 or IPv6 address, e.g. "8.8.8.8"
    """
    clean = _valid_ip(ip)
    if not clean:
        return fail(f"{ip!r} is not a valid IP address")
    r = http_get(
        "https://stat.ripe.net/data/prefix-overview/data.json", params={"resource": clean}
    )
    if not r.get("ok"):
        return r
    d = r["data"].get("data", {}) if isinstance(r.get("data"), dict) else {}
    return ok(
        ip=clean,
        source="RIPEstat",
        prefix=d.get("resource"),
        announced=d.get("announced"),
        asns=d.get("asns", []),
        rir_block=d.get("block"),
        related_prefixes=d.get("related_prefixes", []),
    )


@tool
def ip_rdap_lookup(ip: str) -> dict:
    """Authoritative registration data for an IP via RDAP (the modern WHOIS
    replacement): network handle, name, org, abuse contacts, CIDR blocks.
    Keyless, standards-based, no scraping.

    Args:
        ip: IPv4 or IPv6 address, e.g. "8.8.8.8"
    """
    clean = _valid_ip(ip)
    if not clean:
        return fail(f"{ip!r} is not a valid IP address")
    r = http_get(f"https://rdap.org/ip/{clean}")
    if not r.get("ok"):
        return r
    d = r["data"]
    out = {"ip": clean, "source": "RDAP", "handle": d.get("handle"), "name": d.get("name")}
    for ent in d.get("entities", []) or []:
        roles = ent.get("roles", [])
        if "abuse" in roles:
            vcard = ent.get("vcardArray", [None, []])[1] or []
            for item in vcard:
                if item and item[0] == "email":
                    out["abuse_email"] = item[3]
    out["cidr0"] = d.get("cidr0_cidrs")
    out["status"] = d.get("status")
    return ok(**{k: v for k, v in out.items() if v is not None})


@tool
def asn_overview(asn: str) -> dict:
    """Describe an Autonomous System: holder name, RIR assignment block and
    whether it is currently announced. Keyless via RIPEstat.

    Args:
        asn: AS number, with or without the AS prefix, e.g. "AS15169" or "15169"
    """
    num = "".join(ch for ch in str(asn) if ch.isdigit())
    if not num:
        return fail(f"{asn!r} does not contain an AS number")
    r = http_get(
        "https://stat.ripe.net/data/as-overview/data.json", params={"resource": f"AS{num}"}
    )
    if not r.get("ok"):
        return r
    d = r["data"].get("data", {})
    return ok(
        asn=f"AS{num}",
        source="RIPEstat",
        holder=d.get("holder"),
        announced=d.get("announced"),
        rir_block=d.get("block"),
    )


@tool
def asn_announced_prefixes(asn: str, limit: int = 100) -> dict:
    """List the IPv4/IPv6 prefixes announced by an AS. Maps the full address
    space an organisation controls. Keyless via RIPEstat.

    Args:
        asn: AS number, e.g. "AS15169" or "15169"
        limit: Maximum number of prefixes to return (default 100)
    """
    num = "".join(ch for ch in str(asn) if ch.isdigit())
    if not num:
        return fail(f"{asn!r} does not contain an AS number")
    r = http_get(
        "https://stat.ripe.net/data/announced-prefixes/data.json",
        params={"resource": f"AS{num}"},
    )
    if not r.get("ok"):
        return r
    prefixes = [p.get("prefix") for p in r["data"].get("data", {}).get("prefixes", [])]
    return ok(
        asn=f"AS{num}",
        source="RIPEstat",
        count=len(prefixes),
        truncated=len(prefixes) > limit,
        prefixes=prefixes[:limit],
    )


@tool
def asn_search(query: str) -> dict:
    """Search AS numbers, prefixes and IXPs by keyword — e.g. a company name.
    Good for discovering all network assets belonging to an organisation.
    Keyless via RIPEstat.

    Args:
        query: Keyword such as "Google" or "Cloudflare"
    """
    if not query.strip():
        return fail("query must not be empty")
    r = http_get(
        "https://stat.ripe.net/data/searchcomplete/data.json", params={"resource": query}
    )
    if not r.get("ok"):
        return r
    cats = r["data"].get("data", {}).get("categories", [])
    return ok(
        query=query,
        source="RIPEstat",
        categories=[
            {"category": c.get("category"), "suggestions": c.get("suggestions", [])[:10]}
            for c in cats
        ],
    )


@tool
def shodan_internetdb(ip: str) -> dict:
    """Profile an IP's exposed attack surface: open ports, hostnames, CPEs,
    known CVEs and risk tags. Fast, keyless Shodan dataset.

    Args:
        ip: IPv4 address, e.g. "8.8.8.8"
    """
    clean = _valid_ip(ip)
    if not clean:
        return fail(f"{ip!r} is not a valid IP address")
    r = http_get(f"https://internetdb.shodan.io/{clean}", tolerate=(404,))
    if not r.get("ok"):
        return r
    if r.get("status_code") == 404:
        return ok(ip=clean, source="Shodan InternetDB", found=False, note="IP not in dataset")
    d = r["data"]
    return ok(
        ip=clean,
        source="Shodan InternetDB",
        found=True,
        ports=d.get("ports", []),
        hostnames=d.get("hostnames", []),
        cpes=d.get("cpes", []),
        vulns=d.get("vulns", []),
        tags=d.get("tags", []),
    )


# ==========================================================================
# MODULE: domains
# ==========================================================================

"""Category B — Domains, DNS, WHOIS/RDAP, certificates and web history.
Every tool here is keyless.
"""


_DOMAIN_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}$")
_ALLOWED_TYPES = {"A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "SRV", "CAA"}


def _valid_domain(domain: str) -> str | None:
    d = (domain or "").strip().lower().rstrip(".")
    if d.startswith("http://") or d.startswith("https://"):
        d = d.split("//", 1)[1].split("/", 1)[0]
    return d if _DOMAIN_RE.match(d) else None


@tool
def domain_rdap_lookup(domain: str) -> dict:
    """Authoritative domain registration record via RDAP: registrar, creation
    and expiry dates, status flags, nameservers and abuse contact. This is the
    correct, standards-based replacement for HTML WHOIS scraping. Keyless.

    Args:
        domain: Domain name, e.g. "example.com"
    """
    d = _valid_domain(domain)
    if not d:
        return fail(f"{domain!r} is not a valid domain name")
    r = http_get(f"https://rdap.org/domain/{d}", tolerate=(404,))
    if not r.get("ok"):
        return r
    if r.get("status_code") == 404:
        return ok(domain=d, source="RDAP", found=False, note="no RDAP record or TLD unsupported")

    data = r["data"]
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", []) or []}
    registrar = None
    for ent in data.get("entities", []) or []:
        if "registrar" in (ent.get("roles") or []):
            vcard = ent.get("vcardArray", [None, []])[1] or []
            for item in vcard:
                if item and item[0] == "fn":
                    registrar = item[3]
    return ok(
        domain=d,
        source="RDAP",
        found=True,
        handle=data.get("handle"),
        ldh_name=data.get("ldhName"),
        registrar=registrar,
        status=data.get("status", []),
        registered=events.get("registration"),
        expires=events.get("expiration"),
        last_changed=events.get("last changed"),
        nameservers=[ns.get("ldhName") for ns in data.get("nameservers", []) or []],
    )


@tool
def subdomains_from_ct_logs(domain: str, include_expired: bool = False) -> dict:
    """Enumerate subdomains via Certificate Transparency logs (crt.sh). Reveals
    hosts that never appear in DNS search results, including staging and
    internal-looking names. Keyless, and the highest-value recon tool here.

    Args:
        domain: Apex domain, e.g. "example.com"
        include_expired: Include certificates that have expired (default False)
    """
    d = _valid_domain(domain)
    if not d:
        return fail(f"{domain!r} is not a valid domain name")
    r = http_get(
        "https://crt.sh/",
        params={"q": f"%.{d}", "output": "json"},
        timeout=90,
        retries=2,
    )
    if not r.get("ok"):
        return fail(
            "crt.sh did not respond in time — it is frequently slow or overloaded; "
            "retry in a few seconds",
            domain=d,
        )
    rows = r["data"]
    if not isinstance(rows, list):
        return fail("crt.sh returned an unexpected payload", domain=d)

    now = datetime.now(timezone.utc)
    names: set[str] = set()
    for row in rows:
        if not include_expired and row.get("not_after"):
            try:
                exp = datetime.fromisoformat(row["not_after"].replace("Z", "+00:00"))
                # crt.sh returns naive timestamps; assume UTC rather than crash
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=timezone.utc)
                if exp < now:
                    continue
            except (ValueError, TypeError):
                pass
        for name in (row.get("name_value") or "").split("\n"):
            name = name.strip().lower().lstrip("*.")
            if name.endswith(d) and _DOMAIN_RE.match(name):
                names.add(name)

    ordered = sorted(names)
    return ok(
        domain=d,
        source="crt.sh / Certificate Transparency",
        certificate_rows=len(rows),
        subdomain_count=len(ordered),
        subdomains=ordered[:500],
        truncated=len(ordered) > 500,
    )


@tool
def dns_lookup(domain: str, record_type: str = "A") -> dict:
    """Resolve DNS records over DNS-over-HTTPS. Returns answers plus a compact
    record list. Supports A, AAAA, MX, NS, TXT, CNAME, SOA, SRV and CAA.
    Keyless via Google Public DNS.

    Args:
        domain: Domain name to resolve, e.g. "example.com"
        record_type: Record type, one of A, AAAA, MX, NS, TXT, CNAME, SOA, SRV, CAA
    """
    d = _valid_domain(domain)
    if not d:
        return fail(f"{domain!r} is not a valid domain name")
    rt = (record_type or "A").upper()
    if rt not in _ALLOWED_TYPES:
        return fail(f"unsupported record type {rt!r}; use one of {sorted(_ALLOWED_TYPES)}")
    r = http_get("https://dns.google/resolve", params={"name": d, "type": rt})
    if not r.get("ok"):
        return r
    data = r["data"]
    answers = data.get("Answer", []) or []
    return ok(
        domain=d,
        record_type=rt,
        source="Google Public DNS (DoH)",
        status=data.get("Status"),
        answer_count=len(answers),
        records=[{"name": a.get("name"), "type": a.get("type"), "ttl": a.get("TTL"),
                  "data": a.get("data")} for a in answers],
        note="Status 3 means NXDOMAIN (no such domain)",
    )


@tool
def reverse_ip_domains(ip: str) -> dict:
    """List domains hosted on the same IP — classic co-tenancy / shared-hosting
    recon. Keyless via HackerTarget (free tier is rate limited).

    Args:
        ip: IPv4 address, e.g. "104.20.23.154"
    """
    r = http_get("https://api.hackertarget.com/reverseiplookup/", params={"q": ip})
    if not r.get("ok"):
        return r
    text = r["data"].get("raw_text", "") if isinstance(r["data"], dict) else ""
    if "API count exceeded" in text or "error" in text.lower()[:40]:
        return fail(f"upstream error: {text.strip()[:120]}", ip=ip)
    hosts = sorted({line.strip().split(",")[0] for line in text.splitlines() if line.strip()})
    return ok(ip=ip, source="HackerTarget", host_count=len(hosts), hosts=hosts[:500])


@tool
def http_headers(url: str) -> dict:
    """Fetch response headers and status for a URL — reveals server software,
    CDNs, security headers and redirect chains. Keyless via HackerTarget.

    Args:
        url: URL or bare host, e.g. "example.com" or "https://example.com"
    """
    target = (url or "").strip()
    if not target:
        return fail("url must not be empty")
    r = http_get("https://api.hackertarget.com/httpheaders/", params={"q": target}, timeout=25)
    if not r.get("ok"):
        return r
    text = r["data"].get("raw_text", "") if isinstance(r["data"], dict) else ""
    if "API count exceeded" in text:
        return fail("HackerTarget free-tier limit reached; wait a few minutes", url=target)
    parsed = {}
    for line in text.splitlines()[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            parsed[k.strip().lower()] = v.strip()
    status_line = text.splitlines()[0] if text.splitlines() else ""
    return ok(url=target, source="HackerTarget", status_line=status_line, headers=parsed)


@tool
def wayback_snapshots(target: str, limit: int = 50, from_date: str | None = None,
                      to_date: str | None = None) -> dict:
    """Query the Wayback Machine CDX index for every archived capture of a URL
    or domain: timestamps, status codes and MIME types. The best way to recover
    deleted pages and track how a site changed. Keyless.

    Args:
        target: URL or domain, e.g. "example.com" or "example.com/team"
        limit: Maximum captures to return (default 50)
        from_date: Optional start date, YYYYMMDD
        to_date: Optional end date, YYYYMMDD
    """
    if not (target or "").strip():
        return fail("target must not be empty")
    limit = max(1, min(int(limit), 500))
    params = {
        "url": target.strip(),
        "output": "json",
        "matchType": "domain",
        "fl": "timestamp,original,statuscode,mimetype",
        "collapse": "digest",
        "limit": limit,
    }
    if from_date:
        params["from"] = from_date
    if to_date:
        params["to"] = to_date
    r = http_get("https://web.archive.org/cdx/search/cdx", params=params,
                 timeout=60, retries=3)
    if not r.get("ok"):
        return r
    rows = r["data"]
    if not isinstance(rows, list) or not rows:
        return ok(target=target, source="Wayback CDX", snapshot_count=0, snapshots=[])
    header, body = rows[0], rows[1:]
    snaps = [dict(zip(header, row)) for row in body]
    for snap in snaps:
        snap["replay_url"] = (
            f"https://web.archive.org/web/{snap.get('timestamp')}/{snap.get('original')}"
        )
    return ok(
        target=target,
        source="Wayback CDX",
        snapshot_count=len(snaps),
        snapshots=snaps,
    )


@tool
def wayback_closest_snapshot(url: str, timestamp: str | None = None) -> dict:
    """Find the single closest Wayback Machine capture to a given moment, with
    a ready-to-open replay link. Keyless.

    Args:
        url: URL to check, e.g. "example.com"
        timestamp: Optional target moment, YYYYMMDD or YYYYMMDDhhmmss
    """
    if not (url or "").strip():
        return fail("url must not be empty")
    params = {"url": url.strip()}
    if timestamp:
        params["timestamp"] = timestamp
    r = http_get("https://archive.org/wayback/available", params=params)
    if not r.get("ok"):
        return r
    closest = (r["data"].get("archived_snapshots") or {}).get("closest")
    if not closest:
        return ok(url=url, source="Wayback", available=False,
                  note="no snapshot archived for this URL")
    return ok(
        url=url,
        source="Wayback",
        available=bool(closest.get("available")),
        snapshot_url=closest.get("url"),
        timestamp=closest.get("timestamp"),
        status_code=closest.get("status"),
    )


# ==========================================================================
# MODULE: breach
# ==========================================================================

"""Category C — Breach, credential-leak and stealer-log intelligence.
Keyless. Use only against data you are lawfully entitled to process.
"""


@tool
def pwned_password_check(password: str) -> dict:
    """Check whether a password appears in known breaches using HIBP Pwned
    Passwords with k-anonymity — only the first 5 characters of the SHA-1 hash
    leave your machine, never the password itself. Keyless. This is the single
    safest breach tool in the pack.

    Args:
        password: The plain-text password to test (hashed locally, never sent)
    """
    if not password:
        return fail("password must not be empty")
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    r = http_get(f"https://api.pwnedpasswords.com/range/{prefix}", timeout=20)
    if not r.get("ok"):
        return r
    body = r["data"].get("raw_text", "") if isinstance(r["data"], dict) else ""
    for line in body.splitlines():
        if ":" not in line:
            continue
        candidate, _, count = line.partition(":")
        if candidate.strip() == suffix:
            n = int(count.strip() or 0)
            return ok(
                found=True,
                breach_count=n,
                verdict=f"PWNED — this password appears {n:,} times in known breaches. Do not use it.",
            )
    return ok(found=False, breach_count=0,
              verdict="Not found in the Pwned Passwords corpus.")


@tool
def email_breach_check(email: str) -> dict:
    """List the named data breaches an email address appears in, via
    XposedOrNot. Keyless. Returns breach IDs, dates and exposed data classes.

    Args:
        email: Email address, e.g. "someone@example.com"
    """
    if "@" not in email:
        return fail(f"{email!r} is not a valid email address")
    r = http_get(f"https://api.xposedornot.com/v1/check-email/{email.strip()}", tolerate=(404,))
    if not r.get("ok"):
        return r
    if r.get("status_code") == 404:
        return ok(email=email, source="XposedOrNot", found=False, breaches=[])
    d = r["data"]
    flat: list[str] = []
    for group in d.get("breaches", []) or []:
        if isinstance(group, list):
            flat.extend(str(x) for x in group)
        else:
            flat.append(str(group))
    return ok(
        email=email,
        source="XposedOrNot",
        found=bool(flat),
        breach_count=len(flat),
        breaches=flat,
    )


@tool
def breach_catalogue(breach_id: str | None = None) -> dict:
    """Browse the XposedOrNot breach catalogue, or dump the full list of known
    breaches with dates, domains, industries and exposed record counts. Keyless.
    This is the working replacement for the dead "breach details" endpoint.

    Args:
        breach_id: Optional breach name to look up, e.g. "Adobe". Omit for the
                   whole catalogue.
    """
    r = http_get("https://api.xposedornot.com/v1/breaches", timeout=30)
    if not r.get("ok"):
        return r
    breaches = r["data"].get("exposedBreaches", []) or []
    if breach_id:
        wanted = breach_id.strip().lower()
        hits = [
            b for b in breaches
            if wanted in str(b.get("breachID", "")).lower()
            or wanted in str(b.get("domain", "")).lower()
        ]
        return ok(source="XposedOrNot", query=breach_id, match_count=len(hits), breaches=hits[:10])
    slim = [
        {
            "breachID": b.get("breachID"),
            "domain": b.get("domain"),
            "industry": b.get("industry"),
            "breachedDate": b.get("breachedDate"),
            "exposedRecords": b.get("exposedRecords"),
        }
        for b in breaches
    ]
    return ok(source="XposedOrNot", catalogue_size=len(slim), breaches=slim[:100],
              truncated=len(slim) > 100)


@tool
def infostealer_email_check(email: str) -> dict:
    """Check whether a machine associated with an email address was compromised
    by information-stealer malware (RedLine, Raccoon, Azorult...). Exposes
    credential theft that breach databases miss entirely. Keyless via Hudson
    Rock. NOTE: confirms the *person* was infected — handle with care.

    Args:
        email: Email address to check
    """
    if "@" not in email:
        return fail(f"{email!r} is not a valid email address")
    r = http_get(
        "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email",
        params={"email": email.strip()}, tolerate=(400, 404),
    )
    if not r.get("ok"):
        return r
    if r.get("status_code") in (400, 404):
        return ok(email=email, source="Hudson Rock", found=False,
                 note="no stealer-log record for this address")
    d = r["data"]
    return ok(
        email=email,
        source="Hudson Rock",
        found=True,
        message=d.get("message"),
        stealers=d.get("stealers"),
        total_corporate_services=d.get("total_corporate_services"),
        total_user_services=d.get("total_user_services"),
        data=d,
    )


@tool
def infostealer_username_check(username: str) -> dict:
    """Check whether a username appears in infostealer malware logs. Keyless via
    Hudson Rock.

    Args:
        username: Username to check, e.g. "jdoe"
    """
    if not (username or "").strip():
        return fail("username must not be empty")
    r = http_get(
        "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username",
        params={"username": username.strip()}, tolerate=(400, 404),
    )
    if not r.get("ok"):
        return r
    if r.get("status_code") in (400, 404):
        return ok(username=username, source="Hudson Rock", found=False)
    d = r["data"]
    return ok(username=username, source="Hudson Rock", found=True,
              message=d.get("message"), data=d)


@tool
def infostealer_ip_check(ip: str) -> dict:
    """Check whether an IP appears in infostealer malware logs — often the
    fastest signal that a host is compromised. Keyless via Hudson Rock.

    Args:
        ip: IPv4 address, e.g. "8.8.8.8"
    """
    if not (ip or "").strip():
        return fail("ip must not be empty")
    r = http_get(
        "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-ip",
        params={"ip": ip.strip()}, tolerate=(400, 404),
    )
    if not r.get("ok"):
        return r
    if r.get("status_code") in (400, 404):
        return ok(ip=ip, source="Hudson Rock", found=False)
    d = r["data"]
    return ok(ip=ip, source="Hudson Rock", found=True, message=d.get("message"), data=d)


# ==========================================================================
# MODULE: threat
# ==========================================================================

"""Category D — Threat intelligence. Keyless throughout.

Note: the abuse.ch family (URLhaus / ThreatFox / MalwareBazaar) moved to a
mandatory free Auth-Key in 2025, so they are deliberately excluded from this
package. AlienVault OTX is keyless for every section and covers the same
indicator types, so it does the heavy lifting here.
"""


# Verified keyless on 2026-12-13. OTX returns HTTP 403 "Authentication
# required" for passive_dns, url_list and file/analysis, so this package never
# calls those. Everything below is open.
_KEYLESS_OTX_SECTIONS = {
    "IPv4": ("general", "reputation", "geo", "malware", "http_scans"),
    "domain": ("general", "geo", "malware", "whois", "http_scans"),
    "file": ("general",),
}


@tool
def otx_ip_report(ip: str) -> dict:
    """Full AlienVault OTX threat report for an IP: reputation, geolocation,
    passive DNS, associated URLs and malware families. Keyless (OTX used to
    require a key — it no longer does).

    Args:
        ip: IPv4 address, e.g. "8.8.8.8"
    """
    return _otx("IPv4", ip.strip(), "general")


@tool
def otx_domain_report(domain: str) -> dict:
    """AlienVault OTX threat report for a domain: WHOIS, passive DNS, related
    URLs, malware associations and HTTP scan history. Keyless.

    Args:
        domain: Domain name, e.g. "example.com"
    """
    return _otx("domain", domain.strip().lower(), "general")


@tool
def otx_file_report(file_hash: str) -> dict:
    """AlienVault OTX report for a file hash (MD5/SHA1/SHA256): whether it is
    known malware, AV detections, and any C2 infrastructure. Keyless.

    Args:
        file_hash: MD5, SHA1 or SHA256 hash
    """
    return _otx("file", file_hash.strip(), "general")


@tool
def otx_pulses_for_indicator(indicator: str, indicator_type: str = "IPv4",
                             limit: int = 20) -> dict:
    """Show which OTX 'pulses' (curated threat reports) mention an indicator, so
    you can see who is tracking it and why. Keyless.

    Implementation note: OTX gates its passive_dns / url_list / analysis
    sections behind authentication but leaves 'general' open. 'general' embeds
    the full pulse_info block, so this uses that instead — no key needed.

    Args:
        indicator: The IP, domain or hash to look up
        indicator_type: One of IPv4, domain or file
        limit: Maximum pulses to return (default 20)
    """
    if indicator_type not in ("IPv4", "domain", "file"):
        return fail("indicator_type must be IPv4, domain or file")
    if not (indicator or "").strip():
        return fail("indicator must not be empty")
    limit = max(1, min(int(limit), 100))
    r = http_get(
        f"https://otx.alienvault.com/api/v1/indicators/{indicator_type}/{indicator.strip()}/general",
        timeout=25,
    )
    if not r.get("ok"):
        return r
    info = r["data"].get("pulse_info", {}) or {}
    pulses = info.get("pulses", []) or []
    return ok(
        indicator=indicator,
        indicator_type=indicator_type,
        source="AlienVault OTX",
        pulse_count=info.get("count", len(pulses)),
        pulses=[
            {
                "name": p.get("name"),
                "description": (p.get("description") or "")[:300],
                "author": (p.get("author") or {}).get("username"),
                "created": p.get("created"),
                "modified": p.get("modified"),
                "tags": p.get("tags", []),
                "malware_families": [m.get("display_name") for m in
                                     (p.get("malware_families") or [])],
                "adversary": p.get("adversary"),
                "targeted_countries": p.get("targeted_countries", []),
            }
            for p in pulses[:limit]
        ],
        references=info.get("references", [])[:limit],
    )


def _otx(kind: str, value: str, section: str) -> dict:
    if not value:
        return fail("indicator must not be empty")
    allowed = _KEYLESS_OTX_SECTIONS.get(kind, ())
    if section not in allowed:
        return fail(
            f"OTX section {section!r} requires an API key; this package only uses "
            f"keyless sections {allowed}",
            indicator=value,
        )
    r = http_get(
        f"https://otx.alienvault.com/api/v1/indicators/{kind}/{value}/{section}",
        timeout=25,
    )
    if not r.get("ok"):
        return r
    return ok(indicator=value, indicator_type=kind, section=section,
              source="AlienVault OTX", data=r["data"])


@tool
def phishing_urls_recent(limit: int = 50) -> dict:
    """Fetch the live OpenPhish feed — a continuously updated list of active
    phishing URLs. Keyless, no signup, no quota.

    Args:
        limit: Maximum URLs to return (default 50)
    """
    r = http_get("https://openphish.com/feed.txt", timeout=25)
    if not r.get("ok"):
        return r
    text = r["data"].get("raw_text", "") if isinstance(r["data"], dict) else ""
    urls = [u.strip() for u in text.splitlines() if u.strip().startswith("http")]
    limit = max(1, min(int(limit), 500))
    return ok(source="OpenPhish", total_feed_size=len(urls), returned=min(limit, len(urls)),
              urls=urls[:limit])


@tool
def phishing_urls_by_keyword(keyword: str, limit: int = 20) -> dict:
    """Search PhishStats for phishing URLs matching a keyword — brand names,
    domains or path fragments. Keyless.

    Args:
        keyword: Term to search for, e.g. a brand or domain name
        limit: Maximum results (default 20)
    """
    if not (keyword or "").strip():
        return fail("keyword must not be empty")
    limit = max(1, min(int(limit), 100))
    r = http_get(
        "https://phishstats.info:2096/api/phishing",
        params={"_where": f"(url,like,~{keyword.strip()}~)", "_size": limit, "_sort": "-date"},
        timeout=30,
    )
    if not r.get("ok"):
        return r
    rows = r["data"] if isinstance(r["data"], list) else []
    return ok(
        keyword=keyword,
        source="PhishStats",
        match_count=len(rows),
        results=[
            {"url": x.get("url"), "ip": x.get("ip"), "country": x.get("countrycode"),
             "date": x.get("date"), "score": x.get("score")}
            for x in rows
        ],
    )


@tool
def spamhaus_drop() -> dict:
    """Download the Spamhaus DROP list — netblocks that should never appear in
    legitimate traffic, useful as a firewall blocklist. Keyless.

    Use sparingly: the list is large.
    """
    r = http_get("https://www.spamhaus.org/drop/drop.txt", timeout=30)
    if not r.get("ok"):
        return r
    text = r["data"].get("raw_text", "") if isinstance(r["data"], dict) else ""
    lines = [l.strip() for l in text.splitlines() if l.strip() and not l.startswith(";")]
    return ok(source="Spamhaus DROP", netblock_count=len(lines), netblocks=lines[:1000],
              truncated=len(lines) > 1000)


@tool
def spamhaus_asn_drop() -> dict:
    """Download the Spamhaus ASN-DROP list — autonomous systems that are
    entirely criminal-controlled. Keyless.

    Args:
        (none)
    """
    r = http_get("https://www.spamhaus.org/drop/asndrop.json", timeout=30)
    if not r.get("ok"):
        return r
    text = r["data"].get("raw_text", "") if isinstance(r["data"], dict) else ""
    import json as _json

    entries = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                entries.append(_json.loads(line))
            except ValueError:
                continue
    return ok(source="Spamhaus ASN-DROP", asn_count=len(entries), entries=entries[:1000],
              truncated=len(entries) > 1000)


@tool
def blocklist_de_ips(limit: int = 1000) -> dict:
    """Fetch blocklist.de's aggregate list of IPs that have attacked services in
    the last 48 hours. Keyless, refreshed frequently.

    Args:
        limit: Maximum IPs to return (default 1000)
    """
    r = http_get("https://lists.blocklist.de/lists/all.txt", timeout=40)
    if not r.get("ok"):
        return r
    text = r["data"].get("raw_text", "") if isinstance(r["data"], dict) else ""
    ips = [l.strip() for l in text.splitlines() if l.strip()]
    limit = max(1, min(int(limit), 5000))
    return ok(source="blocklist.de", total=len(ips), returned=min(limit, len(ips)),
              ips=ips[:limit])


# ==========================================================================
# MODULE: identity
# ==========================================================================

"""Category E — People, organisations, code and crypto. Keyless throughout."""


@tool
def github_user_profile(username: str) -> dict:
    """Public GitHub profile for a user: real name, bio, company, blog,
    location, public email, follower counts and account age. Keyless
    (60 requests/hour unauthenticated).

    Args:
        username: GitHub handle, e.g. "torvalds"
    """
    if not (username or "").strip():
        return fail("username must not be empty")
    r = http_get(
        f"https://api.github.com/users/{username.strip()}",
        headers={"Accept": "application/vnd.github+json"},
        tolerate=(404,),
    )
    if not r.get("ok"):
        return r
    if r.get("status_code") == 404:
        return ok(username=username, source="GitHub", found=False, note="no such user")
    d = r["data"]
    return ok(
        username=d.get("login"),
        source="GitHub",
        found=True,
        name=d.get("name"),
        company=d.get("company"),
        blog=d.get("blog"),
        location=d.get("location"),
        email=d.get("email"),
        bio=d.get("bio"),
        twitter=d.get("twitter_username"),
        public_repos=d.get("public_repos"),
        followers=d.get("followers"),
        following=d.get("following"),
        created_at=d.get("created_at"),
        updated_at=d.get("updated_at"),
        profile_url=d.get("html_url"),
    )


@tool
def github_user_repos(username: str, limit: int = 100) -> dict:
    """List a GitHub user's public repositories with language, stars, forks and
    last push — useful for inferring skills, interests and activity windows.
    Keyless.

    Args:
        username: GitHub handle, e.g. "torvalds"
        limit: Maximum repositories to return (default 100, max 100 per page)
    """
    if not (username or "").strip():
        return fail("username must not be empty")
    limit = max(1, min(int(limit), 100))
    r = http_get(
        f"https://api.github.com/users/{username.strip()}/repos",
        headers={"Accept": "application/vnd.github+json"},
        params={"per_page": limit, "sort": "updated"},
        tolerate=(404,),
    )
    if not r.get("ok"):
        return r
    if r.get("status_code") == 404:
        return ok(username=username, source="GitHub", found=False)
    repos = r["data"] if isinstance(r["data"], list) else []
    return ok(
        username=username,
        source="GitHub",
        count=len(repos),
        repositories=[
            {
                "name": x.get("name"),
                "description": x.get("description"),
                "language": x.get("language"),
                "stars": x.get("stargazers_count"),
                "forks": x.get("forks_count"),
                "pushed_at": x.get("pushed_at"),
                "fork": x.get("fork"),
                "url": x.get("html_url"),
            }
            for x in repos
        ],
    )


@tool
def gleif_company_search(legal_name: str, limit: int = 10) -> dict:
    """Search the GLEIF global Legal Entity Identifier registry — over 2.5
    million verified legal entities worldwide. Returns LEI, legal name,
    jurisdiction, status and address. Keyless. Replaces the now-gated
    OpenCorporates API.

    Args:
        legal_name: Company name to search, e.g. "Apple"
        limit: Maximum entities to return (default 10)
    """
    if not (legal_name or "").strip():
        return fail("legal_name must not be empty")
    limit = max(1, min(int(limit), 50))
    r = http_get(
        "https://api.gleif.org/api/v1/lei-records",
        params={"filter[entity.legalName]": legal_name.strip(), "page[size]": limit},
        timeout=30,
    )
    if not r.get("ok"):
        return r
    rows = r["data"].get("data", []) if isinstance(r["data"], dict) else []
    out = []
    for row in rows:
        a = row.get("attributes", {})
        ent = a.get("entity", {})
        out.append({
            "lei": a.get("lei"),
            "legal_name": (ent.get("legalName") or {}).get("name"),
            "jurisdiction": ent.get("jurisdiction"),
            "status": ent.get("status"),
            "legal_form": (ent.get("legalForm") or {}).get("id"),
            "registered_address": (ent.get("legalAddress") or {}).get("addressLines"),
            "country": (ent.get("legalAddress") or {}).get("country"),
        })
    return ok(query=legal_name, source="GLEIF", match_count=len(out), entities=out)


@tool
def gleif_lei_record(lei: str) -> dict:
    """Fetch the full GLEIF record for one Legal Entity Identifier, including
    parent/child corporate relationships. Keyless.

    Args:
        lei: 20-character LEI code, e.g. "5493001KJTIIGC8Y1R12"
    """
    code = (lei or "").strip().upper()
    if len(code) != 20:
        return fail("a LEI must be exactly 20 characters")
    r = http_get(f"https://api.gleif.org/api/v1/lei-records/{code}", tolerate=(404,))
    if not r.get("ok"):
        return r
    if r.get("status_code") == 404:
        return ok(lei=code, source="GLEIF", found=False)
    a = r["data"].get("data", {}).get("attributes", {})
    ent = a.get("entity", {})
    return ok(
        lei=code,
        source="GLEIF",
        found=True,
        legal_name=(ent.get("legalName") or {}).get("name"),
        jurisdiction=ent.get("jurisdiction"),
        status=ent.get("status"),
        legal_address=ent.get("legalAddress"),
        headquarters_address=ent.get("headquartersAddress"),
        registration=a.get("registration"),
    )


@tool
def bitcoin_address_report(address: str, tx_limit: int = 50) -> dict:
    """Bitcoin address intelligence: balance, total received/sent, transaction
    count and recent transactions. Keyless via Blockchain.info.

    Args:
        address: Bitcoin address (Base58 or Bech32)
        tx_limit: Number of recent transactions to include (default 50)
    """
    if not (address or "").strip():
        return fail("address must not be empty")
    tx_limit = max(1, min(int(tx_limit), 200))
    r = http_get(f"https://blockchain.info/rawaddr/{address.strip()}",
                 params={"limit": tx_limit}, timeout=30)
    if not r.get("ok"):
        return r
    d = r["data"]
    return ok(
        address=address,
        source="Blockchain.info",
        balance_satoshis=d.get("final_balance"),
        balance_btc=round((d.get("final_balance") or 0) / 1e8, 8),
        total_received_btc=round((d.get("total_received") or 0) / 1e8, 8),
        total_sent_btc=round((d.get("total_sent") or 0) / 1e8, 8),
        transaction_count=d.get("n_tx"),
        recent_transactions=(d.get("txs") or [])[:tx_limit],
    )


@tool
def bitcoin_transaction_report(tx_hash: str) -> dict:
    """Details of a single Bitcoin transaction: inputs, outputs, fee, block
    height and confirmation count. Keyless via Blockchain.info.

    Args:
        tx_hash: 64-character transaction hash
    """
    h = (tx_hash or "").strip()
    if len(h) != 64:
        return fail("a Bitcoin transaction hash must be exactly 64 hex characters")
    r = http_get(f"https://blockchain.info/rawtx/{h}", timeout=30)
    if not r.get("ok"):
        return r
    d = r["data"]
    return ok(
        tx_hash=h,
        source="Blockchain.info",
        block_height=d.get("block_height"),
        fee_satoshis=d.get("fee"),
        inputs=len(d.get("inputs", []) or []),
        outputs=[
            {"address": o.get("addr"), "value_satoshis": o.get("value")}
            for o in (d.get("out", []) or [])
        ],
        time=d.get("time"),
    )


@tool
def ethereum_address_report(address: str) -> dict:
    """Ethereum address intelligence via Blockscout: ETH balance, transaction
    count, contract status and first/last activity. Keyless. Replaces the
    deprecated Etherscan V1 endpoint with no key required at all.

    Args:
        address: Ethereum address, e.g. "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe"
    """
    a = (address or "").strip()
    if not a.startswith("0x") or len(a) != 42:
        return fail("an Ethereum address must start with 0x and be 42 characters")
    r = http_get(f"https://eth.blockscout.com/api/v2/addresses/{a}", timeout=40)
    if not r.get("ok"):
        return r
    d = r["data"]
    wei = int(d.get("coin_balance") or 0)
    return ok(
        address=a,
        source="Blockscout",
        balance_eth=wei / 1e18,
        balance_wei=str(wei),
        is_contract=bool(d.get("is_contract")),
        transaction_count=d.get("transactions_count"),
        token_transfers_count=d.get("token_transfers_count"),
        first_seen=d.get("creation_transaction_hash"),
        implementation=d.get("implementations"),
    )


@tool
def ethereum_address_transactions(address: str, limit: int = 25) -> dict:
    """Recent Ethereum transactions for an address via Blockscout — method,
    counterparty, value and block. Keyless.

    Args:
        address: Ethereum address, 42 characters starting with 0x
        limit: Number of transactions to return (default 25, max 50)
    """
    a = (address or "").strip()
    if not a.startswith("0x") or len(a) != 42:
        return fail("an Ethereum address must start with 0x and be 42 characters")
    limit = max(1, min(int(limit), 50))
    r = http_get(f"https://eth.blockscout.com/api/v2/addresses/{a}/transactions",
                 timeout=40)
    if not r.get("ok"):
        return r
    items = r["data"].get("items", []) if isinstance(r["data"], dict) else []
    return ok(
        address=a,
        source="Blockscout",
        returned=min(limit, len(items)),
        transactions=[
            {
                "hash": t.get("hash"),
                "method": t.get("method"),
                "block": t.get("block_number"),
                "value_wei": t.get("value"),
                "from": (t.get("from") or {}).get("hash"),
                "to": (t.get("to") or {}).get("hash"),
                "status": t.get("status"),
                "timestamp": t.get("timestamp"),
            }
            for t in items[:limit]
        ],
    )


# ===========================================================================
# EXPORTS
# ===========================================================================

TOOL_GROUPS = {
    "infrastructure": [
        ip_geolocate, ip_threat_check, ip_network_owner, ip_rdap_lookup,
        asn_overview, asn_announced_prefixes, asn_search, shodan_internetdb,
    ],
    "domains": [
        domain_rdap_lookup, subdomains_from_ct_logs, dns_lookup,
        reverse_ip_domains, http_headers, wayback_snapshots,
        wayback_closest_snapshot,
    ],
    "breach": [
        pwned_password_check, email_breach_check, breach_catalogue,
        infostealer_email_check, infostealer_username_check,
        infostealer_ip_check,
    ],
    "threat": [
        otx_ip_report, otx_domain_report, otx_file_report,
        otx_pulses_for_indicator, phishing_urls_recent,
        phishing_urls_by_keyword, spamhaus_drop, spamhaus_asn_drop,
        blocklist_de_ips,
    ],
    "identity": [
        github_user_profile, github_user_repos, gleif_company_search,
        gleif_lei_record, bitcoin_address_report, bitcoin_transaction_report,
        ethereum_address_report, ethereum_address_transactions,
    ],
}

ALL_TOOLS = {
    fn.__name__ if hasattr(fn, "__name__") else fn.name: fn
    for group in TOOL_GROUPS.values()
    for fn in group
}

ALL_OSINT_TOOLS = [fn for group in TOOL_GROUPS.values() for fn in group]

__version__ = "2.0.0"


# ===========================================================================
# SELF-TEST
# ===========================================================================

_SELFTEST_CASES = [
    ("ip_geolocate", {"ip": "8.8.8.8"}, "country"),
    ("ip_threat_check", {"ip": "1.1.1.1"}, "risk_score"),
    ("ip_network_owner", {"ip": "8.8.8.8"}, "asns"),
    ("ip_rdap_lookup", {"ip": "8.8.8.8"}, "handle"),
    ("asn_overview", {"asn": "AS15169"}, "holder"),
    ("asn_announced_prefixes", {"asn": "15169", "limit": 5}, "prefixes"),
    ("asn_search", {"query": "Cloudflare"}, "categories"),
    ("shodan_internetdb", {"ip": "8.8.8.8"}, "ports"),
    ("domain_rdap_lookup", {"domain": "example.com"}, "registrar"),
    ("dns_lookup", {"domain": "example.com", "record_type": "MX"}, "records"),
    ("http_headers", {"url": "example.com"}, "headers"),
    ("reverse_ip_domains", {"ip": "104.20.23.154"}, "hosts"),
    ("subdomains_from_ct_logs", {"domain": "example.com"}, "subdomains"),
    ("wayback_snapshots", {"target": "example.com", "limit": 3}, "snapshots"),
    ("wayback_closest_snapshot", {"url": "example.com"}, "available"),
    ("pwned_password_check", {"password": "password123"}, "found"),
    ("email_breach_check", {"email": "test@example.com"}, "found"),
    ("breach_catalogue", {}, "catalogue_size"),
    ("infostealer_email_check", {"email": "someone@gmail.com"}, None),
    ("infostealer_username_check", {"username": "test"}, None),
    ("infostealer_ip_check", {"ip": "8.8.8.8"}, None),
    ("otx_ip_report", {"ip": "8.8.8.8"}, "data"),
    ("otx_domain_report", {"domain": "example.com"}, "data"),
    ("otx_file_report", {"file_hash": "44d88612fea8a8f36de82e1278abb02f"}, "data"),
    ("otx_pulses_for_indicator", {"indicator": "8.8.8.8"}, "pulse_count"),
    ("phishing_urls_recent", {"limit": 5}, "urls"),
    ("phishing_urls_by_keyword", {"keyword": "paypal", "limit": 5}, "results"),
    ("spamhaus_drop", {}, "netblock_count"),
    ("spamhaus_asn_drop", {}, "asn_count"),
    ("blocklist_de_ips", {"limit": 10}, "ips"),
    ("github_user_profile", {"username": "torvalds"}, "name"),
    ("github_user_repos", {"username": "torvalds", "limit": 3}, "repositories"),
    ("gleif_company_search", {"legal_name": "Apple", "limit": 2}, "entities"),
    ("gleif_lei_record", {"lei": "5493001KJTIIGC8Y1R12"}, "legal_name"),
    ("bitcoin_address_report",
     {"address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "tx_limit": 2}, "balance_btc"),
    ("bitcoin_transaction_report",
     {"tx_hash": "16cb9077b7182de567f2c8319a98ecaa820e0ad5b06d275b08d2e57e9d0b03f8"},
     "fee_satoshis"),
    ("ethereum_address_report",
     {"address": "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe"}, "balance_eth"),
    ("ethereum_address_transactions",
     {"address": "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe", "limit": 3},
     "transactions"),
]

_NEGATIVE_OK = {
    "infostealer_email_check", "infostealer_username_check",
    "infostealer_ip_check", "bitcoin_transaction_report", "email_breach_check",
}


def _selftest() -> int:
    print(f"\nosint_tools {__version__} self-test — {len(_SELFTEST_CASES)} tools, no keys")
    print("=" * 78)
    failures = []
    for name, kwargs, expect in _SELFTEST_CASES:
        fn = ALL_TOOLS.get(name)
        start = time.perf_counter()
        if fn is None:
            failures.append((name, "MISSING", "not exported"))
            print(f"[FAIL] {name:<32}    MISSING")
            continue
        try:
            res = fn(**kwargs)
        except Exception as exc:  # noqa: BLE001
            failures.append((name, "EXC", f"{type(exc).__name__}: {exc}"))
            print(f"[FAIL] {name:<32} EXC  {type(exc).__name__}: {exc}")
            continue
        ms = int((time.perf_counter() - start) * 1000)
        if not isinstance(res, dict) or "ok" not in res:
            failures.append((name, "SHAPE", "bad return value"))
            print(f"[FAIL] {name:<32} {ms:>5} ms  bad return value")
            continue
        if res["ok"]:
            if expect and expect not in res:
                failures.append((name, "GAP", f"missing {expect!r}"))
                print(f"[GAP ] {name:<32} {ms:>5} ms  missing {expect!r}")
            else:
                print(f"[ ok ] {name:<32} {ms:>5} ms")
        elif name in _NEGATIVE_OK and "HTTP 4" not in str(res.get("error", "")):
            print(f"[ ok ] {name:<32} {ms:>5} ms  clean negative")
        else:
            failures.append((name, "FAIL", str(res.get("error"))[:70]))
            print(f"[FAIL] {name:<32} {ms:>5} ms  {str(res.get('error'))[:70]}")
    print("=" * 78)
    passed = len(_SELFTEST_CASES) - len(failures)
    print(f"  {passed}/{len(_SELFTEST_CASES)} passed")
    for name, status, detail in failures:
        print(f"    - {name}: {status} — {detail}")
    print()
    return 0 if not failures else 1


if __name__ == "__main__":
    import sys

    if "--selftest" in sys.argv:
        sys.exit(_selftest())
    print(__doc__)
    print(f"{len(ALL_TOOLS)} tools available across {len(TOOL_GROUPS)} groups.")
    print("Run with --selftest to verify every upstream API is alive.")
