# osint-tools v2.0

Zero-key OSINT toolkit for AI agents. **38 tools. No API keys. No signups. No config file.**

Every tool in this package is callable the moment you install it. If a data source started requiring a key, it was removed instead of shipped broken.

```
38/38 tools passing live self-test  —  2026-12-13
```

That result is only meaningful from a machine with normal outbound HTTPS. Sandboxes and locked-down CI runners that block direct egress will fail almost every case with `SSLError` — that is the network, not the code.

---

## Install

```bash
pip install requests
```

That is the only dependency. LangChain is optional — see [Agent integration](#agent-integration).

**Two ways to use this:**

| Format | What you have | Notes |
|---|---|---|
| **Single file** (`osint_tools.py`) | ✅ In this repo | The real thing. Recommended. |
| **Package** (`osint_tools/` + `build_single_file.py`) | ❌ Not in this repo yet | 📋 Planned. See [Roadmap](#roadmap). |

```bash
pip install requests
python osint_tools.py --selftest # prove all 38 APIs are alive
```

> Earlier revisions of this README documented a `get_osint_tools.py` installer and an `osint_tools/` package that were never committed. Only `osint_tools.py` and this README exist right now — `pip install requests && python osint_tools.py --selftest` is the whole setup.

---

## Quick start

```python
from osint_tools import ALL_TOOLS, TOOL_GROUPS

res = ALL_TOOLS["ip_geolocate"]("8.8.8.8")

if res["ok"]:
    print(res["country"], res["city"], res["isp"])
else:
    print("lookup failed:", res["error"])
```

### The one rule: check `ok`

Every tool returns a dict that **always** contains `"ok": True|False`. A failed lookup is reported as a failure — never as an empty result.

```python
{"ok": True,  "ip": "8.8.8.8", "country": "United States", "city": "Mountain View", ...}
{"ok": False, "error": "HTTP 404 from https://...", "status_code": 404}
```

This is the single most important design decision in the package. Most OSINT wrappers return `{"error": ...}` inline or silently return `{}`, and a language model will happily narrate "no records found" when the truth is "authentication failed". Branch on `ok`.

---

## The 38 tools

### Infrastructure — IP, ASN, network (8)

| Tool | What it answers |
|---|---|
| `ip_geolocate` | Country, region, city, coordinates, ISP, ASN, timezone |
| `ip_threat_check` | VPN / proxy / Tor / datacenter flags + 0–100 risk score |
| `ip_network_owner` | Which AS, prefix and RIR block owns this IP |
| `ip_rdap_lookup` | Authoritative registration, handle, abuse contact |
| `asn_overview` | AS holder, RIR assignment, announced status |
| `asn_announced_prefixes` | Every prefix an AS announces |
| `asn_search` | Find ASNs and IXPs by company name |
| `shodan_internetdb` | Open ports, hostnames, CPEs, CVEs, risk tags |

### Domains — DNS, WHOIS/RDAP, certificates, history (7)

| Tool | What it answers |
|---|---|
| `domain_rdap_lookup` | Registrar, creation/expiry, status, nameservers |
| `subdomains_from_ct_logs` | **Every subdomain ever issued a certificate** |
| `dns_lookup` | A / AAAA / MX / NS / TXT / CNAME / SOA / SRV / CAA |
| `reverse_ip_domains` | Domains co-hosted on the same IP |
| `http_headers` | Server software, CDN, security headers, redirects |
| `wayback_snapshots` | Every archived capture of a URL, with replay links |
| `wayback_closest_snapshot` | Single nearest capture to a given date |

### Breach & stealer logs (6)

| Tool | What it answers |
|---|---|
| `pwned_password_check` | Is this password breached? (k-anonymity — safe) |
| `email_breach_check` | Which named breaches contain this email |
| `breach_catalogue` | Browse/search all known breaches, or look one up |
| `infostealer_email_check` | Was a machine tied to this email infected by stealers |
| `infostealer_username_check` | Username in infostealer malware logs |
| `infostealer_ip_check` | IP in infostealer malware logs |

### Threat intelligence (9)

| Tool | What it answers |
|---|---|
| `otx_ip_report` | OTX reputation, geo, malware, passive DNS, URLs |
| `otx_domain_report` | OTX WHOIS, passive DNS, URLs, malware, scans |
| `otx_file_report` | Is this hash known malware? AV detections, C2 |
| `otx_pulses_for_indicator` | Which threat reports mention this indicator |
| `phishing_urls_recent` | Live OpenPhish feed |
| `phishing_urls_by_keyword` | PhishStats search by brand/domain |
| `spamhaus_drop` | Spamhaus DROP netblocks |
| `spamhaus_asn_drop` | Criminal-controlled ASNs |
| `blocklist_de_ips` | IPs attacking services in the last 48h |

### Identity — people, companies, crypto (8)

| Tool | What it answers |
|---|---|
| `github_user_profile` | Name, company, location, email, account age |
| `github_user_repos` | Repos, languages, stars, activity windows |
| `gleif_company_search` | 2.5M verified legal entities worldwide |
| `gleif_lei_record` | Full LEI record + corporate relationships |
| `bitcoin_address_report` | Balance, volume in/out, tx count, history |
| `bitcoin_transaction_report` | Inputs, outputs, fee, block height |
| `ethereum_address_report` | ETH balance, tx count, contract status |
| `ethereum_address_transactions` | Recent ETH transactions |

---

## Agent integration

### LangChain

Functions are decorated with `@tool` when LangChain is installed, and degrade to plain callables when it is not — **the package imports either way.**

```python
from osint_tools import ALL_OSINT_TOOLS
from langchain.agents import create_react_agent

agent = create_react_agent(llm, ALL_OSINT_TOOLS, prompt)
```

### CrewAI

```python
from osint_tools import TOOL_GROUPS
from crewai import Agent

recon = Agent(
    role="Network Recon",
    tools=TOOL_GROUPS["infrastructure"] + TOOL_GROUPS["domains"],
)
```

### Bare Python

```python
from osint_tools import ALL_TOOLS

for fn in (ALL_TOOLS["dns_lookup"], ALL_TOOLS["ip_network_owner"]):
    print(fn.__name__, fn("example.com") if "lookup" in fn.__name__ else "")
```

---

## Verify before you trust

The self-test pings every upstream API for real and prints pass/fail:

```bash
python osint_tools.py --selftest
```

Exit code `0` means everything passed. Wire this into CI and an upstream API dying will fail your build the same day, instead of silently rotting in a README.

Run this **before you publish**. That is the whole point of it.

---

## What changed from v1

v1 shipped 53 tools and roughly 20 of them were dead on arrival. This version was rebuilt against the live APIs on 2026-12-13:

### Removed

| Removed | Why |
|---|---|
| All `bgpview_*` (4 tools) | `api.bgpview.io` no longer resolves in DNS |
| `domainsdb_search` | Anonymous access closed; HTTP 401, no key slot |
| `opencorporates_*` (2) | Free anonymous access removed; HTTP 401 |
| `github_code_search` | GitHub now requires auth even for public code search |
| `threatminer_*` (3) | Endpoint times out; no keyless path |
| `cl0q_domain_search` | Service appears defunct (404) |
| `checkleaked_search` | Endpoint gone (404) |
| `breachdirectory_search` | Returns HTML, not JSON |
| `emailrep_check` | Returns HTML; free JSON tier killed |
| `ahmia_dark_web_search` | Returns a 4.7 KB JS shell — zero parseable results |
| `etherscan_*` (2) | V1 deprecated; V2 requires a key → replaced by Blockscout |
| `ipapi_co_lookup` | Cloudflare bot challenge (403) |
| `xposedornot_*` | Wrong host — now fixed and kept |
| All 12 keyed services | Hunter, AbuseIPDB, urlscan submit, Google, Bing, Veriphone, NumVerify, IPInfoDB, OTX-key, IntelX, LeakLookup, Google Vision |

### Replacements added

| Dead tool | Replacement | Key? |
|---|---|---|
| `bgpview_ip_lookup` | `ip_network_owner` (RIPEstat) | no |
| `bgpview_asn_lookup` | `asn_overview` (RIPEstat) | no |
| `bgpview_asn_prefixes` | `asn_announced_prefixes` (RIPEstat) | no |
| `bgpview_search` | `asn_search` (RIPEstat) | no |
| `ipapi_co_lookup` | `ip_geolocate` (ipwho.is) | no |
| `domainsdb_search` | `domain_rdap_lookup` + `subdomains_from_ct_logs` | no |
| `opencorporates_*` | `gleif_company_search` / `gleif_lei_record` | no |
| `github_code_search` | `subdomains_from_ct_logs` + `github_user_repos` | no |
| `threatminer_*` | `otx_ip_report` / `otx_domain_report` / `otx_file_report` | no |
| `etherscan_*` | `ethereum_address_report` / `ethereum_address_transactions` (Blockscout) | no |
| Breach tools | `infostealer_*_check` (Hudson Rock) | no |
| `ahmia_*` | removed outright — no keyless replacement exists | — |

### Bugs fixed

1. **`NameError: name 'json' is not defined`** — the v1 installer crashed before writing the config, so `osint_tools.py` could never be imported.
2. **OTX incorrectly documented as needing a key** — it is keyless for `general`, `reputation`, `geo`, `malware`, `whois` and `http_scans`. Fixed, and the gated sections are now actively refused rather than silently 403'ing.
3. **XposedOrNot wrong host** — `xposedornot.com/api` → `api.xposedornot.com`.
4. **crt.sh naive-vs-aware datetime crash** — caught by the self-test, fixed.
5. **Noise-free error handling** — keys can no longer leak into error strings fed back to a model.
6. **No blocking retry storms** — v1 could sleep 31 s inside a tool call. v2 retries transient 5xx/timeouts a bounded number of times and never retries a 4xx.

---

## Legal and ethical use

Several tools touch breach corpora and stealer logs. Under **POPIA** (and GDPR, CCPA, etc.) personal information may only be processed with a lawful basis — "I was curious" is not one.

- Use `pwned_password_check` freely: it never transmits the password.
- `email_breach_check`, `breach_catalogue` and the `infostealer_*` tools send a **third party's** identifier to an external service. Have a lawful basis before you do that.
- `subdomains_from_ct_logs` and `reverse_ip_domains` against infrastructure you do not own is reconnaissance. Get authorisation.
- None of these tools are for accessing, downloading or trading stolen data.

The authors provide this for defensive security, authorised testing and research.

---

## Adding a tool

Everything lives in `osint_tools.py` today. There is no package to split work across yet.

1. Write the function anywhere in `osint_tools.py`, decorate it with `@tool`, and return `ok(...)` or `fail(...)` — never an empty dict.
2. Add the function to the matching list in `TOOL_GROUPS` (that alone puts it in `ALL_TOOLS` and `ALL_OSINT_TOOLS`).
3. Add a case to `_SELFTEST_CASES`.
4. Run `python osint_tools.py --selftest` — if it is not green, it does not ship.

---

## Roadmap

The original design split the toolkit into an `osint_tools/` package (with `selftest.py`, `__init__.py` and `build_single_file.py` generating the standalone file). None of that is in the repo yet; it is listed here so the README matches reality until it lands.

---

## Requirements

- Python 3.9+ (verified against the 3.9 grammar)
- `requests >= 2.31`
- Optional: `langchain-core` (for `@tool`)

## Licence

MIT. The upstream data sources have their own terms — respect them. Free-tier rate limits apply; the self-test is deliberately gentle but do not loop it.
