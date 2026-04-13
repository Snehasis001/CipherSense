"""Test balanced scan to see HTTP headers + DNS audit."""
import httpx

BASE = "http://127.0.0.1:8000"

print("Running BALANCED scan on www.pnbindia.in (includes HTTP headers + DNS audit)...\n")
r = httpx.post(f"{BASE}/api/scan", json={
    "target": "www.pnbindia.in",
    "validation_mode": "balanced",
    "include_ct_logs": False,
    "include_link_discovery": True,
    "include_passive_intel": False,
    "include_ai_discovery": False,
    "max_subdomains": 10,
}, timeout=60)
scan = r.json()
assets = scan.get("assets", [])
summary = scan.get("summary", {})

print(f"Assets: {len(assets)} | Score: {scan.get('enterpriseScore')}/1000 | Tier: {scan.get('enterpriseTier')}")
print(f"DNS Audited: {summary.get('dnsSecurityAudited')} | WHOIS: {summary.get('whoisEnriched')}")
print(f"HTTP Header Avg Score: {summary.get('httpHeaderAverageScore')}")
print(f"KEV Total: {summary.get('cisaKevTotalMatches')}")
print(f"API Integrations: {summary.get('apiIntegrations', {})}")

for a in assets[:2]:
    print(f"\n--- {a['assetName']} ---")
    hdr = a.get("httpSecurityHeaders")
    if hdr:
        print(f"  HTTP Security Grade: {hdr.get('grade')} ({hdr.get('score')}/{hdr.get('maxScore')})")
        print(f"  Present: {hdr.get('headersPresent', [])}")
        print(f"  Missing: {hdr.get('headersMissing', [])}")
        print(f"  CDN/WAF: {hdr.get('cdnWafDetected', 'None')}")
        print(f"  Server Tech: {hdr.get('serverTechnologies', [])}")
    dns_info = a.get("dnsSecurity")
    if dns_info:
        print(f"  DNSSEC: {dns_info.get('dnssecEnabled')}")
        print(f"  SPF: {dns_info.get('spfValid')} | DMARC: {dns_info.get('dmarcPolicy')} | DKIM: {dns_info.get('dkimFound')}")
        print(f"  NS: {dns_info.get('nsRecords')}")
        print(f"  MX: {dns_info.get('mxRecords')}")
    whois = a.get("whois")
    if whois:
        print(f"  WHOIS Registrar: {whois.get('registrar')}")
    rbi = a.get("rbiFindings", [])
    print(f"  RBI Findings ({len(rbi)}):")
    for f in rbi:
        print(f"    [{f.get('severity')}] {f.get('finding')} -> {f.get('rbiRef')}")
    qr = a.get("quantumRisk", {})
    print(f"  Quantum: {qr.get('keyExchangeAlgorithm')} breaks {qr.get('keyExchangeBreakYear')}, urgency={qr.get('migrationUrgency')}")
    print(f"  PQC Targets: {qr.get('pqcTargetAlgorithms', {})}")
    sb = a.get("scoreBreakdown", {})
    print(f"  Score Breakdown: {sb}")

print("\nDONE")
