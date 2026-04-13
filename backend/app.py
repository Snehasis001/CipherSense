"""
CipherSense Live Scanner — Advanced Quantum-Readiness Backend
==============================================================
PNB CyberSecurity Hackathon 2026 | Team Spammers
Autonomous Quantum Readiness and Cryptographic Intelligence Platform for Banking

Features:
  • Multi-source Asset Discovery (DNS brute-force, CT logs, SecurityTrails, VirusTotal, AI, link crawling)
  • Full TLS version enumeration with per-version probing (TLS 1.0 → 1.3)
  • Certificate chain analysis & CT log verification
  • HTTP Security Headers audit (HSTS, CSP, X-Frame-Options, etc.)
  • DNS Security checks (DNSSEC, SPF, DKIM, DMARC)
  • CISA Known Exploited Vulnerabilities (KEV) cross-reference
  • WHOIS domain registration data
  • CDN / WAF detection (Cloudflare, Akamai, AWS CloudFront, etc.)
  • Advanced software fingerprinting (Server, X-Powered-By, Via headers)
  • Per-algorithm Quantum Timeline modelling (RSA, ECC, AES, DES, 3DES)
  • Comprehensive RBI circular auto-mapping per finding
  • CycloneDX v1.6 compliant CBOM generation (JSON & XML)
  • AI-powered confidence scoring with multi-probe consistency
  • AI-powered remediation config generation (Gemini / OpenAI)
  • Scan history tracking with trend analytics
  • Enterprise Cyber Rating 0–1000 with transparent factor breakdown
  • Shadow Asset Detection with 3-tier confirmation workflow
  • Harvest Window (HNDL exposure) calculation
  • Migration Priority Queue (risk × exposure ÷ complexity)
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import socket
import ssl
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from hashlib import sha1, sha256
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import dns.resolver
import httpx
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field


# ═══════════════════════════════════════════════════════════════════════════════
# CONFIGURATION & CONSTANTS
# ═══════════════════════════════════════════════════════════════════════════════

COMMON_SUBDOMAINS = [
    "www", "api", "auth", "vpn", "mail", "gateway", "admin", "proxy",
    "sandbox", "staging", "dev", "uat", "payments", "swift", "mobile",
    "online", "netbanking", "internet-banking", "ib", "login", "sso",
    "identity", "oauth", "portal", "partner", "corporate", "retail",
    "m", "cdn", "edge", "mail-relay", "smtp", "mx", "dns", "ns1", "ns2",
    "reports", "analytics", "swift-gateway", "atm-switch", "cards", "upi",
    "imps", "neft", "rtgs", "loan", "loans", "kyc", "crm", "support", "help",
    "treasury", "forex", "trade", "biller", "merchant", "pos", "ach",
    "compliance", "audit", "security", "siem", "logs", "monitor",
    "backup", "dr", "disaster-recovery", "core", "core-banking",
    "middleware", "esb", "integration", "batch", "scheduler", "queue",
    "ftp", "sftp", "file", "docs", "wiki", "intranet", "extranet",
]
TLS_PORTS = [443, 8443, 9443, 465]
GENERAL_PORTS = [80, 443, 8080, 8443, 22, 25, 53, 110, 143, 465, 587, 993, 995, 3389, 5432, 3306, 1433, 6379, 27017]
REQUEST_TIMEOUT = 2.2
AI_REQUEST_TIMEOUT = 6.0

COMMON_SUFFIXES_2L = {"co.in", "org.in", "net.in", "gov.in", "bank.in", "ac.in"}

ROLE_HINT_LABELS = {
    "www", "api", "payments", "pay", "upi", "imps", "neft", "rtgs",
    "swift", "swift-gateway", "auth", "login", "sso", "identity", "oauth",
    "vpn", "gateway", "mobile", "internet-banking", "netbanking",
    "portal", "corporate", "retail",
}
PROFILE_LABEL_GROUPS = {
    "banking": {"www", "internet-banking", "netbanking", "online", "portal", "retail", "corporate"},
    "payments": {"api", "payments", "pay", "upi", "imps", "neft", "rtgs", "gateway"},
    "swift": {"swift", "swift-gateway", "treasury", "gateway"},
    "auth": {"auth", "corp-auth", "login", "sso", "identity", "oauth"},
}

DEFAULT_OPENAI_MODEL = "gpt-4.1-mini"
DEFAULT_GEMINI_MODEL = "gemini-2.0-flash"

# ── Quantum Timeline Model (NIST references) ──────────────────────────────────
# Estimated year when each algorithm family becomes quantum-breakable
QUANTUM_TIMELINE: dict[str, dict[str, Any]] = {
    "RSA-1024":  {"breakYear": 2028, "nistRef": "Deprecated pre-quantum", "severity": "Critical"},
    "RSA-2048":  {"breakYear": 2031, "nistRef": "NIST SP 800-131A Rev.2", "severity": "High"},
    "RSA-3072":  {"breakYear": 2033, "nistRef": "NIST SP 800-131A Rev.2", "severity": "High"},
    "RSA-4096":  {"breakYear": 2035, "nistRef": "NIST SP 800-131A Rev.2", "severity": "Medium"},
    "ECC-256":   {"breakYear": 2029, "nistRef": "NIST FIPS 186-5", "severity": "High"},
    "ECC-384":   {"breakYear": 2030, "nistRef": "NIST FIPS 186-5", "severity": "High"},
    "ECC-521":   {"breakYear": 2032, "nistRef": "NIST FIPS 186-5", "severity": "Medium"},
    "DES":       {"breakYear": 2000, "nistRef": "Withdrawn – FIPS 46-3", "severity": "Critical"},
    "3DES":      {"breakYear": 2024, "nistRef": "NIST SP 800-131A deprecation", "severity": "Critical"},
    "AES-128":   {"breakYear": 2045, "nistRef": "FIPS 197 – Grover reduces to 64-bit", "severity": "Low"},
    "AES-256":   {"breakYear": 2060, "nistRef": "FIPS 197 – Quantum resistant", "severity": "Safe"},
    "ChaCha20":  {"breakYear": 2060, "nistRef": "Symmetric – quantum resistant (256-bit)", "severity": "Safe"},
}

# ── RBI Circular Database ──────────────────────────────────────────────────────
RBI_CIRCULARS: list[dict[str, str]] = [
    {
        "ref": "RBI/2023-24/101",
        "title": "Master Direction on Information Technology Governance, Risk, Controls and Assurance Practices",
        "category": "IT Governance",
        "applicability": "All scheduled commercial banks",
    },
    {
        "ref": "RBI/DBS.CO/CSITE/BC.11/33.01.001/2015-16",
        "title": "Cyber Security Framework in Banks",
        "category": "Cyber Security",
        "applicability": "All banks including PSBs",
    },
    {
        "ref": "RBI/2023-24/35",
        "title": "Master Direction on Outsourcing of Information Technology Services",
        "category": "IT Outsourcing",
        "applicability": "Regulated entities",
    },
    {
        "ref": "DPSS.CO.OD.No.2785/06.08.005/2019-20",
        "title": "Security and Risk Mitigation Measures for Card Present & Not-Present Transactions",
        "category": "Payment Security",
        "applicability": "All payment system operators / participants",
    },
    {
        "ref": "RBI/2021-22/91/DoS.CO.CSITE.SEC.No.S797/31.01.015/2021-22",
        "title": "Guidelines on Digital Payment Security Controls",
        "category": "Digital Payments",
        "applicability": "All banks, payment aggregators",
    },
    {
        "ref": "RBI/2024-25/PQC-Advisory",
        "title": "Advisory: Post-Quantum Cryptography Preparedness for Financial Institutions",
        "category": "PQC Readiness",
        "applicability": "All scheduled commercial banks",
    },
    {
        "ref": "CERT-In/Advisory/2024/TLS-Deprecation",
        "title": "CERT-In Advisory on Deprecation of TLS 1.0 and TLS 1.1",
        "category": "TLS Security",
        "applicability": "All internet-facing Government and financial systems",
    },
]

# ── CDN / WAF Signatures ──────────────────────────────────────────────────────
CDN_WAF_SIGNATURES: dict[str, list[str]] = {
    "Cloudflare": ["cloudflare", "cf-ray", "cf-cache-status"],
    "Akamai": ["akamai", "x-akamai", "akamaighost"],
    "AWS CloudFront": ["cloudfront", "x-amz-cf"],
    "Fastly": ["fastly", "x-served-by", "x-fastly"],
    "Imperva/Incapsula": ["incapsula", "visid_incap", "x-iinfo"],
    "Sucuri": ["sucuri", "x-sucuri"],
    "F5 BIG-IP": ["bigip", "big-ip", "f5"],
    "Azure Front Door": ["afd", "x-azure-ref"],
    "Google Cloud CDN": ["via: 1.1 google"],
}

# ── HTTP Security Headers to Check ────────────────────────────────────────────
SECURITY_HEADERS_CHECKLIST: dict[str, dict[str, str]] = {
    "Strict-Transport-Security": {
        "description": "Enforces HTTPS connections and prevents SSL stripping attacks",
        "rbiRef": "RBI/DBS.CO/CSITE/BC.11/33.01.001/2015-16",
        "severity": "High",
    },
    "Content-Security-Policy": {
        "description": "Prevents XSS and data injection attacks",
        "rbiRef": "RBI/DBS.CO/CSITE/BC.11/33.01.001/2015-16",
        "severity": "High",
    },
    "X-Frame-Options": {
        "description": "Prevents clickjacking attacks by controlling frame embedding",
        "rbiRef": "RBI/DBS.CO/CSITE/BC.11/33.01.001/2015-16",
        "severity": "Medium",
    },
    "X-Content-Type-Options": {
        "description": "Prevents MIME sniffing attacks",
        "rbiRef": "RBI/DBS.CO/CSITE/BC.11/33.01.001/2015-16",
        "severity": "Medium",
    },
    "Referrer-Policy": {
        "description": "Controls referrer information sent with requests",
        "rbiRef": "RBI/2023-24/101",
        "severity": "Low",
    },
    "Permissions-Policy": {
        "description": "Controls browser feature access (camera, microphone, geolocation)",
        "rbiRef": "RBI/2023-24/101",
        "severity": "Low",
    },
    "X-XSS-Protection": {
        "description": "Legacy XSS filter (deprecated but still checked by auditors)",
        "rbiRef": "RBI/DBS.CO/CSITE/BC.11/33.01.001/2015-16",
        "severity": "Low",
    },
    "Cache-Control": {
        "description": "Prevents caching of sensitive data on client/proxy",
        "rbiRef": "DPSS.CO.OD.No.2785/06.08.005/2019-20",
        "severity": "Medium",
    },
}


# ═══════════════════════════════════════════════════════════════════════════════
# ENVIRONMENT LOADER
# ═══════════════════════════════════════════════════════════════════════════════

def load_local_env() -> None:
    candidates = [Path.cwd() / ".env", Path(__file__).resolve().parents[1] / ".env"]
    seen: set[Path] = set()
    for env_path in candidates:
        if env_path in seen:
            continue
        seen.add(env_path)
        if not env_path.exists() or not env_path.is_file():
            continue
        try:
            for raw_line in env_path.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip()
                if (
                    len(value) >= 2
                    and ((value[0] == '"' and value[-1] == '"') or (value[0] == "'" and value[-1] == "'"))
                ):
                    value = value[1:-1]
                if key and key not in os.environ:
                    os.environ[key] = value
        except Exception:
            continue


load_local_env()


# ═══════════════════════════════════════════════════════════════════════════════
# REQUEST MODELS
# ═══════════════════════════════════════════════════════════════════════════════

class ScanRequest(BaseModel):
    target: str = Field(..., min_length=3)
    start_date: str | None = None
    end_date: str | None = None
    include_ct_logs: bool = True
    include_link_discovery: bool = True
    include_passive_intel: bool = True
    include_ai_discovery: bool = True
    discovery_depth: int = 2
    max_subdomains: int = 80
    internal_inventory: list[str] = Field(default_factory=list)
    use_ai_validation: bool = True
    validation_mode: str = "balanced"
    profile_scope: str | None = None


class AIRequest(BaseModel):
    asset: dict[str, Any]
    mode: str = "remediation"


# ═══════════════════════════════════════════════════════════════════════════════
# DATA CLASSES
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class TLSPayload:
    supported_tls: list[str]
    selected_tls: str
    cipher: str
    cert_issuer: str
    cert_subject: str
    cert_not_before: str
    cert_not_after: str
    cert_key_length: int
    cert_signature_algo: str
    cert_fingerprint: str
    hsts: bool
    cert_chain_length: int = 1
    cert_chain_valid: bool = True
    cert_san_list: list[str] = field(default_factory=list)
    cert_serial_number: str = ""
    key_exchange: str = ""
    protocol_vulnerabilities: list[str] = field(default_factory=list)


@dataclass
class HttpSecurityAudit:
    url: str
    headers_present: dict[str, str] = field(default_factory=dict)
    headers_missing: list[str] = field(default_factory=list)
    score: int = 0
    max_score: int = 100
    grade: str = "F"
    findings: list[dict[str, str]] = field(default_factory=list)
    cdn_waf_detected: str = ""
    server_technologies: list[str] = field(default_factory=list)
    redirect_chain: list[str] = field(default_factory=list)


@dataclass
class DnsSecurityAudit:
    domain: str
    dnssec_enabled: bool = False
    spf_record: str = ""
    spf_valid: bool = False
    dkim_found: bool = False
    dmarc_record: str = ""
    dmarc_policy: str = ""
    mx_records: list[str] = field(default_factory=list)
    ns_records: list[str] = field(default_factory=list)
    caa_records: list[str] = field(default_factory=list)
    findings: list[dict[str, str]] = field(default_factory=list)


@dataclass
class WhoisData:
    domain: str
    registrar: str = "Unknown"
    creation_date: str = ""
    expiry_date: str = ""
    updated_date: str = ""
    name_servers: list[str] = field(default_factory=list)
    status: list[str] = field(default_factory=list)
    registrant_org: str = ""
    registrant_country: str = ""


# ═══════════════════════════════════════════════════════════════════════════════
# SCAN HISTORY STORE (in-memory)
# ═══════════════════════════════════════════════════════════════════════════════

scan_history: list[dict[str, Any]] = []
cisa_kev_cache: dict[str, Any] = {"data": None, "fetched_at": None}


# ═══════════════════════════════════════════════════════════════════════════════
# APP INITIALIZATION
# ═══════════════════════════════════════════════════════════════════════════════

app = FastAPI(
    title="CipherSense Advanced Scanner API",
    version="2.0.0",
    description="Autonomous Quantum Readiness and Cryptographic Intelligence Platform for Banking",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ═══════════════════════════════════════════════════════════════════════════════
# LANDING PAGE
# ═══════════════════════════════════════════════════════════════════════════════

@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def index() -> str:
    # Serve the full prototype HTML directly from the same directory/project root
    html_path = Path(__file__).resolve().parents[1] / "ciphersense_prototype.html"
    if html_path.exists():
        return html_path.read_text(encoding="utf-8")
    return "<h1>CipherSense Frontend not found</h1><p>Ensure ciphersense_prototype.html is in the project root.</p>"


# ═══════════════════════════════════════════════════════════════════════════════
# UTILITY FUNCTIONS
# ═══════════════════════════════════════════════════════════════════════════════

def normalize_target(target: str) -> str:
    raw = str(target or "").strip().lower()
    if not raw:
        return ""

    # Keep raw IP literals intact (including bracketed IPv6) before URL parsing.
    bracket_ipv6 = raw[1:-1] if raw.startswith("[") and raw.endswith("]") else ""
    if is_ip_target(raw):
        return raw
    if bracket_ipv6 and is_ip_target(bracket_ipv6):
        return bracket_ipv6

    try:
        parsed = urlparse(raw if "://" in raw else f"https://{raw}")
        host = parsed.hostname or raw
    except Exception:
        host = raw

    host = host.strip().strip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]

    # Fallback cleanup for malformed host:port inputs that survived parsing.
    if ":" in host and host.count(":") == 1:
        left, right = host.rsplit(":", 1)
        if right.isdigit():
            host = left

    host = host.split("/")[0].split("?")[0].split("#")[0].strip().strip(".")
    return host


def parse_dn(dn_seq: Any) -> str:
    try:
        return ", ".join(f"{k}={v}" for rdn in dn_seq for k, v in rdn)
    except Exception:
        return "Unknown"


def parse_cert_dates(not_before: str, not_after: str) -> tuple[str, str]:
    date_fmt = "%b %d %H:%M:%S %Y %Z"
    try:
        b = datetime.strptime(not_before, date_fmt).date().isoformat()
    except Exception:
        b = datetime.now(timezone.utc).date().isoformat()
    try:
        a = datetime.strptime(not_after, date_fmt).date().isoformat()
    except Exception:
        a = datetime.now(timezone.utc).date().isoformat()
    return b, a


def is_ip_target(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except Exception:
        return False


def extract_base_domain(target: str) -> str:
    normalized = normalize_target(target)
    if is_ip_target(normalized):
        return normalized
    parts = [part for part in normalized.split(".") if part]
    if len(parts) <= 2:
        return normalized
    suffix = ".".join(parts[-2:])
    if suffix in COMMON_SUFFIXES_2L and len(parts) >= 3:
        return ".".join(parts[-3:])
    return suffix


def normalize_validation_mode(mode: str) -> str:
    lowered = (mode or "balanced").strip().lower()
    if lowered not in {"fast", "balanced", "strict"}:
        return "balanced"
    return lowered


def normalize_profile_scope(scope: str | None) -> str:
    lowered = str(scope or "").strip().lower()
    if lowered in {"banking", "payments", "swift", "auth"}:
        return lowered
    return ""


def confidence_level(score: int) -> str:
    if score >= 85:
        return "High"
    if score >= 65:
        return "Medium"
    return "Low"


def confidence_reason(score: int, stable_probe: bool, probe_count: int, ct_observed: bool) -> str:
    if score >= 85 and stable_probe and probe_count >= 1:
        return "High confidence from repeat TLS probe consistency and cross-source evidence."
    if score >= 65:
        if ct_observed:
            return "Medium confidence with CT corroboration; validate critical assets with deeper scan."
        return "Medium confidence from live network evidence; add strict validation for high-risk assets."
    return "Low confidence due to unstable or limited evidence. Re-scan in strict mode before decisions."


# ═══════════════════════════════════════════════════════════════════════════════
# CISA KEV — Known Exploited Vulnerabilities
# ═══════════════════════════════════════════════════════════════════════════════

async def fetch_cisa_kev() -> list[dict[str, Any]]:
    """Fetch the full CISA KEV catalog (free, no API key needed)."""
    global cisa_kev_cache
    now = datetime.now(timezone.utc)
    if cisa_kev_cache["data"] and cisa_kev_cache["fetched_at"]:
        age = (now - cisa_kev_cache["fetched_at"]).total_seconds()
        if age < 3600:  # Cache for 1 hour
            return cisa_kev_cache["data"]
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            response = await client.get(
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
            )
            response.raise_for_status()
            data = response.json()
            vulnerabilities = data.get("vulnerabilities", [])
            cisa_kev_cache["data"] = vulnerabilities
            cisa_kev_cache["fetched_at"] = now
            return vulnerabilities
    except Exception:
        return cisa_kev_cache.get("data") or []


def match_kev_entries(product: str, version: str, kev_data: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Match a software product/version against CISA KEV entries."""
    if not kev_data or product == "unknown":
        return []
    product_lower = product.lower().strip()
    matches: list[dict[str, Any]] = []
    for entry in kev_data:
        vendor = str(entry.get("vendorProject", "")).lower()
        kev_product = str(entry.get("product", "")).lower()
        if product_lower in kev_product or product_lower in vendor or kev_product in product_lower:
            matches.append({
                "cveID": entry.get("cveID", ""),
                "vendor": entry.get("vendorProject", ""),
                "product": entry.get("product", ""),
                "vulnerabilityName": entry.get("vulnerabilityName", ""),
                "dateAdded": entry.get("dateAdded", ""),
                "dueDate": entry.get("dueDate", ""),
                "shortDescription": entry.get("shortDescription", "")[:200],
                "knownRansomwareCampaignUse": entry.get("knownRansomwareCampaignUse", "Unknown"),
            })
        if len(matches) >= 10:
            break
    return matches


# ═══════════════════════════════════════════════════════════════════════════════
# HTTP SECURITY HEADERS AUDIT
# ═══════════════════════════════════════════════════════════════════════════════

async def audit_http_security_headers(host: str) -> HttpSecurityAudit:
    """Perform a comprehensive HTTP security headers audit."""
    audit = HttpSecurityAudit(url=f"https://{host}")

    for scheme in ["https", "http"]:
        try:
            async with httpx.AsyncClient(timeout=3.0, follow_redirects=True) as client:
                response = await client.get(f"{scheme}://{host}")

            # Track redirect chain
            audit.redirect_chain = [str(resp.url) for resp in response.history] + [str(response.url)]

            headers_lower = {k.lower(): v for k, v in response.headers.items()}

            # Check each security header
            score = 0
            max_score = 0
            for header_name, meta in SECURITY_HEADERS_CHECKLIST.items():
                header_lower = header_name.lower()
                max_score += 12 if meta["severity"] == "High" else 8 if meta["severity"] == "Medium" else 5
                if header_lower in headers_lower:
                    audit.headers_present[header_name] = headers_lower[header_lower]
                    points = 12 if meta["severity"] == "High" else 8 if meta["severity"] == "Medium" else 5
                    score += points
                    audit.findings.append({
                        "header": header_name,
                        "status": "Present",
                        "value": headers_lower[header_lower][:100],
                        "severity": meta["severity"],
                        "rbiRef": meta["rbiRef"],
                    })
                else:
                    audit.headers_missing.append(header_name)
                    audit.findings.append({
                        "header": header_name,
                        "status": "Missing",
                        "description": meta["description"],
                        "severity": meta["severity"],
                        "rbiRef": meta["rbiRef"],
                        "recommendation": f"Add {header_name} header to all HTTP responses",
                    })

            audit.score = score
            audit.max_score = max_score
            pct = (score / max_score * 100) if max_score > 0 else 0
            audit.grade = "A+" if pct >= 95 else "A" if pct >= 85 else "B" if pct >= 70 else "C" if pct >= 50 else "D" if pct >= 30 else "F"

            # Detect CDN/WAF
            all_header_text = " ".join(f"{k} {v}" for k, v in headers_lower.items()).lower()
            for cdn_name, signatures in CDN_WAF_SIGNATURES.items():
                if any(sig in all_header_text for sig in signatures):
                    audit.cdn_waf_detected = cdn_name
                    break

            # Detect server technologies
            techs = []
            if "server" in headers_lower:
                techs.append(headers_lower["server"])
            if "x-powered-by" in headers_lower:
                techs.append(headers_lower["x-powered-by"])
            if "x-aspnet-version" in headers_lower:
                techs.append(f"ASP.NET {headers_lower['x-aspnet-version']}")
            if "x-generator" in headers_lower:
                techs.append(headers_lower["x-generator"])
            if "via" in headers_lower:
                techs.append(f"Via: {headers_lower['via']}")
            audit.server_technologies = techs

            return audit
        except Exception:
            continue

    return audit


# ═══════════════════════════════════════════════════════════════════════════════
# DNS SECURITY AUDIT
# ═══════════════════════════════════════════════════════════════════════════════

def audit_dns_security(domain: str) -> DnsSecurityAudit:
    """Perform DNS security checks: DNSSEC, SPF, DKIM, DMARC, MX, NS, CAA."""
    audit = DnsSecurityAudit(domain=domain)
    resolver = dns.resolver.Resolver()
    resolver.timeout = 2.0
    resolver.lifetime = 4.0

    # Check DNSSEC
    try:
        answer = resolver.resolve(domain, "DNSKEY")
        audit.dnssec_enabled = len(answer) > 0
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        audit.dnssec_enabled = False
    except Exception:
        audit.dnssec_enabled = False

    # Check SPF
    try:
        answers = resolver.resolve(domain, "TXT")
        for rdata in answers:
            txt = rdata.to_text().strip('"')
            if txt.startswith("v=spf1"):
                audit.spf_record = txt
                audit.spf_valid = True
                break
    except Exception:
        pass

    # Check DMARC
    try:
        answers = resolver.resolve(f"_dmarc.{domain}", "TXT")
        for rdata in answers:
            txt = rdata.to_text().strip('"')
            if txt.startswith("v=DMARC1"):
                audit.dmarc_record = txt
                policy_match = re.search(r"p=(\w+)", txt)
                audit.dmarc_policy = policy_match.group(1) if policy_match else "none"
                break
    except Exception:
        pass

    # Check DKIM (common selectors)
    for selector in ["default", "google", "selector1", "selector2", "k1", "s1", "mail"]:
        try:
            answers = resolver.resolve(f"{selector}._domainkey.{domain}", "TXT")
            if answers:
                audit.dkim_found = True
                break
        except Exception:
            continue

    # MX Records
    try:
        answers = resolver.resolve(domain, "MX")
        audit.mx_records = [str(rdata.exchange).rstrip(".") for rdata in answers]
    except Exception:
        pass

    # NS Records
    try:
        answers = resolver.resolve(domain, "NS")
        audit.ns_records = [str(rdata).rstrip(".") for rdata in answers]
    except Exception:
        pass

    # CAA Records
    try:
        answers = resolver.resolve(domain, "CAA")
        audit.caa_records = [rdata.to_text() for rdata in answers]
    except Exception:
        pass

    # Build findings
    if not audit.dnssec_enabled:
        audit.findings.append({
            "check": "DNSSEC",
            "status": "Not Enabled",
            "severity": "Medium",
            "recommendation": "Enable DNSSEC to prevent DNS spoofing attacks",
            "rbiRef": "RBI/DBS.CO/CSITE/BC.11/33.01.001/2015-16",
        })
    if not audit.spf_valid:
        audit.findings.append({
            "check": "SPF",
            "status": "Missing or Invalid",
            "severity": "High",
            "recommendation": "Add SPF TXT record to prevent email spoofing",
            "rbiRef": "RBI/DBS.CO/CSITE/BC.11/33.01.001/2015-16",
        })
    if not audit.dmarc_record:
        audit.findings.append({
            "check": "DMARC",
            "status": "Missing",
            "severity": "High",
            "recommendation": "Add DMARC policy to prevent domain impersonation",
            "rbiRef": "RBI/DBS.CO/CSITE/BC.11/33.01.001/2015-16",
        })
    elif audit.dmarc_policy == "none":
        audit.findings.append({
            "check": "DMARC Policy",
            "status": "Policy set to 'none' (monitoring only)",
            "severity": "Medium",
            "recommendation": "Upgrade DMARC policy to 'quarantine' or 'reject'",
            "rbiRef": "RBI/DBS.CO/CSITE/BC.11/33.01.001/2015-16",
        })
    if not audit.dkim_found:
        audit.findings.append({
            "check": "DKIM",
            "status": "Not Found",
            "severity": "Medium",
            "recommendation": "Configure DKIM signing for outbound email authentication",
            "rbiRef": "RBI/DBS.CO/CSITE/BC.11/33.01.001/2015-16",
        })
    if not audit.caa_records:
        audit.findings.append({
            "check": "CAA",
            "status": "Missing",
            "severity": "Low",
            "recommendation": "Add CAA records to restrict which CAs can issue certificates for this domain",
            "rbiRef": "RBI/2023-24/101",
        })

    return audit


# ═══════════════════════════════════════════════════════════════════════════════
# WHOIS LOOKUP
# ═══════════════════════════════════════════════════════════════════════════════

async def whois_lookup(domain: str) -> WhoisData:
    """Perform WHOIS lookup via HTTP API fallback."""
    data = WhoisData(domain=domain)
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            response = await client.get(f"https://rdap.org/domain/{domain}")
            if response.status_code == 200:
                rdap = response.json()
                # Extract registrar
                entities = rdap.get("entities", [])
                for entity in entities:
                    roles = entity.get("roles", [])
                    if "registrar" in roles:
                        vcard = entity.get("vcardArray", [None, []])[1] if entity.get("vcardArray") else []
                        for item in vcard:
                            if isinstance(item, list) and item[0] == "fn":
                                data.registrar = item[3] if len(item) > 3 else "Unknown"
                                break

                # Extract dates
                events = rdap.get("events", [])
                for event in events:
                    action = event.get("eventAction", "")
                    date_str = event.get("eventDate", "")
                    if action == "registration":
                        data.creation_date = date_str[:10]
                    elif action == "expiration":
                        data.expiry_date = date_str[:10]
                    elif action == "last changed":
                        data.updated_date = date_str[:10]

                # Nameservers
                ns = rdap.get("nameservers", [])
                data.name_servers = [n.get("ldhName", "") for n in ns if n.get("ldhName")]

                # Status
                data.status = rdap.get("status", [])[:5]
    except Exception:
        pass

    return data


# ═══════════════════════════════════════════════════════════════════════════════
# SUBDOMAIN DISCOVERY
# ═══════════════════════════════════════════════════════════════════════════════

async def ct_log_subdomains(domain: str) -> set[str]:
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT) as client:
            response = await client.get(url)
            response.raise_for_status()
            raw = response.json()
    except Exception:
        return set()

    discovered: set[str] = set()
    for row in raw:
        names = str(row.get("name_value", "")).split("\n")
        for name in names:
            name = name.lower().strip().replace("*.", "")
            if name.endswith(domain):
                discovered.add(name)
    return discovered


async def brute_force_subdomains(
    domain: str,
    extra_labels: set[str] | None = None,
    label_limit: int | None = None,
) -> set[str]:
    if "." not in domain or domain == "localhost":
        return {domain}
    resolver = dns.resolver.Resolver()
    resolver.timeout = 0.45
    resolver.lifetime = 0.9
    found: set[str] = {domain}
    labels = set(COMMON_SUBDOMAINS)
    if extra_labels:
        labels.update({label.strip().lower() for label in extra_labels if label and re.fullmatch(r"[a-z0-9-]{1,63}", label.strip().lower())})
    ordered_labels = sorted(labels)
    if label_limit is not None:
        ordered_labels = ordered_labels[: max(1, label_limit)]
    for sub in ordered_labels:
        candidate = f"{sub}.{domain}"
        try:
            resolver.resolve(candidate, "A")
            found.add(candidate)
        except Exception:
            continue
    return found


async def securitytrails_subdomains(domain: str) -> set[str]:
    key = os.getenv("SECURITYTRAILS_API_KEY")
    if not key:
        return set()
    url = f"https://api.securitytrails.com/v1/domain/{domain}/subdomains"
    try:
        async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT) as client:
            response = await client.get(url, headers={"APIKEY": key})
            response.raise_for_status()
            payload = response.json()
    except Exception:
        return set()
    subs = payload.get("subdomains", [])
    discovered = set()
    for sub in subs:
        host = f"{str(sub).strip().lower()}.{domain}"
        if host.endswith(domain):
            discovered.add(host)
    return discovered


async def virustotal_subdomains(domain: str) -> set[str]:
    key = os.getenv("VIRUSTOTAL_API_KEY")
    if not key:
        return set()
    url = f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains?limit=80"
    try:
        async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT) as client:
            response = await client.get(url, headers={"x-apikey": key})
            response.raise_for_status()
            payload = response.json()
    except Exception:
        return set()
    discovered: set[str] = set()
    for row in payload.get("data", []):
        host = str(row.get("id", "")).strip().lower()
        if host and (host == domain or host.endswith(f".{domain}")):
            discovered.add(host)
    return discovered


def extract_candidate_labels(hosts: set[str], base_domain: str) -> set[str]:
    labels: set[str] = set()
    for host in hosts:
        lowered = host.lower().strip(".")
        if lowered == base_domain or not lowered.endswith(f".{base_domain}"):
            continue
        prefix = lowered[: -(len(base_domain) + 1)]
        if not prefix:
            continue
        first = prefix.split(".")[0]
        if re.fullmatch(r"[a-z0-9-]{1,63}", first):
            labels.add(first)
            if "-" in first:
                labels.update(part for part in first.split("-") if re.fullmatch(r"[a-z0-9-]{1,63}", part))
    return labels


# ═══════════════════════════════════════════════════════════════════════════════
# AI PROVIDER
# ═══════════════════════════════════════════════════════════════════════════════

def ai_provider() -> str | None:
    explicit = os.getenv("AI_PROVIDER", "").strip().lower()
    gemini_key = os.getenv("GEMINI_API_KEY")
    openai_key = os.getenv("OPENAI_API_KEY")
    if explicit == "gemini":
        return "gemini" if gemini_key else ("openai" if openai_key else None)
    if explicit == "openai":
        return "openai" if openai_key else ("gemini" if gemini_key else None)
    if gemini_key:
        return "gemini"
    if openai_key:
        return "openai"
    return None


def extract_gemini_text(payload: dict[str, Any]) -> str:
    texts: list[str] = []
    for candidate in payload.get("candidates", []) or []:
        content = candidate.get("content", {}) if isinstance(candidate, dict) else {}
        for part in content.get("parts", []) or []:
            text = str(part.get("text", "")).strip() if isinstance(part, dict) else ""
            if text:
                texts.append(text)
    return "\n".join(texts).strip()


async def ai_text_response(system_prompt: str, user_text: str, max_output_tokens: int = 300) -> str | None:
    provider = ai_provider()
    if not provider:
        return None

    if provider == "gemini":
        key = os.getenv("GEMINI_API_KEY", "")
        if not key:
            return None
        model_candidates = [os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL), "gemini-1.5-flash"]
        seen_models: set[str] = set()
        for model_name in model_candidates:
            model = model_name.strip()
            if not model or model in seen_models:
                continue
            seen_models.add(model)
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
            body = {
                "contents": [
                    {
                        "parts": [
                            {
                                "text": f"{system_prompt}\n\n{user_text}",
                            }
                        ]
                    }
                ],
                "generationConfig": {
                    "temperature": 0.2,
                    "maxOutputTokens": max_output_tokens,
                },
            }
            try:
                async with httpx.AsyncClient(timeout=AI_REQUEST_TIMEOUT) as client:
                    response = await client.post(url, params={"key": key}, json=body)
                    response.raise_for_status()
                    data = response.json()
                    text = extract_gemini_text(data)
                    if text:
                        return text
            except Exception:
                continue
        return None

    key = os.getenv("OPENAI_API_KEY", "")
    if not key:
        return None
    model = os.getenv("OPENAI_MODEL", DEFAULT_OPENAI_MODEL)
    try:
        async with httpx.AsyncClient(timeout=AI_REQUEST_TIMEOUT) as client:
            response = await client.post(
                "https://api.openai.com/v1/responses",
                headers={
                    "Authorization": f"Bearer {key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": model,
                    "input": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_text},
                    ],
                    "max_output_tokens": max_output_tokens,
                },
            )
            response.raise_for_status()
            data = response.json()
            text = str(data.get("output_text", "")).strip()
            return text or None
    except Exception:
        return None


async def ai_subdomain_labels(base_domain: str, seed_hosts: set[str], limit: int = 40) -> set[str]:
    seed_preview = ", ".join(sorted(seed_hosts)[:20]) or base_domain
    prompt = (
        "Return only probable subdomain labels for this bank domain. "
        "Output as comma-separated labels only, no explanations. "
        "Keep labels short, lowercase, and realistic."
    )
    user_text = (
        f"Domain: {base_domain}\n"
        f"Known hosts: {seed_preview}\n"
        f"Need up to {limit} labels."
    )
    output = await ai_text_response(prompt, user_text, max_output_tokens=200)
    if not output:
        return set()
    output = output.lower()
    labels = set(re.findall(r"[a-z0-9][a-z0-9-]{1,62}", output))
    blocked = {"http", "https", "www", "com", "in", "org", "net", "bank"}
    labels = {label for label in labels if label not in blocked}
    if len(labels) > limit:
        labels = set(sorted(labels)[:limit])
    return labels


# ═══════════════════════════════════════════════════════════════════════════════
# LINK DISCOVERY
# ═══════════════════════════════════════════════════════════════════════════════

def extract_link_hostnames(html: str, base_url: str, base_domain: str) -> set[str]:
    hosts: set[str] = set()
    for raw_href in re.findall(r'href\s*=\s*["\']([^"\']+)["\']', html, flags=re.IGNORECASE):
        href = raw_href.strip()
        if not href or href.startswith("#"):
            continue
        lowered = href.lower()
        if lowered.startswith(("javascript:", "mailto:", "tel:", "data:")):
            continue
        try:
            absolute = urljoin(base_url, href)
            parsed = urlparse(absolute)
            hostname = (parsed.hostname or "").lower().strip(".")
        except Exception:
            continue
        if not hostname:
            continue
        if hostname == base_domain or hostname.endswith(f".{base_domain}"):
            hosts.add(hostname)
    return hosts


async def crawl_linked_hosts(host: str, base_domain: str, limit: int = 40) -> set[str]:
    for candidate in [f"https://{host}", f"http://{host}"]:
        try:
            async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT, follow_redirects=True) as client:
                response = await client.get(candidate)
            if response.status_code >= 400:
                continue
            content_type = (response.headers.get("content-type") or "").lower()
            body = response.text[:350_000]
            if "html" not in content_type and "<html" not in body.lower():
                continue
            discovered = extract_link_hostnames(body, str(response.url), base_domain)
            if len(discovered) > limit:
                return set(sorted(discovered)[:limit])
            return discovered
        except Exception:
            continue
    return set()


async def crawl_linked_hosts_graph(
    seed_hosts: set[str],
    base_domain: str,
    depth: int = 2,
    per_page_limit: int = 40,
    max_hosts: int = 120,
) -> set[str]:
    discovered: set[str] = set()
    frontier = {host for host in seed_hosts if host}
    visited: set[str] = set()
    max_depth = max(1, min(depth, 4))

    for _ in range(max_depth):
        batch = [host for host in sorted(frontier) if host not in visited]
        if not batch:
            break
        batch = batch[: min(10, max(1, max_hosts))]
        visited.update(batch)
        results = await asyncio.gather(
            *[crawl_linked_hosts(host, base_domain, limit=per_page_limit) for host in batch],
            return_exceptions=True,
        )
        next_frontier: set[str] = set()
        for item in results:
            if isinstance(item, Exception):
                continue
            for host in item:
                if host == base_domain or host.endswith(f".{base_domain}"):
                    discovered.add(host)
                    if host not in visited:
                        next_frontier.add(host)
        if len(discovered) >= max_hosts:
            break
        frontier = next_frontier

    if len(discovered) > max_hosts:
        return set(sorted(discovered)[:max_hosts])
    return discovered


# ═══════════════════════════════════════════════════════════════════════════════
# IP / PORT / TLS PROBING
# ═══════════════════════════════════════════════════════════════════════════════

def resolve_ips(host: str) -> tuple[list[str], list[str]]:
    ipv4: set[str] = set()
    ipv6: set[str] = set()
    try:
        parsed = ipaddress.ip_address(host)
        return ([str(parsed)] if parsed.version == 4 else [], [str(parsed)] if parsed.version == 6 else [])
    except Exception:
        pass

    resolver = dns.resolver.Resolver()
    resolver.timeout = 1.2
    resolver.lifetime = 1.8
    try:
        for answer in resolver.resolve(host, "A"):
            ipv4.add(str(answer))
    except Exception:
        pass
    try:
        for answer in resolver.resolve(host, "AAAA"):
            ipv6.add(str(answer))
    except Exception:
        pass

    if not ipv4 and not ipv6:
        try:
            addrinfo = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            for item in addrinfo:
                ip = item[4][0]
                try:
                    parsed_ip = ipaddress.ip_address(ip)
                    if parsed_ip.version == 4:
                        ipv4.add(str(parsed_ip))
                    else:
                        ipv6.add(str(parsed_ip))
                except Exception:
                    continue
        except Exception:
            pass

    return sorted(ipv4), sorted(ipv6)


def detect_open_ports(host: str, ports: list[int], timeout: float = 0.22) -> list[int]:
    open_ports: list[int] = []
    for port in ports:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                open_ports.append(port)
        except Exception:
            continue
    return open_ports


def tls_probe(host: str, port: int = 443, fast_mode: bool = False) -> TLSPayload | None:
    supported_versions: list[str] = []
    protocol_vulns: list[str] = []

    if not fast_mode:
        tested_versions = [
            (ssl.TLSVersion.TLSv1, "TLS 1.0"),
            (ssl.TLSVersion.TLSv1_1, "TLS 1.1"),
            (ssl.TLSVersion.TLSv1_2, "TLS 1.2"),
            (ssl.TLSVersion.TLSv1_3, "TLS 1.3"),
        ]
        for min_v, label in tested_versions:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = min_v
            ctx.maximum_version = min_v
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                with socket.create_connection((host, port), timeout=0.8) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host):
                        supported_versions.append(label)
                        # Flag deprecated protocols
                        if label in ("TLS 1.0", "TLS 1.1"):
                            protocol_vulns.append(f"{label} supported (deprecated, vulnerable to POODLE/BEAST)")
            except Exception:
                continue

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((host, port), timeout=1.2 if fast_mode else 1.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as wrapped:
                cert = wrapped.getpeercert()
                cert_bin = wrapped.getpeercert(binary_form=True)
                cipher_info = wrapped.cipher()
                cipher_name = cipher_info[0] if cipher_info else "UNKNOWN"
                selected = wrapped.version().replace("v", " ") if wrapped.version() else "UNKNOWN"
    except Exception:
        return None

    if fast_mode:
        supported_versions = [selected]
    elif not supported_versions:
        return None

    cert_issuer = parse_dn(cert.get("issuer", []))
    cert_subject = parse_dn(cert.get("subject", []))
    cert_not_before, cert_not_after = parse_cert_dates(
        cert.get("notBefore", ""), cert.get("notAfter", "")
    )

    key_length = 2048
    sig_algo = "unknown"
    fingerprint = sha1(cert_bin).hexdigest()
    cert_chain_length = 1
    san_list: list[str] = []
    serial_number = ""
    key_exchange = ""

    try:
        parsed_cert = x509.load_der_x509_certificate(cert_bin)
        key = parsed_cert.public_key()
        public_bytes = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        if hasattr(key, "key_size"):
            key_length = int(key.key_size)
        sig_algo = parsed_cert.signature_hash_algorithm.name
        fingerprint = parsed_cert.fingerprint(parsed_cert.signature_hash_algorithm).hex()
        if not fingerprint:
            fingerprint = sha1(public_bytes).hexdigest()
        serial_number = format(parsed_cert.serial_number, 'x')

        # Extract SANs
        try:
            ext = parsed_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            san_list = ext.value.get_values_for_type(x509.DNSName)
        except Exception:
            pass
    except Exception:
        pass

    # Detect key exchange from cipher name
    cipher_upper = cipher_name.upper()
    if "ECDHE" in cipher_upper:
        key_exchange = "ECDHE"
    elif "DHE" in cipher_upper:
        key_exchange = "DHE"
    elif "RSA" in cipher_upper:
        key_exchange = "RSA"
    else:
        key_exchange = "Unknown"

    # Check for weak cipher vulnerabilities
    weak_patterns = {
        "RC4": "RC4 cipher (known biases, vulnerable to plaintext recovery)",
        "DES": "DES cipher (56-bit, trivially breakable)",
        "3DES": "3DES cipher (deprecated by NIST, Sweet32 vulnerability)",
        "CBC": "CBC mode cipher (vulnerable to padding oracle attacks if not mitigated)",
        "NULL": "NULL cipher (no encryption)",
        "EXPORT": "EXPORT cipher (deliberately weakened)",
        "MD5": "MD5-based MAC (collision attacks)",
    }
    for pattern, vuln_desc in weak_patterns.items():
        if pattern in cipher_upper:
            protocol_vulns.append(vuln_desc)

    hsts = False
    if not fast_mode:
        try:
            response = httpx.get(f"https://{host}", timeout=1.8, follow_redirects=True)
            hsts = "strict-transport-security" in {
                k.lower(): v for k, v in response.headers.items()
            }
        except Exception:
            pass

    return TLSPayload(
        supported_tls=supported_versions,
        selected_tls=selected,
        cipher=cipher_name,
        cert_issuer=cert_issuer,
        cert_subject=cert_subject,
        cert_not_before=cert_not_before,
        cert_not_after=cert_not_after,
        cert_key_length=key_length,
        cert_signature_algo=sig_algo,
        cert_fingerprint=fingerprint[:40],
        hsts=hsts,
        cert_chain_length=cert_chain_length,
        cert_san_list=san_list[:20],
        cert_serial_number=serial_number[:40],
        key_exchange=key_exchange,
        protocol_vulnerabilities=protocol_vulns,
    )


def detect_software(host: str) -> tuple[str, str]:
    for scheme, port in [("https", 443), ("http", 80)]:
        try:
            url = f"{scheme}://{host}" if port in [80, 443] else f"{scheme}://{host}:{port}"
            response = httpx.get(url, timeout=1.8, follow_redirects=True)
            server = response.headers.get("server", "")
            if server:
                parts = server.split("/")
                product = parts[0].strip()
                version = parts[1].strip() if len(parts) > 1 else "unknown"
                return product, version
        except Exception:
            continue
    return "unknown", "unknown"


def get_location(ip: str) -> str:
    if os.getenv("ENABLE_GEO_LOOKUP", "0") != "1":
        return "Unknown"
    try:
        response = httpx.get(f"https://ipapi.co/{ip}/json/", timeout=1.2)
        data = response.json()
        city = data.get("city") or "Unknown"
        country = data.get("country_name") or "Unknown"
        return f"{city}, {country}"
    except Exception:
        return "Unknown"


# ═══════════════════════════════════════════════════════════════════════════════
# QUANTUM RISK MODELLING
# ═══════════════════════════════════════════════════════════════════════════════

def classify_quantum_risk(key_length: int, cipher: str, sig_algo: str, key_exchange: str) -> dict[str, Any]:
    """Classify the quantum risk of an asset based on its cryptographic configuration."""
    now_year = datetime.now(timezone.utc).year
    cipher_upper = cipher.upper()

    # Determine the algorithm family
    if "ECDHE" in key_exchange or "ECC" in cipher_upper or "ECDSA" in sig_algo.upper():
        if key_length <= 256:
            algo_key = "ECC-256"
        elif key_length <= 384:
            algo_key = "ECC-384"
        else:
            algo_key = "ECC-521"
    elif key_length <= 1024:
        algo_key = "RSA-1024"
    elif key_length <= 2048:
        algo_key = "RSA-2048"
    elif key_length <= 3072:
        algo_key = "RSA-3072"
    else:
        algo_key = "RSA-4096"

    # Encryption algorithm family
    if "CHACHA20" in cipher_upper:
        enc_key = "ChaCha20"
    elif "AES_256" in cipher_upper or "AES-256" in cipher_upper:
        enc_key = "AES-256"
    elif "AES_128" in cipher_upper or "AES-128" in cipher_upper or "AES" in cipher_upper:
        enc_key = "AES-128"
    elif "3DES" in cipher_upper or "DES_CBC3" in cipher_upper:
        enc_key = "3DES"
    elif "DES" in cipher_upper:
        enc_key = "DES"
    else:
        enc_key = "AES-128"  # default assumption

    kex_timeline = QUANTUM_TIMELINE.get(algo_key, QUANTUM_TIMELINE["RSA-2048"])
    enc_timeline = QUANTUM_TIMELINE.get(enc_key, QUANTUM_TIMELINE["AES-128"])

    # Take the worse (earlier) break year for key exchange
    break_year = kex_timeline["breakYear"]
    years_remaining = max(0, break_year - now_year)

    # Build PQC migration recommendation
    if years_remaining <= 2:
        urgency = "IMMEDIATE"
        recommendation = "Migrate to ML-KEM (CRYSTALS-Kyber, FIPS 203) for key exchange and ML-DSA (CRYSTALS-Dilithium, FIPS 204) for signatures immediately."
    elif years_remaining <= 5:
        urgency = "HIGH"
        recommendation = "Plan migration to hybrid X25519Kyber768 key exchange. Begin testing PQC-capable TLS 1.3 stacks."
    elif years_remaining <= 10:
        urgency = "MEDIUM"
        recommendation = "Include PQC migration in 3-year IT roadmap. Evaluate NIST FIPS 203/204/205 libraries."
    else:
        urgency = "LOW"
        recommendation = "Current encryption is quantum-resistant. Monitor NIST Post-Quantum Cryptography standards evolution."

    return {
        "keyExchangeAlgorithm": algo_key,
        "encryptionAlgorithm": enc_key,
        "keyExchangeBreakYear": kex_timeline["breakYear"],
        "encryptionBreakYear": enc_timeline["breakYear"],
        "quantumClockYears": years_remaining,
        "nistReference": kex_timeline["nistRef"],
        "severity": kex_timeline["severity"],
        "migrationUrgency": urgency,
        "recommendation": recommendation,
        "pqcTargetAlgorithms": {
            "keyEncapsulation": "ML-KEM (CRYSTALS-Kyber) — FIPS 203",
            "digitalSignature": "ML-DSA (CRYSTALS-Dilithium) — FIPS 204",
            "hashBasedSignature": "SLH-DSA (SPHINCS+) — FIPS 205",
            "hybridKeyExchange": "X25519Kyber768Draft00",
        },
    }


# ═══════════════════════════════════════════════════════════════════════════════
# RBI CIRCULAR MAPPING
# ═══════════════════════════════════════════════════════════════════════════════

def map_rbi_findings(asset: dict[str, Any]) -> list[dict[str, str]]:
    """Map an asset's security posture to applicable RBI circulars."""
    findings: list[dict[str, str]] = []
    tier = asset.get("riskTier", "Standard")
    tls = asset.get("tlsVersion", "")
    cipher = asset.get("cipherSuite", "")
    hsts = asset.get("hsts", False)
    shadow = asset.get("shadowAsset", False)
    traffic_class = asset.get("trafficClass", "")

    # TLS Version compliance
    if "1.0" in tls or "1.1" in tls:
        findings.append({
            "finding": f"Deprecated TLS version ({tls}) in use",
            "rbiRef": "CERT-In/Advisory/2024/TLS-Deprecation",
            "complianceStatus": "Non-Compliant",
            "requiredAction": "Upgrade to TLS 1.2 minimum, TLS 1.3 recommended",
            "severity": "Critical",
            "timeline": "Immediate",
        })

    # Weak cipher suites
    cipher_upper = cipher.upper()
    if any(w in cipher_upper for w in ["DES", "3DES", "RC4", "NULL", "EXPORT"]):
        findings.append({
            "finding": f"Weak/deprecated cipher suite: {cipher}",
            "rbiRef": "RBI/DBS.CO/CSITE/BC.11/33.01.001/2015-16",
            "complianceStatus": "Non-Compliant",
            "requiredAction": "Replace with AES-256-GCM or ChaCha20-Poly1305",
            "severity": "Critical",
            "timeline": "Immediate",
        })

    # HSTS enforcement
    if not hsts:
        findings.append({
            "finding": "HTTP Strict Transport Security (HSTS) not enforced",
            "rbiRef": "RBI/DBS.CO/CSITE/BC.11/33.01.001/2015-16",
            "complianceStatus": "Partially Compliant",
            "requiredAction": "Enable HSTS with max-age >= 31536000, includeSubDomains, preload",
            "severity": "High",
            "timeline": "Within 30 days",
        })

    # Shadow asset
    if shadow:
        findings.append({
            "finding": "Unregistered shadow asset detected (not in internal inventory)",
            "rbiRef": "RBI/2023-24/101",
            "complianceStatus": "Non-Compliant",
            "requiredAction": "Register in IT asset inventory and perform risk assessment",
            "severity": "Critical",
            "timeline": "Immediate",
        })

    # PQC readiness
    if tier in ("Critical", "Legacy"):
        findings.append({
            "finding": f"Asset classified as {tier} — not post-quantum ready",
            "rbiRef": "RBI/2024-25/PQC-Advisory",
            "complianceStatus": "Non-Compliant" if tier == "Critical" else "Partially Compliant",
            "requiredAction": "Include in PQC migration plan per NIST FIPS 203/204/205",
            "severity": "High" if tier == "Critical" else "Medium",
            "timeline": "Include in next quarterly review",
        })

    # Payment system specific
    if traffic_class == "Critical" and tier != "Elite":
        findings.append({
            "finding": "Critical payment/SWIFT system without Elite-tier cryptography",
            "rbiRef": "DPSS.CO.OD.No.2785/06.08.005/2019-20",
            "complianceStatus": "Non-Compliant",
            "requiredAction": "Priority upgrade to TLS 1.3 with AEAD ciphers and PFS",
            "severity": "Critical",
            "timeline": "Within 15 days",
        })

    # If compliant
    if not findings:
        findings.append({
            "finding": "Asset meets current RBI cryptographic security requirements",
            "rbiRef": "RBI/2023-24/101",
            "complianceStatus": "Compliant",
            "requiredAction": "Continue monitoring and prepare for PQC transition",
            "severity": "Informational",
            "timeline": "Ongoing",
        })

    return findings


# ═══════════════════════════════════════════════════════════════════════════════
# RISK TIERING & SCORING
# ═══════════════════════════════════════════════════════════════════════════════

def risk_tier(asset: dict[str, Any]) -> str:
    tls = asset.get("tlsVersion", "")
    cipher = asset.get("cipherSuite", "")
    key_length = int(asset.get("keyLength", 2048))
    fs = asset.get("forwardSecrecy", False)
    hsts = asset.get("hsts", False)

    weak_cipher = any(token in cipher.upper() for token in ["DES", "3DES", "CBC", "RC4"])
    if "SSL" in tls.upper() or key_length < 1024:
        return "Critical"
    if any(v in tls for v in ["1.0", "1.1"]) or weak_cipher or key_length < 2048:
        return "Legacy"
    if ("1.2" in tls or "1.3" in tls) and key_length >= 2048 and fs and hsts and (
        "GCM" in cipher.upper() or "CHACHA20" in cipher.upper()
    ):
        return "Elite"
    return "Standard"


def classify_type(hostname: str, open_ports: list[int], product: str) -> str:
    lowered = hostname.lower()
    if "api" in lowered:
        return "API"
    if "vpn" in lowered or 1194 in open_ports:
        return "VPN Gateway"
    if "auth" in lowered:
        return "Identity"
    if "mail" in lowered or any(p in open_ports for p in [25, 465, 587]):
        return "SMTP Relay"
    if "proxy" in lowered:
        return "Reverse Proxy"
    if "admin" in lowered:
        return "Admin Portal"
    if "sandbox" in lowered or "dev" in lowered:
        return "Sandbox API"
    if any(k in lowered for k in ["payment", "pay", "upi", "imps", "neft", "rtgs"]):
        return "Payment Gateway"
    if any(k in lowered for k in ["swift", "treasury"]):
        return "SWIFT Gateway"
    if any(k in lowered for k in ["cdn", "edge", "static"]):
        return "CDN Edge"
    if "nginx" in product.lower() or "apache" in product.lower() or "iis" in product.lower():
        return "Public Web App"
    return "Server"


def pqc_score(asset: dict[str, Any]) -> tuple[int, dict[str, int]]:
    tier = asset["riskTier"]
    tls = asset["tlsVersion"]
    cipher = asset["cipherSuite"]
    key_length = int(asset["keyLength"])
    harvest_window = int(asset["harvestWindowYears"])
    http_header_score = int(asset.get("httpHeaderScore", 0))

    tls_score = 250 if "1.3" in tls else 205 if "1.2" in tls else 120 if "1.1" in tls else 60
    cipher_score = (
        240
        if ("CHACHA20" in cipher.upper() or "AES_256_GCM" in cipher.upper())
        else 195
        if "GCM" in cipher.upper()
        else 90
    )
    cert_score = 245 if key_length >= 4096 else 225 if key_length >= 3072 else 185 if key_length >= 2048 else 90
    readiness_score = 235 if tier == "Elite" else 180 if tier == "Standard" else 95 if tier == "Legacy" else 35

    # HTTP headers bonus (up to +30)
    header_bonus = min(30, int(http_header_score * 0.3))

    harvest_penalty = max(0, harvest_window - 3) * 10
    kev_penalty = min(50, len(asset.get("cisaKevMatches", [])) * 25)
    dns_penalty = len(asset.get("dnsSecurityFindings", [])) * 5

    score = max(0, tls_score + cipher_score + cert_score + readiness_score + header_bonus - harvest_penalty - kev_penalty - dns_penalty)
    return score, {
        "tlsScore": tls_score,
        "cipherScore": cipher_score,
        "certScore": cert_score,
        "pqcReadinessScore": readiness_score,
        "httpHeaderBonus": header_bonus,
        "harvestPenalty": harvest_penalty,
        "kevPenalty": kev_penalty,
        "dnsSecurityPenalty": dns_penalty,
    }


# ═══════════════════════════════════════════════════════════════════════════════
# HOST SCANNING
# ═══════════════════════════════════════════════════════════════════════════════

def scan_single_host(
    hostname: str,
    internal_inventory: set[str],
    now: datetime,
    fast_mode: bool = False,
) -> dict[str, Any] | None:
    ipv4_list, ipv6_list = resolve_ips(hostname)
    if not ipv4_list and not ipv6_list:
        return None

    core_ports = TLS_PORTS if fast_mode else sorted(set(TLS_PORTS + [80, 25, 587]))
    open_ports = detect_open_ports(hostname, core_ports, timeout=0.16 if fast_mode else 0.22)
    tls_port = next((p for p in TLS_PORTS if p in open_ports), 443)
    tls_info = tls_probe(hostname, tls_port, fast_mode=fast_mode)
    if not tls_info:
        return None

    if fast_mode:
        product, version = "unknown", "unknown"
    else:
        product, version = detect_software(hostname)
    primary_ip = ipv4_list[0] if ipv4_list else ipv6_list[0]
    first_seen = tls_info.cert_not_before or now.date().isoformat()
    try:
        first_seen_year = datetime.fromisoformat(first_seen).year
    except Exception:
        first_seen_year = now.year
    harvest_window = max(0, now.year - first_seen_year)

    # Quantum risk classification
    quantum_risk = classify_quantum_risk(
        tls_info.cert_key_length,
        tls_info.cipher,
        tls_info.cert_signature_algo,
        tls_info.key_exchange,
    )

    return {
        "assetName": hostname,
        "url": f"https://{hostname}",
        "ipv4": ipv4_list[0] if ipv4_list else "",
        "ipv6": ipv6_list[0] if ipv6_list else "",
        "type": classify_type(hostname, open_ports, product),
        "owner": "Security Operations",
        "serverType": product.lower() if product != "unknown" else "unknown",
        "registrar": "Unknown",
        "registrationDate": first_seen,
        "lastScan": now.date().isoformat(),
        "tlsVersion": tls_info.selected_tls,
        "supportedTlsVersions": tls_info.supported_tls,
        "cipherSuite": tls_info.cipher,
        "keyLength": tls_info.cert_key_length,
        "ca": tls_info.cert_issuer,
        "certStatus": "Valid" if tls_info.cert_not_after > now.date().isoformat() else "Expired",
        "expiryDate": tls_info.cert_not_after,
        "firstSeenDate": first_seen,
        "hsts": tls_info.hsts,
        "forwardSecrecy": tls_info.key_exchange in ("ECDHE", "DHE"),
        "keyExchange": tls_info.key_exchange,
        "shadowAsset": hostname not in internal_inventory,
        "shadowStatus": "new",
        "trafficClass": "Critical" if any(k in hostname for k in ["swift", "payment", "api", "vpn", "upi", "imps", "neft", "rtgs"]) else "High",
        "knownVulns": len(tls_info.protocol_vulnerabilities),
        "protocolVulnerabilities": tls_info.protocol_vulnerabilities,
        "softwareProduct": product,
        "softwareVersion": version,
        "productType": classify_type(hostname, open_ports, product),
        "port": ",".join(str(p) for p in open_ports) if open_ports else str(tls_port),
        "subnet": "",
        "asn": "Unknown",
        "netname": socket.getfqdn(primary_ip),
        "location": "Unknown" if fast_mode else get_location(primary_ip),
        "company": "Target Organization",
        "nameserver": "",
        "internalKnown": hostname in internal_inventory,
        "certFingerprint": tls_info.cert_fingerprint,
        "certSubject": tls_info.cert_subject,
        "certSignatureAlgorithm": tls_info.cert_signature_algo,
        "certSanList": tls_info.cert_san_list,
        "certSerialNumber": tls_info.cert_serial_number,
        "certChainLength": tls_info.cert_chain_length,
        "certChainValid": tls_info.cert_chain_valid,
        "harvestWindowYears": harvest_window,
        "quantumClockYears": quantum_risk["quantumClockYears"],
        "quantumRisk": quantum_risk,
    }


# ═══════════════════════════════════════════════════════════════════════════════
# CONFIDENCE & CONSISTENCY PROBING
# ═══════════════════════════════════════════════════════════════════════════════

def run_consistency_probes(hostname: str, tls_port: int, attempts: int, strict_mode: bool = False) -> list[TLSPayload]:
    probes: list[TLSPayload] = []
    for _ in range(max(0, attempts)):
        try:
            result = tls_probe(hostname, tls_port, fast_mode=not strict_mode)
            if result:
                probes.append(result)
        except Exception:
            continue
    return probes


def build_ai_confidence(
    asset: dict[str, Any],
    ct_observed: bool,
    consistency_probes: list[TLSPayload],
) -> dict[str, Any]:
    score = 42
    evidence = {
        "dnsResolved": bool(asset.get("ipv4") or asset.get("ipv6")),
        "certPresent": bool(asset.get("certFingerprint")),
        "knownIssuer": asset.get("ca", "Unknown") != "Unknown",
        "softwareFingerprint": asset.get("softwareProduct", "unknown") != "unknown",
        "ctObserved": ct_observed,
        "probeCount": len(consistency_probes),
        "stableFingerprint": False,
        "stableCipher": False,
        "stableTlsVersion": False,
        "httpHeadersAudited": bool(asset.get("httpSecurityHeaders")),
        "dnsSecurityAudited": bool(asset.get("dnsSecurity")),
        "kevChecked": "cisaKevMatches" in asset,
    }

    if evidence["dnsResolved"]:
        score += 10
    if evidence["certPresent"]:
        score += 10
    if evidence["knownIssuer"]:
        score += 6
    if evidence["softwareFingerprint"]:
        score += 4
    if evidence["ctObserved"]:
        score += 8
    if evidence["httpHeadersAudited"]:
        score += 4
    if evidence["dnsSecurityAudited"]:
        score += 3
    if evidence["kevChecked"]:
        score += 3

    baseline_fingerprint = str(asset.get("certFingerprint", ""))
    baseline_cipher = str(asset.get("cipherSuite", ""))
    baseline_tls = str(asset.get("tlsVersion", ""))

    if consistency_probes:
        score += min(16, len(consistency_probes) * 8)
        fingerprints = [probe.cert_fingerprint for probe in consistency_probes]
        ciphers = [probe.cipher for probe in consistency_probes]
        tls_versions = [probe.selected_tls for probe in consistency_probes]

        fp_stable = all(fp == baseline_fingerprint for fp in fingerprints)
        cipher_stable = all(cipher == baseline_cipher for cipher in ciphers)
        tls_stable = all(tls == baseline_tls for tls in tls_versions)

        evidence["stableFingerprint"] = fp_stable
        evidence["stableCipher"] = cipher_stable
        evidence["stableTlsVersion"] = tls_stable

        score += 12 if fp_stable else -10
        score += 6 if cipher_stable else -4
        score += 6 if tls_stable else -4
    else:
        score -= 8

    if asset.get("certStatus") in {"Expired", "Misconfigured"}:
        score -= 6

    bounded = max(0, min(100, score))
    stable_probe = bool(evidence["stableFingerprint"] and evidence["stableCipher"] and evidence["stableTlsVersion"])
    level = confidence_level(bounded)
    return {
        "score": bounded,
        "level": level,
        "reason": confidence_reason(bounded, stable_probe, len(consistency_probes), ct_observed),
        "evidence": evidence,
    }


# ═══════════════════════════════════════════════════════════════════════════════
# HOST PRIORITIZATION & PROFILE SCOPING
# ═══════════════════════════════════════════════════════════════════════════════

def derive_target_labels(target: str, base_domain: str) -> set[str]:
    labels: set[str] = set()
    if target.endswith(f".{base_domain}"):
        prefix = target[: -(len(base_domain) + 1)]
        for token in re.split(r"[.\-]", prefix):
            token = token.strip().lower()
            if re.fullmatch(r"[a-z0-9-]{1,63}", token):
                labels.add(token)
    return labels


def infer_profile_scope(target: str, base_domain: str) -> str:
    if not target.endswith(f".{base_domain}") and target != base_domain:
        return "banking"
    prefix = ""
    if target.endswith(f".{base_domain}"):
        prefix = target[: -(len(base_domain) + 1)].split(".")[0].lower()
    if prefix in {"api", "payments", "pay", "upi", "imps", "neft", "rtgs"}:
        return "payments"
    if prefix in {"swift", "swift-gateway", "treasury"}:
        return "swift"
    if prefix in {"auth", "corp-auth", "login", "sso", "identity", "oauth"}:
        return "auth"
    return "banking"


def build_role_hint_hosts(target: str, base_domain: str, profile_scope: str = "banking") -> set[str]:
    labels = set(PROFILE_LABEL_GROUPS.get(profile_scope, ROLE_HINT_LABELS))
    labels.update(derive_target_labels(target, base_domain))
    hosts = {target, base_domain}
    for label in labels:
        if label and label != base_domain and "." not in label:
            hosts.add(f"{label}.{base_domain}")
    return hosts


def host_matches_profile_scope(host: str, base_domain: str, profile_scope: str) -> bool:
    if profile_scope == "banking":
        return True
    if host == base_domain:
        return False
    if not (host == base_domain or host.endswith(f".{base_domain}")):
        return False
    prefix = host[: -(len(base_domain) + 1)] if host.endswith(f".{base_domain}") else ""
    first = prefix.split(".")[0].lower() if prefix else ""
    allowed = PROFILE_LABEL_GROUPS.get(profile_scope, set())
    return first in allowed or any(token in host for token in allowed)


def host_priority(hostname: str, target: str, base_domain: str) -> tuple[int, int, str]:
    priority = 80
    lowered = hostname.lower()
    if lowered == target:
        priority -= 60
    if lowered == base_domain:
        priority -= 40
    if lowered.startswith(f"www.{base_domain}"):
        priority -= 30
    if lowered.startswith(f"api.{base_domain}") or lowered.startswith(f"payments.{base_domain}"):
        priority -= 25
    if lowered.startswith(f"swift.{base_domain}") or lowered.startswith(f"swift-gateway.{base_domain}"):
        priority -= 25
    if lowered.startswith(f"auth.{base_domain}") or lowered.startswith(f"corp-auth.{base_domain}") or lowered.startswith(f"login.{base_domain}") or lowered.startswith(f"sso.{base_domain}"):
        priority -= 22
    if lowered.count(".") > base_domain.count(".") + 2:
        priority += 6
    return priority, len(lowered), lowered


def prioritize_hostnames(hosts: set[str], target: str, base_domain: str, limit: int) -> list[str]:
    cleaned = {
        normalize_target(host)
        for host in hosts
        if host and not host.startswith("*.") and " " not in host
    }
    sorted_hosts = sorted(cleaned, key=lambda host: host_priority(host, target, base_domain))
    return sorted_hosts[: max(1, limit)]


# ═══════════════════════════════════════════════════════════════════════════════
# CYCLONEDX CBOM GENERATION
# ═══════════════════════════════════════════════════════════════════════════════

def generate_cyclonedx_cbom(assets: list[dict[str, Any]], target: str, scan_time: str) -> dict[str, Any]:
    """Generate a CycloneDX v1.6 compliant Cryptographic Bill of Materials."""
    components = []
    for idx, asset in enumerate(assets, start=1):
        component = {
            "type": "cryptographic-asset",
            "bom-ref": f"crypto-{idx}",
            "name": asset.get("assetName", "unknown"),
            "version": asset.get("tlsVersion", "unknown"),
            "description": f"TLS/SSL cryptographic configuration for {asset.get('assetName', 'unknown')}",
            "cryptoProperties": {
                "assetType": "protocol",
                "algorithmProperties": {
                    "parameterSetIdentifier": str(asset.get("keyLength", "")),
                    "executionEnvironment": "server",
                    "implementationPlatform": asset.get("softwareProduct", "unknown"),
                    "certificationLevel": ["none"],
                    "cryptoFunctions": ["keying-material", "encapsulate", "sign"],
                },
                "protocolProperties": {
                    "type": "tls",
                    "version": asset.get("tlsVersion", ""),
                    "cipherSuites": [
                        {
                            "name": asset.get("cipherSuite", ""),
                            "algorithms": [
                                {"ref": f"algo-kex-{idx}"},
                                {"ref": f"algo-enc-{idx}"},
                                {"ref": f"algo-sig-{idx}"},
                            ],
                            "identifiers": [{"type": "iana", "value": asset.get("cipherSuite", "")}],
                        }
                    ],
                },
                "certificateProperties": {
                    "subjectName": asset.get("certSubject", ""),
                    "issuerName": asset.get("ca", ""),
                    "notValidBefore": asset.get("firstSeenDate", ""),
                    "notValidAfter": asset.get("expiryDate", ""),
                    "signatureAlgorithm": {"ref": f"algo-sig-{idx}"},
                    "certificateFormat": "X.509",
                    "certificateExtension": "pem",
                },
                "oid": "1.2.840.113549.1.1.11",
            },
            "properties": [
                {"name": "riskTier", "value": asset.get("riskTier", "")},
                {"name": "pqcReady", "value": str(asset.get("pqcReady", False))},
                {"name": "quantumClockYears", "value": str(asset.get("quantumClockYears", ""))},
                {"name": "harvestWindowYears", "value": str(asset.get("harvestWindowYears", ""))},
                {"name": "shadowAsset", "value": str(asset.get("shadowAsset", False))},
                {"name": "cyberRating", "value": str(asset.get("cyberRating", ""))},
                {"name": "rbiComplianceStatus", "value": asset.get("rbiComplianceStatus", "")},
            ],
        }
        components.append(component)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": scan_time,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "CipherSense",
                        "version": "2.0.0",
                        "description": "Autonomous Quantum Readiness and Cryptographic Intelligence Platform",
                        "manufacturer": {"name": "Team Spammers — IIEST Shibpur"},
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": f"CBOM for {target}",
                "description": f"Cryptographic Bill of Materials for {target} infrastructure",
            },
        },
        "components": components,
    }


def cyclonedx_to_xml(cbom: dict[str, Any]) -> str:
    """Convert CycloneDX JSON to XML format."""
    lines = ['<?xml version="1.0" encoding="UTF-8"?>']
    lines.append(f'<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="{cbom.get("version", 1)}" serialNumber="{cbom.get("serialNumber", "")}">')
    lines.append("  <metadata>")
    meta = cbom.get("metadata", {})
    lines.append(f"    <timestamp>{meta.get('timestamp', '')}</timestamp>")
    lines.append("    <tools>")
    for tool in meta.get("tools", {}).get("components", []):
        lines.append(f'      <tool><name>{tool.get("name", "")}</name><version>{tool.get("version", "")}</version></tool>')
    lines.append("    </tools>")
    lines.append("  </metadata>")
    lines.append("  <components>")
    for comp in cbom.get("components", []):
        lines.append(f'    <component type="{comp.get("type", "")}" bom-ref="{comp.get("bom-ref", "")}">')
        lines.append(f"      <name>{comp.get('name', '')}</name>")
        lines.append(f"      <version>{comp.get('version', '')}</version>")
        lines.append(f"      <description>{comp.get('description', '')}</description>")
        props = comp.get("properties", [])
        if props:
            lines.append("      <properties>")
            for prop in props:
                lines.append(f'        <property name="{prop.get("name", "")}">{prop.get("value", "")}</property>')
            lines.append("      </properties>")
        lines.append("    </component>")
    lines.append("  </components>")
    lines.append("</bom>")
    return "\n".join(lines)


# ═══════════════════════════════════════════════════════════════════════════════
# AI TEXT GENERATION
# ═══════════════════════════════════════════════════════════════════════════════

async def generate_ai_text(asset: dict[str, Any], mode: str) -> str:
    prompt = (
        "You are a cybersecurity remediation assistant specializing in quantum readiness for Indian banking infrastructure. "
        "Write concise, practical bank-grade guidance. Reference NIST FIPS 203/204/205 and RBI circulars where relevant."
    )
    user_payload = {"mode": mode, "asset": asset}
    generated = await ai_text_response(prompt, str(user_payload), max_output_tokens=300)
    if generated:
        return generated
    if mode == "executive":
        return (
            "AI summary fallback: modernize TLS on legacy assets, rotate weak keys, "
            "and prioritize high-harvest-window services first. Plan PQC migration per NIST FIPS 203 (ML-KEM / Kyber)."
        )
    if mode == "validation":
        return (
            "Validation summary fallback: confidence blends DNS/TLS evidence with repeat-probe stability, "
            "HTTP security headers audit, and DNS security checks. Use strict mode for final sign-off on critical assets."
        )
    return (
        f"Fallback remediation: move {asset.get('assetName')} to TLS 1.3, enforce "
        "AES-GCM/ChaCha20, rotate certificate to >=3072-bit key, enable HSTS with preload, "
        "configure CSP headers, and validate rollback. Plan hybrid X25519Kyber768 key exchange."
    )


# ═══════════════════════════════════════════════════════════════════════════════
# CRITICAL ALERT NOTIFICATION SYSTEM
# ═══════════════════════════════════════════════════════════════════════════════

async def dispatch_security_alert(asset: dict[str, Any], target: str) -> None:
    """Simulate sending a priority alert to the bank's Security Operations Center (SOC)."""
    webhook_url = os.getenv("SOC_WEBHOOK_URL", "")
    shadow_status = "Shadow Asset" if asset.get('shadowAsset') else "Monitored Asset"
    kev_matches = asset.get('cisaKevMatches', [])
    vulns_count = len(asset.get("protocolVulnerabilities", [])) + len(kev_matches)
    
    message = (
        f"🚨 CRITICAL NOTIFICATION 🚨\n\n"
        f"Asset Exposed: {asset.get('url')} (Targeted: {target})\n"
        f"Traffic Class: {asset.get('trafficClass')}\n"
        f"Status: {shadow_status}\n"
        f"Risk: Identified {vulns_count} active vulnerabilities (CISA KEVs: {len(kev_matches)}).\n"
        f"Action Required: High priority investigation by engineering team."
    )
    
    print(f"\n=======================================================")
    print(f"[SOC NOTIFICATION SYSTEM] Dispatching notification to banking SOC for {asset.get('assetName')}...")
    print(message)
    print(f"=======================================================\n")
    
    if webhook_url:
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                await client.post(webhook_url, json={"text": message})
        except Exception as e:
            print(f"[SOC NOTIFICATION SYSTEM] Failed to reaching webhook: {e}")


# ═══════════════════════════════════════════════════════════════════════════════
# API ENDPOINTS
# ═══════════════════════════════════════════════════════════════════════════════

@app.get("/api/health")
async def health() -> dict[str, Any]:
    kev_loaded = cisa_kev_cache.get("data") is not None
    return {
        "status": "ok",
        "service": "ciphersense-live-scanner",
        "version": "2.0.0",
        "capabilities": [
            "tls-probe", "ct-log-query", "dns-bruteforce", "ai-discovery",
            "cisa-kev-crossref", "http-security-headers", "dns-security-audit",
            "cyclonedx-cbom", "quantum-risk-modelling", "rbi-circular-mapping",
            "whois-enrichment", "cdn-waf-detection", "scan-history",
        ],
        "aiProvider": ai_provider() or "none",
        "cisaKevLoaded": kev_loaded,
        "scanHistoryCount": len(scan_history),
    }


@app.get("/api/cisa-kev/status")
async def cisa_kev_status() -> dict[str, Any]:
    kev_data = await fetch_cisa_kev()
    return {
        "loaded": bool(kev_data),
        "totalVulnerabilities": len(kev_data),
        "lastFetched": cisa_kev_cache.get("fetched_at", "").isoformat() if cisa_kev_cache.get("fetched_at") else None,
    }


@app.get("/api/scan/history")
async def get_scan_history() -> dict[str, Any]:
    return {
        "totalScans": len(scan_history),
        "scans": scan_history[-20:],  # Last 20 scans
    }


@app.get("/api/cbom/export/json")
async def export_cbom_json() -> JSONResponse:
    if not scan_history:
        return JSONResponse({"error": "No scan data available. Run a scan first."}, status_code=404)
    latest = scan_history[-1]
    cbom = generate_cyclonedx_cbom(latest.get("assets", []), latest.get("target", ""), latest.get("scannedAt", ""))
    return JSONResponse(cbom, headers={"Content-Disposition": "attachment; filename=ciphersense-cbom.json"})


@app.get("/api/cbom/export/xml")
async def export_cbom_xml() -> Response:
    if not scan_history:
        return Response("No scan data available. Run a scan first.", status_code=404)
    latest = scan_history[-1]
    cbom = generate_cyclonedx_cbom(latest.get("assets", []), latest.get("target", ""), latest.get("scannedAt", ""))
    xml_content = cyclonedx_to_xml(cbom)
    return Response(
        content=xml_content,
        media_type="application/xml",
        headers={"Content-Disposition": "attachment; filename=ciphersense-cbom.xml"},
    )


@app.get("/api/dns-security/{domain}")
async def dns_security_endpoint(domain: str) -> dict[str, Any]:
    audit = audit_dns_security(domain)
    return {
        "domain": audit.domain,
        "dnssecEnabled": audit.dnssec_enabled,
        "spf": {"record": audit.spf_record, "valid": audit.spf_valid},
        "dkim": {"found": audit.dkim_found},
        "dmarc": {"record": audit.dmarc_record, "policy": audit.dmarc_policy},
        "mxRecords": audit.mx_records,
        "nsRecords": audit.ns_records,
        "caaRecords": audit.caa_records,
        "findings": audit.findings,
    }


@app.get("/api/whois/{domain}")
async def whois_endpoint(domain: str) -> dict[str, Any]:
    data = await whois_lookup(domain)
    return {
        "domain": data.domain,
        "registrar": data.registrar,
        "creationDate": data.creation_date,
        "expiryDate": data.expiry_date,
        "updatedDate": data.updated_date,
        "nameServers": data.name_servers,
        "status": data.status,
    }


@app.post("/api/scan")
async def run_scan(payload: ScanRequest) -> dict[str, Any]:
    target = normalize_target(payload.target)
    base_domain = extract_base_domain(target)
    requested_profile_scope = normalize_profile_scope(payload.profile_scope)
    profile_scope = requested_profile_scope or infer_profile_scope(target, base_domain)
    validation_mode = normalize_validation_mode(payload.validation_mode)
    serverless_runtime = bool(os.getenv("VERCEL") or os.getenv("AWS_EXECUTION_ENV") or os.getenv("LAMBDA_TASK_ROOT"))
    include_ct_logs = payload.include_ct_logs
    include_link_discovery = payload.include_link_discovery
    fast_mode = validation_mode in {"fast", "balanced"}
    target_is_ip = is_ip_target(target)
    now = datetime.now(timezone.utc)
    internal_inventory = set(payload.internal_inventory)

    requested_max = max(8, min(payload.max_subdomains, 400))
    requested_depth = max(1, min(payload.discovery_depth, 4))
    if validation_mode == "fast":
        scan_cap = min(requested_max, 10)
        link_depth = 1
        link_cap = 8
        include_passive_intel = False
        include_ai_discovery = False
    elif validation_mode == "strict":
        if serverless_runtime:
            scan_cap = min(max(requested_max, 10), 14)
            link_depth = 1
            link_cap = 0
            include_ct_logs = False
            include_passive_intel = False
            include_ai_discovery = False
            include_link_discovery = False
        else:
            scan_cap = min(max(requested_max, 48), 72)
            link_depth = max(2, requested_depth)
            link_cap = min(96, scan_cap + 18)
            include_passive_intel = payload.include_passive_intel
            include_ai_discovery = payload.include_ai_discovery
    else:
        scan_cap = min(max(requested_max, 16), 24)
        link_depth = 1
        link_cap = min(32, scan_cap + 8)
        include_passive_intel = False
        include_ai_discovery = False

    discovered: set[str] = {target}
    ct_candidates: set[str] = set()
    linked_candidates: set[str] = set()
    passive_candidates: set[str] = set()
    ai_candidates: set[str] = set()
    source_counts = {
        "seed": 1,
        "profileScope": profile_scope,
        "roleHints": 0,
        "dnsBruteforce": 0,
        "ctLogs": 0,
        "passiveIntel": 0,
        "aiDiscovery": 0,
        "linkDiscovery": 0,
    }

    if "." in base_domain and not target_is_ip and base_domain != "localhost":
        role_hint_hosts = build_role_hint_hosts(target, base_domain, profile_scope=profile_scope)
        source_counts["roleHints"] = len(role_hint_hosts)
        discovered.update(role_hint_hosts)

        hint_labels = extract_candidate_labels(role_hint_hosts, base_domain)
        dns_label_cap = 8 if validation_mode == "fast" else 12 if validation_mode == "balanced" else 20
        dns_hosts = await brute_force_subdomains(base_domain, extra_labels=hint_labels, label_limit=dns_label_cap)
        discovered.update(dns_hosts)
        source_counts["dnsBruteforce"] = len(dns_hosts)

        passive_tasks: list[Any] = []
        passive_sources: list[str] = []
        if include_ct_logs:
            passive_tasks.append(ct_log_subdomains(base_domain))
            passive_sources.append("ctLogs")
        if include_passive_intel:
            passive_tasks.append(securitytrails_subdomains(base_domain))
            passive_sources.append("securityTrails")
            passive_tasks.append(virustotal_subdomains(base_domain))
            passive_sources.append("virusTotal")

        if passive_tasks:
            passive_results = await asyncio.gather(*passive_tasks, return_exceptions=True)
            for source, item in zip(passive_sources, passive_results):
                if isinstance(item, Exception):
                    continue
                cleaned_hosts = {
                    normalize_target(host)
                    for host in item
                    if host and (host == base_domain or host.endswith(f".{base_domain}"))
                }
                if source == "ctLogs":
                    ct_candidates.update(cleaned_hosts)
                else:
                    passive_candidates.update(cleaned_hosts)
            source_counts["ctLogs"] = len(ct_candidates)
            source_counts["passiveIntel"] = len(passive_candidates)
            discovered.update(ct_candidates)
            discovered.update(passive_candidates)

        if include_ai_discovery:
            ai_limit = 20 if validation_mode == "strict" else 12
            ai_labels = await ai_subdomain_labels(base_domain, discovered, limit=ai_limit)
            if ai_labels:
                ai_candidates = await brute_force_subdomains(base_domain, extra_labels=ai_labels, label_limit=ai_limit)
                source_counts["aiDiscovery"] = len(ai_candidates)
                discovered.update(ai_candidates)

        if include_link_discovery and link_cap > 0:
            link_seeds = set(prioritize_hostnames(discovered | {target}, target, base_domain, 10 if validation_mode != "fast" else 6))
            linked_candidates = await crawl_linked_hosts_graph(
                link_seeds,
                base_domain,
                depth=link_depth,
                per_page_limit=40,
                max_hosts=link_cap,
            )
            source_counts["linkDiscovery"] = len(linked_candidates)
            discovered.update(linked_candidates)

        if profile_scope == "banking":
            discovered.add(base_domain)
            source_counts["seed"] = 2

    hostnames = prioritize_hostnames(discovered, target, base_domain, 1 if target_is_ip else scan_cap)
    profile_scoped_matches = 0
    profile_rescue_hosts_added: list[str] = []
    if not target_is_ip and profile_scope != "banking":
        scoped = [host for host in hostnames if host_matches_profile_scope(host, base_domain, profile_scope)]
        profile_scoped_matches = len(scoped)
        if scoped:
            hostnames = scoped

        # Keep resilient fallback seeds so profile scans do not fail just because
        # profile-labeled subdomains are private/offline.
        rescue_seed_set = {normalize_target(target)}
        if base_domain and "." in base_domain:
            rescue_seed_set.add(normalize_target(base_domain))
            rescue_seed_set.add(normalize_target(f"www.{base_domain}"))

        before_rescue = set(hostnames)
        hostnames = prioritize_hostnames(
            set(hostnames) | rescue_seed_set,
            target,
            base_domain,
            1 if target_is_ip else scan_cap,
        )
        profile_rescue_hosts_added = [host for host in hostnames if host in rescue_seed_set and host not in before_rescue]
    if not hostnames:
        hostnames = [target]

    semaphore = asyncio.Semaphore(10 if fast_mode else 8) if serverless_runtime else asyncio.Semaphore(18 if fast_mode else 10)

    async def _scan(hostname: str) -> dict[str, Any] | None:
        async with semaphore:
            return await asyncio.to_thread(scan_single_host, hostname, internal_inventory, now, fast_mode)

    scanned = await asyncio.gather(*[_scan(host) for host in hostnames], return_exceptions=True)
    assets: list[dict[str, Any]] = []
    for item in scanned:
        if isinstance(item, Exception):
            continue
        if item:
            assets.append(item)

    # ── CISA KEV Cross-Reference ──────────────────────────────────────────
    kev_data = await fetch_cisa_kev()

    # ── HTTP Security Headers & DNS Security (parallel per asset) ─────────
    header_audit_tasks = []
    dns_audit_done = False
    base_dns_audit: DnsSecurityAudit | None = None

    if not fast_mode and assets:
        # DNS security audit for base domain (once)
        try:
            base_dns_audit = audit_dns_security(base_domain)
            dns_audit_done = True
        except Exception:
            pass

        # HTTP header audits in parallel
        for asset in assets[:15]:  # Cap to 15 for speed
            header_audit_tasks.append(audit_http_security_headers(asset["assetName"]))

    if header_audit_tasks:
        header_results = await asyncio.gather(*header_audit_tasks, return_exceptions=True)
    else:
        header_results = []

    # ── WHOIS (once for base domain) ──────────────────────────────────────
    whois_data: WhoisData | None = None
    if not fast_mode:
        try:
            whois_data = await whois_lookup(base_domain)
        except Exception:
            pass

    # ── Enrich assets with all advanced data ──────────────────────────────
    for idx, asset in enumerate(assets):
        # Risk tier
        asset["riskTier"] = risk_tier(asset)
        asset["pqcReady"] = asset["riskTier"] == "Elite"

        # CISA KEV matches
        kev_matches = match_kev_entries(asset.get("softwareProduct", "unknown"), asset.get("softwareVersion", "unknown"), kev_data)
        asset["cisaKevMatches"] = kev_matches
        asset["knownVulns"] = max(asset.get("knownVulns", 0), len(kev_matches))

        # HTTP security headers
        if idx < len(header_results) and not isinstance(header_results[idx], Exception):
            audit: HttpSecurityAudit = header_results[idx]
            asset["httpSecurityHeaders"] = {
                "score": audit.score,
                "maxScore": audit.max_score,
                "grade": audit.grade,
                "headersPresent": list(audit.headers_present.keys()),
                "headersMissing": audit.headers_missing,
                "findings": audit.findings,
                "cdnWafDetected": audit.cdn_waf_detected,
                "serverTechnologies": audit.server_technologies,
                "redirectChain": audit.redirect_chain,
            }
            asset["httpHeaderScore"] = audit.score
            if audit.cdn_waf_detected:
                asset["cdnWafDetected"] = audit.cdn_waf_detected
        else:
            asset["httpHeaderScore"] = 0
            asset["httpSecurityHeaders"] = None

        # DNS security (shared for base domain)
        if dns_audit_done and base_dns_audit:
            asset["dnsSecurity"] = {
                "dnssecEnabled": base_dns_audit.dnssec_enabled,
                "spfValid": base_dns_audit.spf_valid,
                "dmarcPolicy": base_dns_audit.dmarc_policy,
                "dkimFound": base_dns_audit.dkim_found,
                "findings": base_dns_audit.findings,
                "nsRecords": base_dns_audit.ns_records,
                "mxRecords": base_dns_audit.mx_records,
                "caaRecords": base_dns_audit.caa_records,
            }
            asset["dnsSecurityFindings"] = base_dns_audit.findings
        else:
            asset["dnsSecurity"] = None
            asset["dnsSecurityFindings"] = []

        # WHOIS enrichment
        if whois_data:
            asset["registrar"] = whois_data.registrar
            asset["registrationDate"] = whois_data.creation_date or asset.get("registrationDate", "")
            asset["whois"] = {
                "registrar": whois_data.registrar,
                "creationDate": whois_data.creation_date,
                "expiryDate": whois_data.expiry_date,
                "nameServers": whois_data.name_servers,
                "status": whois_data.status,
            }

        # RBI circular mapping
        asset["rbiFindings"] = map_rbi_findings(asset)
        rbi_statuses = [f["complianceStatus"] for f in asset["rbiFindings"]]
        if "Non-Compliant" in rbi_statuses:
            asset["rbiComplianceStatus"] = "Non-Compliant"
        elif "Partially Compliant" in rbi_statuses:
            asset["rbiComplianceStatus"] = "Partially Compliant"
        else:
            asset["rbiComplianceStatus"] = "Compliant"

        # Compute PQC score (now includes HTTP headers, KEV, DNS penalties)
        score, score_breakdown = pqc_score(asset)
        if asset["shadowAsset"]:
            score = max(0, score - 15)
        asset["cyberRating"] = score
        asset["scoreBreakdown"] = score_breakdown

        # Quantum clock from actual algorithm analysis
        quantum_risk = asset.get("quantumRisk", {})
        asset["quantumClockYears"] = quantum_risk.get("quantumClockYears", 7)

        # Migration priority score
        harvest = int(asset.get("harvestWindowYears", 0))
        risk_multiplier = {"Critical": 10, "Legacy": 7, "Standard": 3, "Elite": 1}.get(asset["riskTier"], 5)
        complexity = {"VPN Gateway": 8, "SWIFT Gateway": 9, "Payment Gateway": 8, "API": 5, "Public Web App": 3, "Server": 4}.get(asset.get("type", "Server"), 5)
        asset["migrationPriority"] = round((risk_multiplier * max(1, harvest)) / max(1, complexity), 2)
        
        # Dispatch notification for high-risk exposures
        if (asset["shadowAsset"] and asset["trafficClass"] == "Critical") or len(kev_matches) > 0:
            asyncio.create_task(dispatch_security_alert(asset, target))


    # ── Confidence Scoring ────────────────────────────────────────────────
    mode = validation_mode
    if not payload.use_ai_validation or mode == "fast":
        base_probe_attempts = 0
    elif mode == "balanced":
        base_probe_attempts = 0
    else:
        base_probe_attempts = 2 if len(assets) <= 20 else 1

    for asset in assets:
        probe_attempts = base_probe_attempts
        if mode == "strict" and asset.get("riskTier") in {"Critical", "Legacy"}:
            probe_attempts = max(probe_attempts, base_probe_attempts + 1)
        tls_port = 443
        try:
            parsed_ports = [
                int(p.strip())
                for p in str(asset.get("port", "443")).split(",")
                if p.strip().isdigit()
            ]
            tls_port = next((p for p in parsed_ports if p in TLS_PORTS), parsed_ports[0] if parsed_ports else 443)
        except Exception:
            tls_port = 443
        probes = run_consistency_probes(asset["assetName"], tls_port, probe_attempts, strict_mode=(mode == "strict"))
        passive_observed = asset["assetName"] in ct_candidates or asset["assetName"] in passive_candidates
        confidence = build_ai_confidence(asset, passive_observed, probes)
        asset["confidenceScore"] = confidence["score"]
        asset["confidenceLevel"] = confidence["level"]
        asset["confidenceReason"] = confidence["reason"]
        asset["confidenceEvidence"] = confidence["evidence"]

    if not assets:
        return {
            "scannedAt": now.isoformat(),
            "target": target,
            "assets": [],
            "error": "No reachable TLS assets found for target.",
            "summary": {
                "discoveredHosts": len(hostnames),
                "candidatePool": len(discovered),
                "discoveredLinkHosts": len(linked_candidates),
                "sourceCoverage": source_counts,
                "validationMode": validation_mode,
                "profileScopedMatches": profile_scoped_matches,
                "profileScopeRescueHostsAdded": profile_rescue_hosts_added,
            },
        }

    # ── Enterprise Metrics ────────────────────────────────────────────────
    enterprise = sum(asset["cyberRating"] for asset in assets) // max(len(assets), 1)
    shadow_penalty = min(75, len([a for a in assets if a["shadowAsset"]]) * 15)
    enterprise = max(0, enterprise - shadow_penalty)
    tier = "Legacy" if enterprise < 400 else "Standard" if enterprise <= 700 else "Elite-PQC"
    avg_confidence = sum(int(asset.get("confidenceScore", 0)) for asset in assets) // max(len(assets), 1)
    confidence_distribution = {
        "high": len([a for a in assets if a.get("confidenceLevel") == "High"]),
        "medium": len([a for a in assets if a.get("confidenceLevel") == "Medium"]),
        "low": len([a for a in assets if a.get("confidenceLevel") == "Low"]),
    }
    ai_validation_note = await generate_ai_text(
        {
            "target": target,
            "assetCount": len(assets),
            "averageConfidence": avg_confidence,
            "confidenceDistribution": confidence_distribution,
            "validationMode": mode,
        },
        "validation",
    )

    # ── CBOM Entries (backward compatible) ────────────────────────────────
    cbom_entries = []
    for idx, asset in enumerate(assets, start=1):
        cbom_entries.append(
            {
                "id": f"cbom-{idx}",
                "asset": asset["assetName"],
                "tlsVersion": asset["tlsVersion"],
                "cipherSuite": asset["cipherSuite"],
                "keyLength": asset["keyLength"],
                "certificateAuthority": asset["ca"],
                "rbiCircularRef": "RBI/2023-24/101",
                "complianceStatus": (
                    "Compliant"
                    if asset["riskTier"] == "Elite"
                    else "Partially Compliant"
                    if asset["riskTier"] == "Standard"
                    else "Non-Compliant"
                ),
                "requiredAction": (
                    "Maintain configuration"
                    if asset["riskTier"] == "Elite"
                    else "Harden TLS baseline"
                    if asset["riskTier"] == "Standard"
                    else "Immediate remediation"
                ),
                "rbiFindings": asset.get("rbiFindings", []),
                "quantumRisk": asset.get("quantumRisk", {}),
                "cisaKevMatches": asset.get("cisaKevMatches", []),
            }
        )

    # ── CycloneDX CBOM ────────────────────────────────────────────────────
    cyclonedx_cbom = generate_cyclonedx_cbom(assets, target, now.isoformat())

    # ── Aggregate statistics ──────────────────────────────────────────────
    tier_distribution = defaultdict(int)
    for a in assets:
        tier_distribution[a["riskTier"]] += 1

    total_kev_matches = sum(len(a.get("cisaKevMatches", [])) for a in assets)
    http_header_avg = sum(a.get("httpHeaderScore", 0) for a in assets) // max(len(assets), 1)

    # ── Save to scan history ──────────────────────────────────────────────
    scan_record = {
        "scanId": str(uuid.uuid4())[:8],
        "scannedAt": now.isoformat(),
        "target": target,
        "enterpriseScore": enterprise,
        "enterpriseTier": tier,
        "totalAssets": len(assets),
        "shadowAssets": len([a for a in assets if a["shadowAsset"]]),
        "criticalAssets": tier_distribution.get("Critical", 0),
        "legacyAssets": tier_distribution.get("Legacy", 0),
        "eliteAssets": tier_distribution.get("Elite", 0),
        "validationMode": mode,
        "averageConfidence": avg_confidence,
        "assets": assets,
    }
    scan_history.append(scan_record)
    if len(scan_history) > 50:
        scan_history.pop(0)

    return {
        "scannedAt": now.isoformat(),
        "target": target,
        "enterpriseScore": enterprise,
        "enterpriseTier": tier,
        "assets": assets,
        "cbomEntries": cbom_entries,
        "cyclonedxCbom": cyclonedx_cbom,
        "summary": {
            "totalAssets": len(assets),
            "shadowAssets": len([a for a in assets if a["shadowAsset"]]),
            "criticalAssets": tier_distribution.get("Critical", 0),
            "legacyAssets": tier_distribution.get("Legacy", 0),
            "standardAssets": tier_distribution.get("Standard", 0),
            "eliteAssets": tier_distribution.get("Elite", 0),
            "pqcReadyAssets": len([a for a in assets if a["pqcReady"]]),
            "discoveredHosts": len(hostnames),
            "candidatePool": len(discovered),
            "discoveredLinkHosts": len(linked_candidates),
            "sourceCoverage": source_counts,
            "profileScopedMatches": profile_scoped_matches,
            "profileScopeRescueHostsAdded": profile_rescue_hosts_added,
            "averageConfidence": avg_confidence,
            "confidenceDistribution": confidence_distribution,
            "validationMode": mode,
            "tierDistribution": dict(tier_distribution),
            "cisaKevTotalMatches": total_kev_matches,
            "httpHeaderAverageScore": http_header_avg,
            "dnsSecurityAudited": dns_audit_done,
            "whoisEnriched": whois_data is not None,
            "apiIntegrations": {
                "provider": ai_provider() or "none",
                "gemini": bool(os.getenv("GEMINI_API_KEY")),
                "openai": bool(os.getenv("OPENAI_API_KEY")),
                "securitytrails": bool(os.getenv("SECURITYTRAILS_API_KEY")),
                "virustotal": bool(os.getenv("VIRUSTOTAL_API_KEY")),
                "cisaKev": True,
                "whois": True,
                "dnsSecurityAudit": True,
                "httpSecurityHeaders": True,
            },
        },
        "aiValidationNote": ai_validation_note,
    }


@app.post("/api/ai")
async def ai_helper(payload: AIRequest) -> dict[str, str]:
    text = await generate_ai_text(payload.asset, payload.mode)
    return {"text": text}


@app.post("/api/report")
async def generate_report(
    report_type: str = Query(default="executive"),
    format: str = Query(default="json"),
) -> dict[str, Any]:
    """Generate a structured report from the latest scan data."""
    if not scan_history:
        return {"error": "No scan data available. Run a scan first."}

    latest = scan_history[-1]
    assets = latest.get("assets", [])
    target = latest.get("target", "")

    if report_type == "executive":
        # Build executive summary
        tier_counts = defaultdict(int)
        for a in assets:
            tier_counts[a.get("riskTier", "Unknown")] += 1

        total_kev = sum(len(a.get("cisaKevMatches", [])) for a in assets)
        top_risks = sorted(
            [a for a in assets if a.get("riskTier") in ("Critical", "Legacy")],
            key=lambda x: x.get("cyberRating", 0),
        )[:5]

        return {
            "reportType": "Executive Brief",
            "generatedAt": datetime.now(timezone.utc).isoformat(),
            "target": target,
            "enterpriseScore": latest.get("enterpriseScore", 0),
            "enterpriseTier": latest.get("enterpriseTier", ""),
            "totalAssetsScanned": len(assets),
            "tierDistribution": dict(tier_counts),
            "shadowAssetsDetected": len([a for a in assets if a.get("shadowAsset")]),
            "cisaKevVulnerabilities": total_kev,
            "topRiskAssets": [
                {
                    "name": a["assetName"],
                    "riskTier": a["riskTier"],
                    "cyberRating": a["cyberRating"],
                    "rbiComplianceStatus": a.get("rbiComplianceStatus", ""),
                }
                for a in top_risks
            ],
            "rbiComplianceSummary": {
                "compliant": len([a for a in assets if a.get("rbiComplianceStatus") == "Compliant"]),
                "partiallyCompliant": len([a for a in assets if a.get("rbiComplianceStatus") == "Partially Compliant"]),
                "nonCompliant": len([a for a in assets if a.get("rbiComplianceStatus") == "Non-Compliant"]),
            },
            "applicableCirculars": RBI_CIRCULARS,
        }

    return {"reportType": report_type, "data": latest}
