# CipherSense v2.0 — Autonomous Quantum Readiness Scanner

> **PNB CyberSecurity Hackathon 2026 | Team Spammers | IIEST Shibpur**

CipherSense is a 6-module quantum readiness platform purpose-built for Indian banking infrastructure. It autonomously discovers, classifies, and scores every public-facing cryptographic asset against post-quantum vulnerability using NIST FIPS 203/204/205 standards and auto-maps every finding to RBI cybersecurity circulars.

## 🏗️ Architecture

```
Domain/IP Input
      │
      ▼
┌─────────────────┐    ┌──────────────────┐    ┌──────────────────┐
│ Asset Discovery │───▶│  CBOM Generator  │───▶│  AI Risk Scoring │
│  (Multi-source) │    │  (CycloneDX 1.6) │    │  (Gemini / GPT)  │
└─────────────────┘    └──────────────────┘    └──────────────────┘
      │                                               │
      ▼                                               ▼
┌─────────────────┐    ┌──────────────────┐    ┌──────────────────┐
│  PQC Posture &  │───▶│  Reports & RBI   │◀──│  CISA KEV Cross  │
│  Cyber Rating   │    │  Circular Mapping│    │  Reference       │
└─────────────────┘    └──────────────────┘    └──────────────────┘
```

## ✨ v2.0 Advanced Capabilities

| Module | Description |
|--------|-------------|
| **Multi-Source Discovery** | DNS brute-force, CT logs (crt.sh), SecurityTrails, VirusTotal, AI-powered, link crawling |
| **TLS Deep Analysis** | Per-version probing (1.0→1.3), cipher strength, PFS detection, protocol vulnerability flags |
| **CISA KEV Integration** | Real-time cross-reference against CISA Known Exploited Vulnerabilities (free, no API key) |
| **HTTP Security Headers** | Full audit: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, etc. |
| **DNS Security Audit** | DNSSEC, SPF, DKIM, DMARC, CAA record verification |
| **CycloneDX v1.6 CBOM** | Standards-compliant Cryptographic Bill of Materials (JSON + XML) |
| **Quantum Risk Modelling** | Per-algorithm quantum timeline (RSA-2048: 2031, ECC-256: 2029, AES-256: 2060) |
| **RBI Circular Mapping** | Auto-maps every finding to specific RBI circulars with compliance status |
| **WHOIS Enrichment** | Domain registration data via RDAP |
| **CDN/WAF Detection** | Identifies Cloudflare, Akamai, AWS CloudFront, Imperva, etc. |
| **Shadow Asset Detection** | CT-log cross-reference against internal inventory with 3-tier confirmation |
| **Harvest Window Calculator** | HNDL exposure tracking — measures years of quantum-vulnerable traffic |
| **Quantum Clock™** | Per-asset countdown to quantum decryption based on detected algorithm |
| **AI Remediation** | Server-specific PQC migration configs via Gemini/GPT-4o |
| **Scan History** | In-memory history with trend analytics |
| **Migration Priority Queue** | Risk × exposure ÷ complexity ranking |
| **Cyber Rating (0–1000)** | Transparent scoring: TLS + Cipher + Cert + PQC + Headers – Penalties |

## 🚀 Quick Start

### One Terminal — Backend
```powershell
npm run backend
# Starts FastAPI on http://127.0.0.1:8000
```

### One Terminal — Frontend
```powershell
npm run dev
# Serves the CipherSense dashboard on http://127.0.0.1:5173
```

### Or Start Both
```powershell
npm run start:all
```

## 🔧 Configuration (.env)

```env
AI_PROVIDER=gemini
GEMINI_API_KEY=your-key-here
GEMINI_MODEL=gemini-2.0-flash
OPENAI_API_KEY=
SECURITYTRAILS_API_KEY=
VIRUSTOTAL_API_KEY=
ENABLE_GEO_LOOKUP=0
```

## 📡 API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/health` | Health check with capability list |
| POST | `/api/scan` | Full asset discovery + analysis |
| POST | `/api/ai` | AI-powered remediation generation |
| GET | `/api/scan/history` | Scan history (last 20 scans) |
| GET | `/api/cisa-kev/status` | CISA KEV catalog status |
| GET | `/api/cbom/export/json` | CycloneDX v1.6 CBOM (JSON) |
| GET | `/api/cbom/export/xml` | CycloneDX v1.6 CBOM (XML) |
| GET | `/api/dns-security/{domain}` | DNS security audit |
| GET | `/api/whois/{domain}` | WHOIS lookup |
| POST | `/api/report` | Generate structured report |

## 🏆 Innovation Differentiators

1. **Shadow Asset Detection** — Discovers assets unknown to the bank via CT log analysis
2. **Quantum Clock™** — Per-algorithm countdown to quantum vulnerability (NIST-referenced)
3. **HNDL Exposure Calculator** — Measures years of harvestable encrypted traffic
4. **CISA KEV Cross-Reference** — Real-time threat intelligence (no API key needed)
5. **HTTP Security Headers Audit** — Comprehensive header scoring with RBI mapping
6. **DNS Security Audit** — DNSSEC, SPF, DKIM, DMARC verification
7. **CycloneDX v1.6 CBOM** — Standards-compliant export ready for regulatory submission
8. **RBI Circular Auto-Mapping** — Every finding mapped to specific RBI circular references
9. **AI-Powered Remediation** — Server-specific PQC migration code generation
10. **Migration Priority Queue** — Risk-weighted prioritization for remediation scheduling

## 📋 Technology Stack

| Layer | Technology |
|-------|-----------|
| Scanner | Python 3.11, ssl, socket, dns.resolver, cryptography |
| Threat Intel | crt.sh API, CISA KEV, SecurityTrails, VirusTotal, RDAP |
| AI & Intel | Gemini 2.0 Flash / GPT-4.1 Mini, NIST PQC Algorithm Database |
| Backend | FastAPI, uvicorn, httpx, Pydantic |
| Frontend | HTML5, CSS3, JavaScript (single-page prototype) |
| CBOM | CycloneDX v1.6 compliant generation |
| Export | JSON, XML, CSV |

## 📊 Cyber Rating Formula

```
Enterprise Score (0–1000) = 
    TLS Security Score (0–250) +
    Cipher Strength Score (0–250) +
    Certificate Health Score (0–250) +
    PQC Readiness Score (0–250) +
    HTTP Header Bonus (0–30) –
    Shadow Asset Penalty (15 per asset, max 75) –
    Harvest Window Penalty (10 per year > 3 years) –
    CISA KEV Penalty (25 per match, max 50) –
    DNS Security Penalty (5 per finding)
```

## 📄 License

Confidential — PNB Cybersecurity Hackathon 2026 Submission
