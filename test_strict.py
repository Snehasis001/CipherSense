import httpx

r = httpx.post("http://127.0.0.1:8000/api/scan", json={
    "target": "pnbindia.in",
    "validation_mode": "strict",
    "use_ai_validation": True,
    "include_ct_logs": False,
    "include_link_discovery": True,
    "include_passive_intel": False,                  
    "include_ai_discovery": True,
    "max_subdomains": 18
}, timeout=90)

print(r.status_code)
d = r.json()
if "error" in d:
    print("Error:", d["error"])
else:
    print(d.get("summary", {}))
