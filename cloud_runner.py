import os, glob, json, time, subprocess, urllib.request, ipaddress, socket
from urllib.parse import urlparse
from datetime import datetime

GEMINI_KEY = os.environ["GEMINI_API_KEY"]
GIST_ID = os.environ["GIST_ID"]
GIST_TOKEN = os.environ["GIST_TOKEN"]

# রানটাইমে অস্থায়ী কনফিগ তৈরি (সার্ভারে সেভ থাকবে না)
with open("workers_config.json", "w", encoding="utf-8") as f:
    json.dump({
        "gemini_api_key": GEMINI_KEY,
        "gemini_model": "gemini-3.5-flash-lite",
        "webhook_url": "https://hunter.ifree.page/receive_report.php",
        "webhook_secret": "cloud-run"
    }, f)

GIST_URL = f"https://api.github.com/gists/{GIST_ID}"
HEADERS = {
    "Authorization": f"Bearer {GIST_TOKEN}", "User-Agent": "ApexSOC-Cloud",
    "Accept": "application/vnd.github+json", "Content-Type": "application/json"
}

def is_public(url):
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(urlparse(url).hostname))
        return not (ip.is_private or ip.is_loopback or ip.is_link_local)
    except Exception:
        return False

req = urllib.request.Request(GIST_URL, headers=HEADERS, method="GET")
with urllib.request.urlopen(req, timeout=15) as r:
    gist_data = json.loads(r.read().decode("utf-8"))

scopes_raw = gist_data.get("files", {}).get("scopes.json", {}).get("content", "[]")
active_urls = [s["url"] for s in json.loads(scopes_raw) if s.get("active") and s.get("url")]

if not active_urls:
    print("ℹ️ No active scopes in Gist. Exiting cleanly.")
    exit(0)

os.makedirs("reports_out", exist_ok=True)
all_findings, summaries = [], []

for url in active_urls:
    if not is_public(url): continue
    print(f"🔎 Cloud Scanning: {url}")
    subprocess.run(["go", "run", "recon_worker.go", "-url", url], check=False)
    files = sorted(glob.glob("reports_out/go_soc_*.json"), key=os.path.getmtime, reverse=True)
    if files:
        rep = json.load(open(files[0], "r", encoding="utf-8"))
        rf = rep.get("raw_findings", {})
        if rf.get("summary"): summaries.append(f"[{url}] {rf['summary']}")
        for f in rf.get("findings", []):
            if isinstance(f, dict):
                f["location"] = f"{url} -> {f.get('location', '')}"
                all_findings.append(f)

for i, f in enumerate(all_findings, 1): f["id"] = f"CLD-{i:03d}"
sev_w = {"Critical": 25, "High": 15, "Medium": 8, "Low": 3, "Info": 0}
risk = min(100, sum(sev_w.get(f.get("severity", "Info"), 0) for f in all_findings))

unified = {
    "source": "Cloud-24x7-SOC",
    "target": ", ".join(active_urls)[:180],
    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    "report_markdown": " | ".join(summaries) or "Cloud scan complete.",
    "raw_findings": {"summary": " | ".join(summaries), "risk_score": risk, "findings": all_findings}
}

patch = json.dumps({"files": {"latest_soc_report.json": {"content": json.dumps(unified, indent=2)}}}).encode("utf-8")
urllib.request.urlopen(urllib.request.Request(GIST_URL, data=patch, headers=HEADERS, method="PATCH"), timeout=20)
print(f"🚀 Cloud Engine finished & synced {len(all_findings)} findings to Dashboard!")