import os, glob, json, time, subprocess, urllib.request, ipaddress, socket
from urllib.parse import urlparse

CFG = json.load(open("workers_config.json", "r", encoding="utf-8"))
GIST_URL = f"https://api.github.com/gists/{CFG['gist_id']}"
HEADERS = {
    "Authorization": f"Bearer {CFG['gist_token']}",
    "User-Agent": "ApexSOC-Bridge",
    "Accept": "application/vnd.github+json",
    "Content-Type": "application/json"
}
LAST_SCAN = {}

def is_public_url(url):
    try:
        host = urlparse(url).hostname
        ip = ipaddress.ip_address(socket.gethostbyname(host))
        return not (ip.is_private or ip.is_loopback or ip.is_link_local)
    except Exception:
        return False

def get_active_scopes():
    req = urllib.request.Request(GIST_URL, headers=HEADERS, method="GET")
    with urllib.request.urlopen(req, timeout=15) as r:
        data = json.loads(r.read().decode("utf-8"))
    raw = data.get("files", {}).get("scopes.json", {}).get("content", "[]")
    return [s["url"] for s in json.loads(raw) if s.get("active") and s.get("url")]

def push_report_to_gist(report_json_str):
    body = json.dumps({"files": {"latest_soc_report.json": {"content": report_json_str}}}).encode("utf-8")
    req = urllib.request.Request(GIST_URL, data=body, headers=HEADERS, method="PATCH")
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.status in (200, 201)

print("🌉 [ApexSOC Auto-Bridge] Watching Secret Gist for active scopes 24/7...")
while True:
    try:
        scopes = get_active_scopes()
        now = time.time()
        for url in scopes:
            if not is_public_url(url):
                print(f"⚠️ Blocked non-public URL: {url}")
                continue
            # নতুন স্কোপ হলে সাথে সাথেই, আর পুরনো হলে প্রতি ৫ মিনিটে (300s) স্ক্যান করবে
            if now - LAST_SCAN.get(url, 0) >= 300:
                print(f"\n🚀 New/Scheduled Scope Detected: {url}")
                subprocess.run(["go", "run", "recon_worker.go", "-url", url], check=False)
                files = sorted(glob.glob("reports_out/go_soc_*.json"), key=os.path.getmtime, reverse=True)
                if files:
                    rep_str = open(files[0], "r", encoding="utf-8").read()
                    if push_report_to_gist(rep_str):
                        print(f"✅ Pushed '{files[0]}' to Auto-Bridge! Dashboard will auto-sync in ~20s.")
                LAST_SCAN[url] = now
                time.sleep(5)
    except KeyboardInterrupt:
        print("\n🛑 Bridge Daemon stopped.")
        break
    except Exception as e:
        print("⚠️ Bridge poll warning:", e)
    time.sleep(20)