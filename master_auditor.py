import os, re, json, time, argparse, subprocess, urllib.request, urllib.error
from datetime import datetime

with open("workers_config.json", "r", encoding="utf-8") as f:
    CFG = json.load(f)

EXTS = {".php", ".js", ".py", ".html", ".sql", ".go", ".ts", ".env", ".json", ".yml"}
SKIP = {".git", "node_modules", "vendor", "reports_out", "__pycache__"}

# ১১টি বাগ ক্লাসের প্রো-লেভেল স্ট্যাটিক সিগনেচার ইঞ্জিন
RULES_11 = {
    "SQL Injection": r"(mysql_query|mysqli_query|SELECT\s+.*\$|INSERT\s+.*\$|f['\"]SELECT\s+|cursor\.execute\s*\([^,]+%)",
    "NoSQL Injection": r"(\$where|\$ne|\$gt|\$regex|\.find\(\s*req\.(body|query)|\.findOne\(\s*req\.)",
    "XXE Injection": r"(LIBXML_NOENT|DOMDocument|SimpleXMLElement|xml\.etree|resolve_entities\s*=\s*True)",
    "XSS": r"(echo\s+\$_(GET|POST|REQUEST)|innerHTML|outerHTML|document\.write|dangerouslySetInnerHTML|\|safe\b)",
    "CSRF": r"(<form[^>]*method=['\"]post['\"]|csrf_exempt|disable_csrf)",
    "IDOR": r"(WHERE\s+id\s*=\s*\?|req\.params\.id|\$_(GET|POST)\[['\"]id['\"]\])",
    "Broken Authentication": r"(md5\(|sha1\(|alg['\"]?\s*:\s*['\"]none|session_start\(\)|password_verify)",
    "Business Logic": r"(\$_(POST|GET)\[['\"](price|amount|qty|discount|role)['\"]\]|balance\s*[-+]=)",
    "Exposed Secrets": r"(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|BEGIN\s+PRIVATE\s+KEY|DB_PASSWORD\s*=)",
    "Web Cache Deception": r"(Cache-Control:\s*public|X-Forwarded-Host|X-Original-URL)",
    "Web LLM": r"(system_instruction|generateContent|openai\.ChatCompletion|f['\"].*\{user_input\}|prompt\s*\+=\s*)"
}

SYS_PROMPT = """You are an Elite Defensive SOC Architect. Audit the code chunk for ALL 11 classes:
SQL Injection, NoSQL Injection, XXE Injection, XSS, CSRF, IDOR, Broken Authentication, Business Logic, Exposed Secrets, Web Cache Deception, Web LLM.
Verify existing defenses (PDO, htmlspecialchars, CSRF tokens, ownership checks) for Zero False-Positives. NEVER generate exploit payloads.
Return STRICTLY VALID JSON:
{"summary":"Chunk summary","risk_score":0-100,"findings":[{"id":"PY-001","title":"Title","category":"One of the 11 classes","cwe":"CWE-XXX","severity":"Critical|High|Medium|Low|Info","location":"filename : Lxx","status":"Confirmed Vulnerable|Needs Review|Mitigated","root_cause":"Technical cause","patched_code":"Exact secure patched code"}]}"""

def call_gemini(prompt_text, retries=3):
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{CFG['gemini_model']}:generateContent"
    body = json.dumps({
        "system_instruction": {"parts": [{"text": SYS_PROMPT}]},
        "contents": [{"role": "user", "parts": [{"text": prompt_text}]}],
        "generationConfig": {"temperature": 0.15, "responseMimeType": "application/json"}
    }).encode("utf-8")
    for i in range(retries):
        req = urllib.request.Request(url, data=body, method="POST", headers={"Content-Type": "application/json", "x-goog-api-key": CFG["gemini_api_key"]})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                txt = json.loads(r.read().decode("utf-8"))["candidates"][0]["content"]["parts"][0]["text"]
                return json.loads(txt)
        except urllib.error.HTTPError as e:
            if e.code in (429, 503) and i < retries - 1:
                time.sleep(5 * (i + 1)); continue
            return {"summary": f"API HTTP {e.code}", "risk_score": 0, "findings": []}
        except Exception:
            return {"summary": "Parse/Request error", "risk_score": 0, "findings": []}

def collect_files(target_dir):
    found = []
    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d not in SKIP]
        for fn in files:
            if os.path.splitext(fn)[1].lower() in EXTS and not fn.endswith(".min.js"):
                p = os.path.join(root, fn)
                try:
                    txt = open(p, "r", encoding="utf-8", errors="ignore").read()
                    if not txt.strip(): continue
                    matched_classes = [k for k, rgx in RULES_11.items() if re.search(rgx, txt, re.IGNORECASE)]
                    found.append((len(matched_classes), matched_classes, p, txt))
                except Exception: pass
    found.sort(reverse=True, key=lambda x: x[0])
    return found

def make_chunks(content, max_chars=11000):
    lines = [f"L{i+1}: {ln}" for i, ln in enumerate(content.splitlines())]
    chunks, cur, clen = [], [], 0
    for ln in lines:
        if clen + len(ln) > max_chars and cur:
            chunks.append("\n".join(cur)); cur, clen = cur[-10:], sum(len(x) for x in cur[-10:])
        cur.append(ln); clen += len(ln) + 1
    if cur: chunks.append("\n".join(cur))
    return chunks

def run_audit(args):
    if args.run_all:
        if args.url: subprocess.run(["go", "run", "recon_worker.go", "-url", args.url], check=False)
        subprocess.run(["node", "js_analyzer.js", args.dir], check=False)

    files = collect_files(args.dir)
    if not files: print(f"❌ No files in {args.dir}"); return
    print(f"🐍 [Python-SOC] Auditing {len(files)} file(s) across 11 bug classes...")
    all_findings, summaries = [], []

    for cnt, classes, path, content in files:
        chunks = make_chunks(content)
        print(f"  🔍 {path} | Static Signals: {classes or ['Baseline Review']} ({len(chunks)} chunk)")
        for idx, ch in enumerate(chunks, 1):
            res = call_gemini(f"File: `{path}` (Chunk {idx}/{len(chunks)})\nStatic Hotspot Classes: {classes}\n\n```code\n{ch}\n```")
            if res.get("summary"): summaries.append(f"[{path}] {res['summary']}")
            for f in res.get("findings", []):
                if isinstance(f, dict): all_findings.append(f)
            time.sleep(1.5)

    for idx, f in enumerate(all_findings, 1): f["id"] = f"SOC-{idx:03d}"
    sev_w = {"Critical": 25, "High": 15, "Medium": 8, "Low": 3, "Info": 0}
    risk = min(100, sum(sev_w.get(f.get("severity", "Info"), 0) for f in all_findings if f.get("status") != "Mitigated"))
    soc_obj = {"summary": " | ".join(summaries[:5]) or f"Audited {len(files)} files.", "risk_score": risk, "findings": all_findings}

    os.makedirs("reports_out", exist_ok=True)
    out_path = os.path.join("reports_out", f"python_soc_master_{int(time.time())}.json")
    payload = {
        "source": "Python-SOC-Master", "target": args.dir,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "report_markdown": soc_obj["summary"], "raw_findings": soc_obj
    }
    jb = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
    open(out_path, "wb").write(jb)
    print(f"✅ Saved Unified SOC Report: {out_path} ({len(all_findings)} findings, Risk: {risk}/100)")

    try:
        req = urllib.request.Request(CFG["webhook_url"], data=jb, method="POST", headers={"Content-Type": "application/json", "X-Webhook-Secret": CFG["webhook_secret"]})
        with urllib.request.urlopen(req, timeout=12) as r:
            if '"status":"success"' in r.read().decode("utf-8", errors="ignore"):
                print("🚀 Pushed directly to SOC Dashboard!"); return
    except Exception: pass
    print(f"ℹ️ Upload '{out_path}' on your PHP SOC Dashboard!")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="./test_target")
    ap.add_argument("--url", default="")
    ap.add_argument("--run-all", action="store_true")
    ap.add_argument("--watch", type=int, default=0, help="24/7 loop interval in seconds")
    args = ap.parse_args()
    try:
        while True:
            run_audit(args)
            if args.watch <= 0: break
            print(f"⏳ 24/7 Watch Mode: Next scan in {args.watch}s...")
            time.sleep(args.watch)
    except KeyboardInterrupt:
        print("\n🛑 SOC Daemon stopped.")