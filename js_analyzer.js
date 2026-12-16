const fs = require('fs');
const path = require('path');
const acorn = require('acorn');
const walk = require('acorn-walk');

const cfg = JSON.parse(fs.readFileSync('workers_config.json', 'utf8'));

function entropy(str) {
  const m = {};
  for (const ch of str) m[ch] = (m[ch] || 0) + 1;
  return Object.values(m).reduce((a, f) => a - (f / str.length) * Math.log2(f / str.length), 0);
}

const SECRETS = [
  { name: 'AWS Key', re: /AKIA[0-9A-Z]{16}/ }, { name: 'Google API Key', re: /AIza[0-9A-Za-z\-_]{35}/ },
  { name: 'GitHub Token', re: /gh[pousr]_[A-Za-z0-9_]{36,}/ }, { name: 'Stripe Key', re: /sk_live_[0-9a-zA-Z]{24,}/ },
  { name: 'JWT Token', re: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/ }
];
const DOM_SINKS = new Set(['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'eval', 'document.write', 'dangerouslySetInnerHTML']);

function listJS(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (['node_modules', '.git', 'reports_out', 'vendor'].includes(e.name)) continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) listJS(p, out);
    else if (/\.(js|mjs)$/i.test(e.name) && !e.name.endsWith('.min.js')) out.push(p);
  }
  return out;
}

function scanJS(file) {
  const code = fs.readFileSync(file, 'utf8');
  const hit = { file, endpoints: [], secrets: [], dom_sinks: [], postMessage: [], proto: [], nosql_or_llm: [] };
  let ast;
  try { ast = acorn.parse(code, { ecmaVersion: 'latest', sourceType: 'module', locations: true }); }
  catch { try { ast = acorn.parse(code, { ecmaVersion: 'latest', sourceType: 'script', locations: true }); } catch { return hit; } }

  walk.simple(ast, {
    Literal(n) {
      if (typeof n.value !== 'string') return;
      const v = n.value, l = n.loc?.start.line || 0;
      if (/^(\/api\/|\/v[12]\/|\/graphql|wss?:\/\/|https?:\/\/)/i.test(v) && v.length < 180) hit.endpoints.push(`${v} (L${l})`);
      for (const s of SECRETS) if (s.re.test(v)) hit.secrets.push({ type: s.name, line: l });
      if (v.length >= 24 && v.length <= 100 && !v.includes(' ') && entropy(v) >= 4.3) hit.secrets.push({ type: 'High-Entropy Secret', line: l });
      if (/(\$where|\$ne|\$gt|system_instruction|prompt\s*\+)/i.test(v)) hit.nosql_or_llm.push({ line: l, match: v.slice(0, 60) });
    },
    AssignmentExpression(n) {
      const p = n.left?.property?.name || '', l = n.loc?.start.line || 0;
      if (DOM_SINKS.has(p)) hit.dom_sinks.push({ sink: p, line: l, code: code.slice(n.start, Math.min(n.end, n.start + 80)) });
      if (p === '__proto__' || (n.left.type === 'MemberExpression' && n.left.computed && n.left.object?.type === 'MemberExpression')) {
        hit.proto.push({ line: l, code: code.slice(n.start, Math.min(n.end, n.start + 70)) });
      }
    },
    CallExpression(n) {
      const callee = code.slice(n.callee.start, n.callee.end), l = n.loc?.start.line || 0;
      if (DOM_SINKS.has(callee)) hit.dom_sinks.push({ sink: callee, line: l, code: code.slice(n.start, Math.min(n.end, n.start + 80)) });
      if (callee.endsWith('addEventListener') && n.arguments[0]?.value === 'message') {
        if (!code.slice(n.arguments[1]?.start || 0, n.arguments[1]?.end || 0).includes('.origin')) hit.postMessage.push({ line: l });
      }
    }
  });
  return hit;
}

async function runOnce(targetDir) {
  const files = listJS(targetDir);
  console.log(`🧩 [Node-AST] Scanning ${files.length} JS files in ${targetDir}...`);
  const rawList = files.map(scanJS).filter(x => x.endpoints.length || x.secrets.length || x.dom_sinks.length || x.postMessage.length || x.proto.length || x.nosql_or_llm.length);

  const sys = `You are an Elite Defensive SOC Auditor. Verify these JavaScript AST findings (Zero False-Positive).
Return STRICTLY VALID JSON matching:
{"summary":"Summary","risk_score":0-100,"findings":[{"id":"JS-001","title":"Title","category":"XSS|Exposed Secrets|NoSQL Injection|Web LLM|CSRF|Business Logic","cwe":"CWE-XXX","severity":"Critical|High|Medium|Low|Info","location":"file : Lxx","status":"Confirmed Vulnerable|Needs Review","root_cause":"Why","patched_code":"Secure refactored JS"}]}. NEVER output exploit payloads.`;

  const res = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${cfg.gemini_model}:generateContent`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-goog-api-key': cfg.gemini_api_key },
    body: JSON.stringify({
      system_instruction: { parts: [{ text: sys }] },
      contents: [{ role: 'user', parts: [{ text: JSON.stringify(rawList).slice(0, 26000) }] }],
      generationConfig: { temperature: 0.15, responseMimeType: 'application/json' }
    })
  });
  const ai = await res.json();
  let soc = { summary: 'No JS findings or AI fallback', risk_score: 0, findings: [] };
  try { soc = JSON.parse(ai?.candidates?.[0]?.content?.parts?.[0]?.text || '{}'); } catch {}
  if (!Array.isArray(soc.findings)) soc.findings = [];

  fs.mkdirSync('reports_out', { recursive: true });
  const payload = {
    source: 'Node-AST-SOC', target: targetDir,
    timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19),
    report_markdown: soc.summary || 'JS AST Audit Complete', raw_findings: soc
  };
  const outFile = path.join('reports_out', `node_soc_${Date.now()}.json`);
  fs.writeFileSync(outFile, JSON.stringify(payload, null, 2));
  console.log('✅ Saved SOC JSON:', outFile);

  try {
    const wh = await fetch(cfg.webhook_url, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Webhook-Secret': cfg.webhook_secret }, body: JSON.stringify(payload)
    });
    if ((await wh.text()).includes('"status":"success"')) { console.log('🚀 Pushed to SOC Dashboard!'); return; }
  } catch {}
  console.log('ℹ️ Upload', outFile, 'on your PHP SOC Dashboard!');
}

const args = process.argv.slice(2);
const dir = args.find(a => !a.startsWith('--')) || './test_target';
const watchIdx = args.indexOf('--watch');
const interval = watchIdx !== -1 ? Number(args[watchIdx + 1] || 300) : 0;

(async () => {
  while (true) {
    await runOnce(dir);
    if (!interval) break;
    console.log(`⏳ Next Node AST scan in ${interval}s...`);
    await new Promise(r => setTimeout(r, interval * 1000));
  }
})();