package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Config struct {
	GeminiKey     string `json:"gemini_api_key"`
	GeminiModel   string `json:"gemini_model"`
	WebhookURL    string `json:"webhook_url"`
	WebhookSecret string `json:"webhook_secret"`
}

func loadConfig() Config {
	b, err := os.ReadFile("workers_config.json")
	if err != nil {
		panic("workers_config.json not found!")
	}
	var c Config
	_ = json.Unmarshal(b, &c)
	return c
}

func passiveInspect(client *http.Client, target string) map[string]any {
	out := map[string]any{"url": target, "headers": map[string]string{}, "info_leak": map[string]string{}, "cookies": []string{}, "well_known": map[string]int{}}
	resp, err := client.Get(target)
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	defer resp.Body.Close()
	out["status_code"] = resp.StatusCode

	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		c := resp.TLS.PeerCertificates[0]
		ver := "Legacy/Weak"
		if resp.TLS.Version == tls.VersionTLS13 { ver = "TLS 1.3" } else if resp.TLS.Version == tls.VersionTLS12 { ver = "TLS 1.2" }
		out["tls"] = fmt.Sprintf("%s | Expires in %d days", ver, int(time.Until(c.NotAfter).Hours()/24))
	} else {
		out["tls"] = "Plain HTTP (No TLS)"
	}

	hdrMap := out["headers"].(map[string]string)
	for _, h := range []string{"Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy", "Cross-Origin-Opener-Policy", "Cache-Control", "Vary"} {
		v := resp.Header.Get(h)
		if v == "" { hdrMap[h] = "MISSING" } else { hdrMap[h] = v }
	}
	leakMap := out["info_leak"].(map[string]string)
	for _, ih := range []string{"Server", "X-Powered-By", "X-AspNet-Version"} {
		if v := resp.Header.Get(ih); v != "" { leakMap[ih] = v }
	}
	var ckIssues []string
	for _, ck := range resp.Cookies() {
		var m []string
		if !ck.HttpOnly { m = append(m, "No HttpOnly") }
		if !ck.Secure { m = append(m, "No Secure") }
		if ck.SameSite == http.SameSiteDefaultMode { m = append(m, "No SameSite") }
		if len(m) > 0 { ckIssues = append(ckIssues, ck.Name+": "+strings.Join(m, ", ")) }
	}
	out["cookies"] = ckIssues

	req, _ := http.NewRequest("GET", target, nil)
	req.Header.Set("Origin", "https://audit-origin-check.invalid")
	if cr, err := client.Do(req); err == nil {
		acao, acac := cr.Header.Get("Access-Control-Allow-Origin"), cr.Header.Get("Access-Control-Allow-Credentials")
		cr.Body.Close()
		out["cors"] = fmt.Sprintf("ACAO=%s | ACAC=%s", acao, acac)
	}
	if u, err := url.Parse(target); err == nil {
		wk := out["well_known"].(map[string]int)
		for _, p := range []string{"/robots.txt", "/.well-known/security.txt"} {
			if r, err := client.Get(u.Scheme + "://" + u.Host + p); err == nil {
				wk[p] = r.StatusCode
				r.Body.Close()
			}
		}
	}
	return out
}

func analyzeWithGeminiSOC(cfg Config, telemetry map[string]any) map[string]any {
	raw, _ := json.MarshalIndent(telemetry, "", "  ")
	sys := `You are an Elite Defensive SOC Architect. Analyze this passive HTTP/TLS/CORS/Cookie/Cache telemetry.
Return STRICTLY VALID JSON matching:
{"summary":"Brief summary","risk_score":0-100,"findings":[{"id":"GO-001","title":"Issue","category":"XSS|CSRF|Broken Authentication|Web Cache Deception|Exposed Secrets","cwe":"CWE-XXX","severity":"Critical|High|Medium|Low|Info","location":"URL/Header","status":"Confirmed Missing|Needs Review","root_cause":"Why risky","patched_code":"Hardened Nginx/Apache/PHP header config"}]}. NEVER generate exploit payloads.`
	body := map[string]any{
		"system_instruction": map[string]any{"parts": []map[string]string{{"text": sys}}},
		"contents":           []map[string]any{{"role": "user", "parts": []map[string]string{{"text": string(raw)}}}},
		"generationConfig":   map[string]any{"temperature": 0.15, "responseMimeType": "application/json"},
	}
	jb, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", fmt.Sprintf("https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent", cfg.GeminiModel), bytes.NewReader(jb))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-goog-api-key", cfg.GeminiKey)
	resp, err := (&http.Client{Timeout: 45 * time.Second}).Do(req)
	if err != nil { return map[string]any{"summary": err.Error(), "risk_score": 0, "findings": []any{}} }
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	var out struct {
		Candidates []struct{ Content struct{ Parts []struct{ Text string `json:"text"` } `json:"parts"` } `json:"content"` } `json:"candidates"`
	}
	_ = json.Unmarshal(rb, &out)
	var soc map[string]any
	if len(out.Candidates) > 0 && len(out.Candidates[0].Content.Parts) > 0 {
		_ = json.Unmarshal([]byte(out.Candidates[0].Content.Parts[0].Text), &soc)
	}
	if soc == nil { return map[string]any{"summary": "AI parse fallback", "risk_score": 0, "findings": []any{}} }
	return soc
}

func runCycle(cfg Config, client *http.Client, target string) {
	fmt.Println("🔎 [Go-SOC] Passive Recon:", target)
	tel := passiveInspect(client, target)
	soc := analyzeWithGeminiSOC(cfg, tel)
	payload := map[string]any{
		"source": "Go-Passive-SOC", "target": target,
		"timestamp": time.Now().Format("2006-01-02 15:04:05"),
		"report_markdown": soc["summary"], "raw_findings": soc,
	}
	_ = os.MkdirAll("reports_out", 0755)
	outFile := filepath.Join("reports_out", fmt.Sprintf("go_soc_%d.json", time.Now().Unix()))
	jb, _ := json.MarshalIndent(payload, "", "  ")
	_ = os.WriteFile(outFile, jb, 0644)
	fmt.Println("✅ Saved SOC JSON:", outFile)

	req, _ := http.NewRequest("POST", cfg.WebhookURL, bytes.NewReader(jb))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Webhook-Secret", cfg.WebhookSecret)
	if resp, err := (&http.Client{Timeout: 12 * time.Second}).Do(req); err == nil {
		rb, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if strings.Contains(string(rb), `"status":"success"`) { fmt.Println("🚀 Pushed to SOC Dashboard!"); return }
	}
	fmt.Println("ℹ️ Upload", outFile, "on your PHP SOC Dashboard!")
}

func main() {
	targetURL := flag.String("url", "", "Authorized Target URL")
	watchSec := flag.Int("watch", 0, "Continuous watch interval in seconds (0 = run once)")
	flag.Parse()
	if *targetURL == "" { fmt.Println("Usage: go run recon_worker.go -url https://example.com [-watch 300]"); return }
	cfg, client := loadConfig(), &http.Client{Timeout: 15 * time.Second}
	for {
		runCycle(cfg, client, *targetURL)
		if *watchSec <= 0 { break }
		fmt.Printf("⏳ Next Go passive scan in %ds...\n", *watchSec)
		time.Sleep(time.Duration(*watchSec) * time.Second)
	}
}