// Command autobb-gui is a double-clickable Windows launcher for AutoBB.
//
// It starts a small localhost web server, opens the default browser on the
// scan form, and runs the existing autobb.exe CLI as a subprocess, streaming
// its output to the page live over Server-Sent Events. The CLI is untouched:
// every scan is `autobb.exe run <target> --config <generated config>`.
//
// Zero external dependencies beyond the Go standard library and the module's
// own packages, so it builds to a single portable exe next to autobb.exe.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/config"
)

var (
	exeDir     string // directory holding autobb-gui.exe (and autobb.exe)
	autobbPath string
	scanRoot   string // .gui/ under exeDir; one subdirectory per scan
	serverAddr string // bound 127.0.0.1:port, set before Serve starts

	mu      sync.Mutex
	current *scanRuntime // at most one scan runs at a time
)

// scanRequest is the JSON body of POST /api/scan.
type scanRequest struct {
	Target         string  `json:"target"`
	Mode           string  `json:"mode"` // quick | standard | full
	SecurityTrails string  `json:"securitytrails_key"`
	Shodan         string  `json:"shodan_key"`
	Headers        string  `json:"headers"` // "Name: Value" per line
	InScopeOnly    bool    `json:"in_scope_only"`
	ScopeInclude   string  `json:"scope_include"`
	ScopeExclude   string  `json:"scope_exclude"`
	RateLimit      float64 `json:"rate_limit"`
	Concurrency    int     `json:"concurrency"`
	Timeout        int     `json:"timeout"`
	Formats        []string `json:"formats"`
}

// scanRuntime tracks one running scan and the SSE stream for it.
type scanRuntime struct {
	id     string
	events chan string // pre-formatted SSE messages; closed when the scan ends
	done   chan struct{}
	cmd    *exec.Cmd
}

func main() {
	var err error
	exeDir, err = filepath.Abs(filepath.Dir(mustExecutable()))
	if err != nil {
		fail("resolving executable directory: %v", err)
	}

	autobbPath = filepath.Join(exeDir, "autobb.exe")
	if !fileExists(autobbPath) {
		// Allow running from a source checkout where the CLI wasn't built yet.
		if fileExists("autobb.exe") {
			autobbPath = "autobb.exe"
		} else if p, perr := exec.LookPath("autobb"); perr == nil {
			autobbPath = p
		} else {
			fail("autobb.exe not found next to autobb-gui.exe.\n"+
				"Build it with: go build -o autobb.exe .  then double-click autobb-gui.exe again.")
		}
	}

	scanRoot = filepath.Join(exeDir, ".gui")
	if err := os.MkdirAll(scanRoot, 0755); err != nil {
		fail("creating scan directory: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0") // 0 = OS picks a free port
	if err != nil {
		fail("binding local server: %v", err)
	}
	serverAddr = ln.Addr().String()
	homeURL := "http://" + serverAddr + "/"

	mux := http.NewServeMux()
	mux.HandleFunc("/", handleIndex)
	mux.HandleFunc("/events", handleEvents)
	mux.HandleFunc("/api/config", handleConfig)
	mux.HandleFunc("/api/scan", handleScan)
	mux.HandleFunc("/api/stop", handleStop)
	mux.HandleFunc("/api/shutdown", handleShutdown)
	mux.Handle("/files/", http.StripPrefix("/files/", http.FileServer(http.Dir(scanRoot))))

	fmt.Println("[*] AutoBB GUI")
	fmt.Printf("[*] Running at %s\n", homeURL)
	fmt.Println("[*] A browser tab should have opened. Close this window to stop the server.")
	openBrowser(homeURL)

	if err := http.Serve(ln, mux); err != nil {
		fail("server error: %v", err)
	}
}

// ---------------------------------------------------------------------------
// HTTP handlers
// ---------------------------------------------------------------------------

func handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	io.WriteString(w, indexHTML)
}

// handleConfig reports the currently saved config.yaml values so the form can
// be pre-filled on load (API keys, headers, rate limit, scope).
func handleConfig(w http.ResponseWriter, r *http.Request) {
	base := loadBaseConfig()
	writeJSON(w, map[string]any{
		"securitytrails_key": base.APIKeys["securitytrails"],
		"shodan_key":         base.APIKeys["shodan"],
		"custom_headers":     formatHeaders(base.CustomHeaders),
		"in_scope_only":      base.Target.InScopeOnly,
		"scope_include":      strings.Join(base.Scope.Include, ","),
		"scope_exclude":      strings.Join(base.Scope.Exclude, ","),
		"rate_limit":         base.RateLimit.RequestsPerSecond,
		"concurrency":        base.RateLimit.Concurrency,
		"timeout":            base.RateLimit.Timeout,
		"formats":            base.Report.Format,
	})
}

func handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req scanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return
	}
	req.Target = strings.TrimSpace(req.Target)
	if req.Target == "" {
		http.Error(w, "target domain is required", http.StatusBadRequest)
		return
	}
	if req.Mode == "" {
		req.Mode = "standard"
	}

	mu.Lock()
	if current != nil {
		mu.Unlock()
		http.Error(w, "a scan is already running", http.StatusConflict)
		return
	}
	mu.Unlock()

	id := fmt.Sprintf("scan-%d", time.Now().UnixNano())
	dir := filepath.Join(scanRoot, id)
	if err := os.MkdirAll(filepath.Join(dir, "output"), 0755); err != nil {
		http.Error(w, "creating scan directory: "+err.Error(), http.StatusInternalServerError)
		return
	}

	cfg := buildConfig(req, dir)
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := cfg.Save(cfgPath); err != nil {
		http.Error(w, "writing config: "+err.Error(), http.StatusInternalServerError)
		return
	}

	s := &scanRuntime{
		id:     id,
		events: make(chan string, 512),
		done:   make(chan struct{}),
	}
	mu.Lock()
	current = s
	mu.Unlock()

	go func() {
		defer func() {
			mu.Lock()
			current = nil
			mu.Unlock()
			close(s.done)
		}()
		s.run(req.Target, cfgPath, dir)
	}()

	writeJSON(w, map[string]string{"scan": id})
}

func handleStop(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	s := current
	mu.Unlock()
	if s == nil || s.cmd == nil || s.cmd.Process == nil {
		writeJSON(w, map[string]string{"ok": "no scan running"})
		return
	}
	// taskkill /T kills the whole process tree (autobb.exe + any children).
	exec.Command("taskkill", "/PID", strconv.Itoa(s.cmd.Process.Pid), "/T", "/F").Run()
	writeJSON(w, map[string]string{"ok": "stopping"})
}

func handleShutdown(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintln(w, "shutting down")
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
	os.Exit(0)
}

// handleEvents streams a scan's output to the browser over SSE.
func handleEvents(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("scan")
	mu.Lock()
	s := current
	mu.Unlock()
	if s == nil || s.id != id {
		http.Error(w, "no such scan", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	fmt.Fprint(w, sse("connected", map[string]string{"scan": id}))
	fl.Flush()

	for {
		select {
		case ev, open := <-s.events:
			if !open {
				return
			}
			fmt.Fprint(w, ev)
			fl.Flush()
		case <-r.Context().Done():
			return
		case <-s.done:
			// Drain anything still buffered, then finish.
			for {
				select {
				case ev, open := <-s.events:
					if !open {
						return
					}
					fmt.Fprint(w, ev)
					fl.Flush()
				default:
					return
				}
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Scan execution
// ---------------------------------------------------------------------------

func (s *scanRuntime) run(target, cfgPath, dir string) {
	send := func(line string) {
		s.emit(sse("output", map[string]string{"line": cleanLine(line)}))
	}
	send(fmt.Sprintf("Starting autobb.exe run %s", target))
	send("")

	cmd := exec.Command(autobbPath, "run", target, "--config", cfgPath)
	cmd.Dir = dir
	s.cmd = cmd

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		s.emitDone(-1, err.Error(), nil)
		return
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		s.emitDone(-1, err.Error(), nil)
		return
	}

	if err := cmd.Start(); err != nil {
		s.emitDone(-1, "starting autobb.exe: "+err.Error(), nil)
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); scanPipe(stdout, send) }()
	go func() { defer wg.Done(); scanPipe(stderr, send) }()
	wg.Wait()

	waitErr := cmd.Wait()

	code := 0
	if waitErr != nil {
		if ee, ok := waitErr.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			code = -1
		}
	}
	if code != 0 {
		send(fmt.Sprintf("Scan finished with exit code %d", code))
	} else {
		send("Scan complete.")
	}
	s.emitDone(code, exitMessage(waitErr), s.reportLinks(dir))
	close(s.events)
}

func (s *scanRuntime) reportLinks(dir string) []string {
	out := filepath.Join(dir, "output")
	var links []string
	for _, f := range []string{"report.html", "report.md", "findings.json"} {
		if _, err := os.Stat(filepath.Join(out, f)); err == nil {
			links = append(links, fmt.Sprintf("http://%s/files/%s/output/%s", serverAddr, s.id, f))
		}
	}
	return links
}

// emit sends an SSE message without ever blocking the scan on a full buffer
// (the browser may have closed the tab mid-scan).
func (s *scanRuntime) emit(ev string) {
	select {
	case s.events <- ev:
	default:
	}
}

func (s *scanRuntime) emitDone(code int, errMsg string, reports []string) {
	s.emit(sse("done", map[string]any{"scan": s.id, "code": code, "error": errMsg, "reports": reports}))
}

func scanPipe(r io.Reader, send func(string)) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		send(sc.Text())
	}
}

// ansiRe matches the ANSI escape sequences AutoBB's progress bar emits.
var ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

// cleanLine makes a raw terminal line presentable for the browser: it strips
// ANSI codes (the progress bar's \x1b[2K redraws, color codes) and keeps only
// the final \r-separated segment, because autobb redraws its progress bar by
// concatenating segments with \r on a single physical line.
func cleanLine(line string) string {
	line = ansiRe.ReplaceAllString(line, "")
	parts := strings.Split(line, "\r")
	for i := len(parts) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(parts[i]); t != "" {
			return t
		}
	}
	return strings.TrimSpace(line)
}

// ---------------------------------------------------------------------------
// Config generation
// ---------------------------------------------------------------------------

// loadBaseConfig starts from the config.yaml sitting next to autobb.exe (if
// any) so API keys, tuning, and headers survive between scans, else defaults.
func loadBaseConfig() *config.Config {
	cfg := config.DefaultConfig()
	if p := filepath.Join(exeDir, "config.yaml"); fileExists(p) {
		if c, err := config.Load(p); err == nil {
			cfg = c
		}
	}
	return cfg
}

func buildConfig(req scanRequest, dir string) *config.Config {
	cfg := loadBaseConfig()

	cfg.Target.Domains = []string{req.Target}
	cfg.Target.InScopeOnly = req.InScopeOnly
	cfg.Scope.Include = splitList(req.ScopeInclude)
	cfg.Scope.Exclude = splitList(req.ScopeExclude)

	if req.SecurityTrails != "" {
		cfg.APIKeys["securitytrails"] = strings.TrimSpace(req.SecurityTrails)
	}
	if req.Shodan != "" {
		cfg.APIKeys["shodan"] = strings.TrimSpace(req.Shodan)
	}
	cfg.CustomHeaders = parseHeaders(req.Headers)

	if req.RateLimit > 0 {
		cfg.RateLimit.RequestsPerSecond = req.RateLimit
	}
	if req.Concurrency > 0 {
		cfg.RateLimit.Concurrency = req.Concurrency
	}
	if req.Timeout > 0 {
		cfg.RateLimit.Timeout = req.Timeout
	}
	if len(req.Formats) > 0 {
		cfg.Report.Format = req.Formats
	}

	applyMode(cfg, req.Mode)

	// Keep every scan self-contained: reports and the DB land inside the
	// scan's own folder instead of clobbering the shared ones.
	cfg.Report.OutputDir = filepath.Join(dir, "output")
	cfg.DB.Path = filepath.Join(dir, "autobb.db")
	cfg.UI.Mode = "simple"
	cfg.UI.LogLevel = "info"

	return cfg
}

// applyMode maps the form's scan mode onto the config, mirroring the CLI's
// setup wizard semantics. Standard is the proven baseline: recon + vuln, no
// slow extras (port/dir brute-force, screenshots).
func applyMode(cfg *config.Config, mode string) {
	switch mode {
	case "quick":
		cfg.Recon.SubdomainSources = []string{"crtsh"}
		cfg.Recon.BruteforceWordlist = ""
		cfg.Recon.URLDiscovery = true
		cfg.Recon.WaybackEnabled = true
		cfg.Scan.PortScan.Enabled = false
		cfg.Scan.DirectoryScan.Enabled = false
		cfg.Scan.Screenshot.Enabled = false
		cfg.Scan.ParamDiscovery.Enabled = false
		cfg.Vuln.SQLi.Enabled = false
		cfg.Vuln.SSRF.Enabled = false
		cfg.Vuln.IDOR.Enabled = false
		cfg.Vuln.API.Enabled = false
		cfg.Vuln.Nuclei.Enabled = false
	case "full":
		cfg.Recon.SubdomainSources = []string{"crtsh", "securitytrails", "bruteforce"}
		cfg.Recon.URLDiscovery = true
		cfg.Recon.WaybackEnabled = true
		cfg.Scan.PortScan.Enabled = true
		cfg.Scan.DirectoryScan.Enabled = true
		cfg.Scan.Screenshot.Enabled = true
		cfg.Scan.ParamDiscovery.Enabled = true
		cfg.Vuln.SQLi.Enabled = true
		cfg.Vuln.SSRF.Enabled = true
		cfg.Vuln.IDOR.Enabled = true
		cfg.Vuln.API.Enabled = true
	default: // standard
		cfg.Scan.PortScan.Enabled = false
		cfg.Scan.DirectoryScan.Enabled = false
		cfg.Scan.Screenshot.Enabled = false
		cfg.Scan.ParamDiscovery.Enabled = true
	}
}

func parseHeaders(s string) map[string]string {
	m := make(map[string]string)
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		i := strings.Index(line, ":")
		if i <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:i])
		val := strings.TrimSpace(line[i+1:])
		if name != "" {
			m[name] = val
		}
	}
	return m
}

func formatHeaders(m map[string]string) string {
	var b strings.Builder
	for _, k := range sortedKeys(m) {
		fmt.Fprintf(&b, "%s: %s\n", k, m[k])
	}
	return b.String()
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

func sse(event string, payload any) string {
	b, err := json.Marshal(payload)
	if err != nil {
		b = []byte("{}")
	}
	return fmt.Sprintf("event: %s\ndata: %s\n\n", event, b)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func openBrowser(url string) {
	// rundll32 url.dll,FileProtocolHandler is the standard way to open the
	// default browser from a Windows console app. Failure is non-fatal.
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

func mustExecutable() string {
	exe, err := os.Executable()
	if err != nil {
		fail("locating executable: %v", err)
	}
	return exe
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func exitMessage(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[!] "+format+"\n", args...)
	fmt.Fprintln(os.Stderr, "Press Enter to exit.")
	fmt.Scanln()
	os.Exit(1)
}

const indexHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AutoBB - Bug Bounty Scanner</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
  :root {
    --bg: #0d1117; --panel: #161b22; --border: #30363d;
    --fg: #e6edf3; --muted: #8b949e; --accent: #58a6ff;
    --green: #3fb950; --red: #f85149; --yellow: #d29922;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--fg);
    font-family: "Segoe UI", system-ui, sans-serif; font-size: 14px;
  }
  header {
    padding: 14px 20px; background: var(--panel); border-bottom: 1px solid var(--border);
    display: flex; align-items: center; gap: 12px;
  }
  header h1 { font-size: 16px; margin: 0; }
  header .sub { color: var(--muted); font-size: 12px; }
  #status {
    margin-left: auto; padding: 4px 12px; border-radius: 999px;
    border: 1px solid var(--border); color: var(--muted); font-size: 12px;
  }
  #status.running { color: var(--yellow); border-color: var(--yellow); }
  #status.done { color: var(--green); border-color: var(--green); }
  #status.error { color: var(--red); border-color: var(--red); }
  main { display: grid; grid-template-columns: 380px 1fr; gap: 16px; padding: 16px; }
  @media (max-width: 900px) { main { grid-template-columns: 1fr; } }
  section { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 14px; }
  section h2 { font-size: 13px; text-transform: uppercase; letter-spacing: .5px; color: var(--muted); margin: 0 0 12px; }
  label { display: block; margin: 10px 0 4px; color: var(--muted); font-size: 12px; }
  input[type=text], input[type=number], textarea, select {
    width: 100%; background: var(--bg); color: var(--fg);
    border: 1px solid var(--border); border-radius: 6px;
    padding: 8px; font: inherit;
  }
  input:focus, textarea:focus, select:focus { outline: none; border-color: var(--accent); }
  textarea { font-family: Consolas, monospace; font-size: 12px; resize: vertical; }
  .row { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  .check { display: flex; align-items: center; gap: 8px; margin-top: 10px; color: var(--fg); }
  .check input { width: auto; }
  .btns { display: flex; gap: 10px; margin-top: 16px; }
  button {
    flex: 1; padding: 10px; border: none; border-radius: 6px;
    font: inherit; font-weight: 600; cursor: pointer;
  }
  #start { background: var(--green); color: #04260f; }
  #start:disabled { opacity: .5; cursor: not-allowed; }
  #stop { background: var(--red); color: #fff; }
  #shutdown { background: transparent; color: var(--muted); border: 1px solid var(--border); }
  #log {
    background: #010409; border: 1px solid var(--border); border-radius: 6px;
    height: 480px; overflow-y: auto; padding: 10px;
    font-family: Consolas, "Cascadia Mono", monospace; font-size: 12px;
    white-space: pre-wrap; word-break: break-all; margin: 0;
  }
  #log .err { color: var(--red); }
  #log .warn { color: var(--yellow); }
  #log .ok { color: var(--green); }
  #reports { display: flex; gap: 8px; margin-top: 10px; flex-wrap: wrap; }
  #reports a {
    color: var(--accent); text-decoration: none; border: 1px solid var(--accent);
    padding: 6px 12px; border-radius: 6px; font-size: 12px;
  }
  .hint { color: var(--muted); font-size: 11px; margin-top: 8px; line-height: 1.4; }
</style>
</head>
<body>
<header>
  <h1>AutoBB</h1>
  <span class="sub">Automated Bug Bounty Scanner — runs autobb.exe in the browser</span>
  <span id="status">Idle</span>
</header>
<main>
  <div>
    <section>
      <h2>Target</h2>
      <label for="target">Target domain (required)</label>
      <input id="target" type="text" placeholder="example.com" autocomplete="off">
      <label for="mode">Scan mode</label>
      <select id="mode">
        <option value="quick">Quick — passive recon + top checks (fast)</option>
        <option value="standard" selected>Standard — recon + vuln tests (recommended)</option>
        <option value="full">Full — everything incl. port/dir brute-force, screenshots</option>
      </select>
    </section>

    <section>
      <h2>Scope</h2>
      <div class="check">
        <input id="in_scope_only" type="checkbox">
        <label for="in_scope_only" style="margin:0">Only test in-scope hosts (program rule)</label>
      </div>
      <label for="scope_include">Include (comma-separated, blank = target only)</label>
      <input id="scope_include" type="text" placeholder="*.example.com, example.com" autocomplete="off">
      <label for="scope_exclude">Exclude (comma-separated)</label>
      <input id="scope_exclude" type="text" placeholder="internal.example.com" autocomplete="off">
    </section>

    <section>
      <h2>Request Behavior</h2>
      <div class="row">
        <div>
          <label for="rate_limit">Requests / second</label>
          <input id="rate_limit" type="number" min="1" step="1">
        </div>
        <div>
          <label for="timeout">Timeout (s)</label>
          <input id="timeout" type="number" min="1">
        </div>
      </div>
      <label for="concurrency">Concurrency</label>
      <input id="concurrency" type="number" min="1">
    </section>

    <section>
      <h2>API Keys (for subdomain discovery)</h2>
      <label for="securitytrails_key">SecurityTrails</label>
      <input id="securitytrails_key" type="text" autocomplete="off">
      <label for="shodan_key">Shodan</label>
      <input id="shodan_key" type="text" autocomplete="off">
    </section>

    <section>
      <h2>Custom Headers</h2>
      <label for="headers">Sent on every request — required by some programs (e.g. X-Correlation-Id, X-Request-Purpose). One per line, "Name: Value".</label>
      <textarea id="headers" rows="4" placeholder="X-Correlation-Id: your_handle&#10;X-Request-Purpose: BugcrowdResearch"></textarea>
    </section>

    <section>
      <h2>Reports</h2>
      <label>Formats</label>
      <div class="check">
        <input id="fmt_html" type="checkbox" checked> <span>HTML</span>
        <input id="fmt_md" type="checkbox" checked> <span>Markdown</span>
        <input id="fmt_json" type="checkbox" checked> <span>JSON</span>
      </div>
    </section>

    <div class="btns">
      <button id="start" onclick="startScan()">Start Scan</button>
      <button id="stop" onclick="stopScan()" disabled>Stop</button>
    </div>
    <button id="shutdown" onclick="shutdown()">Shut down AutoBB GUI</button>
  </div>

  <section>
    <h2>Live Output</h2>
    <pre id="log"></pre>
    <div id="reports"></div>
    <div class="hint">Watch the run here. When it finishes, report links appear above. Verify every finding by hand before submitting a bounty — automated results are leads, not bounties.</div>
  </section>
</main>

<script>
"use strict";
const $ = id => document.getElementById(id);
let es = null;
let scanId = null;
let running = false;

function setStatus(text, cls) {
  const el = $("status");
  el.textContent = text;
  el.className = cls ? cls : "";
}

function logLine(line) {
  const pre = $("log");
  const div = document.createElement("div");
  let text = line;
  let cls = "";
  if (/^\[err\]|^Error|error:/i.test(line)) cls = "err";
  else if (/^\[warn\]|WARN|warning|skipping/i.test(line)) cls = "warn";
  else if (/complete|done|found|resolved|finished/i.test(line)) cls = "ok";
  div.textContent = text;
  if (cls) div.className = cls;
  pre.appendChild(div);
  pre.scrollTop = pre.scrollHeight;
}

function fmt() {
  const f = [];
  if ($("fmt_html").checked) f.push("html");
  if ($("fmt_md").checked) f.push("markdown");
  if ($("fmt_json").checked) f.push("json");
  return f;
}

async function startScan() {
  if (running) return;
  const target = $("target").value.trim();
  if (!target) { alert("Enter a target domain first."); return; }

  $("log").innerHTML = "";
  $("reports").innerHTML = "";
  setStatus("Starting…", "running");

  const payload = {
    target,
    mode: $("mode").value,
    securitytrails_key: $("securitytrails_key").value.trim(),
    shodan_key: $("shodan_key").value.trim(),
    headers: $("headers").value,
    in_scope_only: $("in_scope_only").checked,
    scope_include: $("scope_include").value.trim(),
    scope_exclude: $("scope_exclude").value.trim(),
    rate_limit: parseFloat($("rate_limit").value) || 0,
    concurrency: parseInt($("concurrency").value, 10) || 0,
    timeout: parseInt($("timeout").value, 10) || 0,
    formats: fmt()
  };

  try {
    const resp = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const data = await resp.json();
    if (!resp.ok) { setStatus("Error", "error"); alert(data.error || "failed to start scan"); return; }
    scanId = data.scan;
    running = true;
    $("start").disabled = true;
    $("stop").disabled = false;
    connectEvents();
  } catch (e) {
    setStatus("Error", "error");
    alert("Failed to start scan: " + e);
  }
}

function connectEvents() {
  if (es) es.close();
  es = new EventSource("/events?scan=" + encodeURIComponent(scanId));
  es.addEventListener("output", e => {
    const d = JSON.parse(e.data);
    logLine(d.line || "");
  });
  es.addEventListener("done", e => {
    const d = JSON.parse(e.data);
    finish(d);
  });
  es.onerror = () => { /* EventSource auto-reconnects; done event closes it */ };
}

function finish(d) {
  running = false;
  $("start").disabled = false;
  $("stop").disabled = true;
  if (es) { es.close(); es = null; }

  if (d.code === 0) {
    setStatus("Complete", "done");
    logLine("\n=== Scan finished successfully ===");
  } else {
    setStatus("Failed", "error");
    logLine("\n=== Scan failed (exit " + d.code + ") ===" + (d.error ? " " + d.error : ""));
  }

  const box = $("reports");
  box.innerHTML = "";
  (d.reports || []).forEach(u => {
    const a = document.createElement("a");
    a.href = u;
    a.target = "_blank";
    const name = u.split("/").pop();
    a.textContent = "Open " + name;
    box.appendChild(a);
  });
}

async function stopScan() {
  await fetch("/api/stop", { method: "POST" });
  setStatus("Stopping…", "running");
}

async function shutdown() {
  try { await fetch("/api/shutdown", { method: "POST" }); } catch (e) {}
}

window.addEventListener("load", async () => {
  try {
    const r = await fetch("/api/config");
    const c = await r.json();
    $("securitytrails_key").value = c.securitytrails_key || "";
    $("shodan_key").value = c.shodan_key || "";
    $("headers").value = c.custom_headers || "";
    $("in_scope_only").checked = !!c.in_scope_only;
    $("scope_include").value = c.scope_include || "";
    $("scope_exclude").value = c.scope_exclude || "";
    $("rate_limit").value = c.rate_limit || 50;
    $("concurrency").value = c.concurrency || 20;
    $("timeout").value = c.timeout || 10;
    const f = c.formats || ["html", "markdown", "json"];
    $("fmt_html").checked = f.indexOf("html") >= 0;
    $("fmt_md").checked = f.indexOf("markdown") >= 0;
    $("fmt_json").checked = f.indexOf("json") >= 0;
  } catch (e) { /* form stays at defaults */ }
});
</script>
</body>
</html>`

