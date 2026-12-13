"""SentinelKit local web UI — stdlib only, zero dependencies.

Serves a single-page dashboard plus JSON API endpoints that reuse the
existing headers/logs/secrets module functions. Binds localhost by
default; this is a local tool, not a hosted service.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__
from .headers import FetchError, build_report, evaluate_headers, fetch_headers
from .logs import DEFAULT_THRESHOLD, analyze_lines as analyze_log_lines
from .secrets import analyze_lines as analyze_secret_lines

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
MAX_BODY_BYTES = 1_000_000        # pasted text / JSON payloads
MAX_FILE_BYTES = 5_000_000        # secrets path scan
MAX_TIMEOUT = 30.0

_SAMPLE_LOG = """Dec 12 08:01:10 host sshd[101]: Accepted password for alice from 192.0.2.10 port 51022 ssh2
Dec 12 08:02:03 host sshd[102]: Failed password for root from 203.0.113.7 port 41001 ssh2
Dec 12 08:02:05 host sshd[102]: Failed password for root from 203.0.113.7 port 41002 ssh2
Dec 12 08:02:07 host sshd[102]: Failed password for admin from 203.0.113.7 port 41003 ssh2
Dec 12 08:02:09 host sshd[102]: Failed password for invalid user test from 203.0.113.7 port 41004 ssh2
Dec 12 08:02:11 host sshd[102]: Failed password for root from 203.0.113.7 port 41005 ssh2
Dec 12 08:02:13 host sshd[102]: Failed password for root from 203.0.113.7 port 41006 ssh2
Dec 12 08:02:31 host sshd[102]: Accepted password for root from 203.0.113.7 port 41013 ssh2
"""


class ApiError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def _require_text(payload, field="text"):
    text = payload.get(field)
    if not isinstance(text, str) or not text.strip():
        raise ApiError(f"'{field}' is required and must be non-empty text")
    if len(text.encode("utf-8", "ignore")) > MAX_BODY_BYTES:
        raise ApiError("input too large (1 MB limit)", status=413)
    return text


def api_headers(payload):
    url = payload.get("url")
    if not isinstance(url, str) or not url.strip():
        raise ApiError("'url' is required")
    timeout = payload.get("timeout", 10)
    try:
        timeout = float(timeout)
    except (TypeError, ValueError):
        raise ApiError("'timeout' must be a number")
    if not 0 < timeout <= MAX_TIMEOUT:
        raise ApiError(f"'timeout' must be between 0 and {MAX_TIMEOUT:g} seconds")
    try:
        result = fetch_headers(url.strip(), timeout=timeout)
    except ValueError as exc:
        raise ApiError(str(exc))
    except FetchError as exc:
        raise ApiError(str(exc), status=502)
    return build_report(result, evaluate_headers(result.headers))


def api_logs(payload):
    text = _require_text(payload)
    threshold = payload.get("threshold", DEFAULT_THRESHOLD)
    if isinstance(threshold, bool) or not isinstance(threshold, int) \
            or threshold < 1:
        raise ApiError("'threshold' must be an integer >= 1")
    allowlist = payload.get("allowlist", [])
    if isinstance(allowlist, str):
        allowlist = [a.strip() for a in allowlist.split(",") if a.strip()]
    if not isinstance(allowlist, list) or \
            not all(isinstance(a, str) for a in allowlist):
        raise ApiError("'allowlist' must be a list of IP/CIDR strings")
    try:
        return analyze_log_lines(text.splitlines(), threshold=threshold,
                                 allowlist=allowlist)
    except ValueError as exc:
        raise ApiError(str(exc))


def api_secrets(payload):
    path = payload.get("path")
    if isinstance(path, str) and path.strip():
        target = Path(path.strip()).expanduser()
        if target.is_symlink() or not target.is_file():
            raise ApiError(f"not a regular file: {path}")
        if target.stat().st_size > MAX_FILE_BYTES:
            raise ApiError("file too large (5 MB limit)", status=413)
        try:
            with open(target, encoding="utf-8", errors="ignore") as handle:
                return analyze_secret_lines(handle, source=str(target))
        except OSError as exc:
            raise ApiError(f"could not read file: {exc}")
    text = _require_text(payload)
    return analyze_secret_lines(text.splitlines(), source="<pasted text>")


ROUTES = {"/api/headers": api_headers, "/api/logs": api_logs,
          "/api/secrets": api_secrets}


def sample_log_text():
    for candidate in (Path.cwd() / "examples" / "sample-auth.log",
                      Path(__file__).resolve().parent.parent
                      / "examples" / "sample-auth.log"):
        try:
            if candidate.is_file():
                return candidate.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            pass
    return _SAMPLE_LOG


class Handler(BaseHTTPRequestHandler):
    server_version = f"SentinelKit/{__version__}"

    def log_message(self, *args):  # keep terminal clean
        pass

    def _send(self, status, body, content_type):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status, obj):
        self._send(status, json.dumps(obj), "application/json")

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(200, PAGE, "text/html; charset=utf-8")
        elif self.path == "/api/health":
            self._json(200, {"status": "ok", "service": "sentinelkit-ui",
                             "version": __version__})
        elif self.path == "/api/sample-log":
            self._json(200, {"text": sample_log_text()})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        handler = ROUTES.get(self.path)
        if handler is None:
            self._json(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            self._json(400, {"error": "empty request body"})
            return
        if length > MAX_BODY_BYTES + 65536:
            self._json(413, {"error": "request too large (1 MB limit)"})
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._json(400, {"error": "request body must be JSON"})
            return
        if not isinstance(payload, dict):
            self._json(400, {"error": "request body must be a JSON object"})
            return
        try:
            self._json(200, handler(payload))
        except ApiError as exc:
            self._json(exc.status, {"error": str(exc)})
        except Exception:  # never leak internals to the page
            self._json(500, {"error": "internal error"})


def make_server(host=DEFAULT_HOST, port=DEFAULT_PORT):
    return ThreadingHTTPServer((host, port), Handler)


def serve(host=DEFAULT_HOST, port=DEFAULT_PORT):
    server = make_server(host, port)
    print(f"SentinelKit UI: http://{host}:{server.server_address[1]}  "
          "(Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


PAGE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SentinelKit — Security Checks</title>
<style>
:root{--bg:#0b1220;--card:#111a2e;--line:#22304d;--text:#e8edf7;--muted:#93a3bd;
--accent:#38bdf8;--ok:#34d399;--warn:#fbbf24;--bad:#f87171;--crit:#ef4444}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
background:var(--bg);color:var(--text)}
header{padding:28px 20px 8px;max-width:1060px;margin:auto}
h1{margin:0;font-size:30px;letter-spacing:-.02em}h1 span{color:var(--accent)}
.sub{color:var(--muted);margin-top:6px}
main{max-width:1060px;margin:auto;padding:16px 20px 48px;display:grid;gap:18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:20px}
.card h2{margin:0 0 4px;font-size:19px}.card p{color:var(--muted);margin:0 0 14px;font-size:14px}
.row{display:flex;gap:10px;flex-wrap:wrap}
input,textarea,select{background:#0d1628;border:1px solid var(--line);border-radius:10px;
color:var(--text);padding:11px 13px;font-size:15px}
input{flex:1;min-width:220px}textarea{width:100%;min-height:130px;font-family:ui-monospace,monospace;font-size:13px}
button{background:var(--accent);color:#04263b;border:0;border-radius:10px;padding:11px 20px;
font-weight:700;font-size:15px;cursor:pointer}button.ghost{background:transparent;color:var(--accent);
border:1px solid var(--line)}button:disabled{opacity:.5;cursor:wait}
.result{margin-top:16px}.hidden{display:none}
.score{display:flex;gap:16px;align-items:center;flex-wrap:wrap}
.grade{font-size:52px;font-weight:800;line-height:1}
.pill{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:700}
.pass{background:rgba(52,211,153,.15);color:var(--ok)}.miss{background:rgba(248,113,113,.15);color:var(--bad)}
.sev-medium{background:rgba(251,191,36,.15);color:var(--warn)}
.sev-high{background:rgba(248,113,113,.18);color:var(--bad)}
.sev-critical{background:rgba(239,68,68,.25);color:#fca5a5}
table{width:100%;border-collapse:collapse;margin-top:12px;font-size:14px}
th,td{text-align:left;padding:9px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600}.mono{font-family:ui-monospace,monospace;font-size:13px;word-break:break-all}
.err{color:var(--bad);margin-top:12px}.okmsg{color:var(--ok);margin-top:12px;font-weight:600}
pre{background:#0d1628;border:1px solid var(--line);border-radius:10px;padding:14px;overflow:auto;
font-size:12.5px;max-height:340px}
.tools{margin-top:12px;display:flex;gap:10px;flex-wrap:wrap}
footer{color:var(--muted);text-align:center;padding:0 20px 32px;font-size:13px}
@media(max-width:640px){.grade{font-size:40px}th,td{padding:7px 5px}}
</style></head><body>
<header><h1>Sentinel<span>Kit</span></h1>
<div class="sub">Headers · Logs · Secrets — local checks, zero dependencies. Nothing leaves this machine except the URL you ask it to fetch.</div></header>
<main>
<section class="card"><h2>HTTP Headers</h2><p>Score a site's security headers (HSTS, CSP, and friends).</p>
<div class="row"><input id="h-url" placeholder="example.com or https://example.com" autocomplete="off">
<button id="h-run">Check headers</button></div><div class="result" id="h-out"></div></section>

<section class="card"><h2>Log Analysis</h2><p>Paste auth-log lines or load the sample; flags brute-force sources.</p>
<textarea id="l-text" placeholder="Paste auth log lines here…"></textarea>
<div class="row" style="margin-top:10px">
<label style="color:var(--muted);font-size:14px">Threshold <input id="l-thr" type="number" value="5" min="1" style="width:80px;flex:none"></label>
<input id="l-allow" placeholder="Allowlist IPs/CIDRs (comma separated, optional)">
<button class="ghost" id="l-sample">Load sample</button><button id="l-run">Analyze logs</button></div>
<div class="result" id="l-out"></div></section>

<section class="card"><h2>Secrets Scan</h2><p>Paste text or give a local file path. Values are always redacted.</p>
<textarea id="s-text" placeholder="Paste config/code text here…"></textarea>
<div class="row" style="margin-top:10px"><input id="s-path" placeholder="…or local file path, e.g. ./config.py">
<button id="s-run">Scan for secrets</button></div><div class="result" id="s-out"></div></section>
</main>
<footer>SentinelKit — securing systems at scale, one check at a time.</footer>
<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
async function post(path,body){
  const r=await fetch(path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  const data=await r.json().catch(()=>({error:"bad response"}));
  if(!r.ok) throw new Error(data.error||("HTTP "+r.status));
  return data;
}
function jsonTools(out,data,name){
  const wrap=document.createElement("div");wrap.className="tools";
  const view=document.createElement("button");view.className="ghost";view.textContent="View JSON";
  const dl=document.createElement("button");dl.className="ghost";dl.textContent="Download JSON";
  const pre=document.createElement("pre");pre.className="hidden";pre.textContent=JSON.stringify(data,null,2);
  view.onclick=()=>pre.classList.toggle("hidden");
  dl.onclick=()=>{const a=document.createElement("a");
    a.href=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:"application/json"}));
    a.download=name;a.click();URL.revokeObjectURL(a.href);};
  wrap.append(view,dl);out.append(wrap,pre);
}
async function run(btn,out,fn){
  btn.disabled=true;out.innerHTML="";
  try{await fn();}catch(e){out.innerHTML='<div class="err">'+esc(e.message)+"</div>";}
  btn.disabled=false;
}
$("h-run").onclick=()=>run($("h-run"),$("h-out"),async()=>{
  const d=await post("/api/headers",{url:$("h-url").value});
  const colour=d.score>=80?"var(--ok)":d.score>=60?"var(--warn)":"var(--bad)";
  let h='<div class="score"><div class="grade" style="color:'+colour+'">'+esc(d.grade)+'</div><div><b>'+d.score+'/100</b> · '+d.present+'/'+d.total+' headers present<br><span class="mono">'+esc(d.url)+'</span>'+(d.status?" · HTTP "+d.status:"")+"</div></div><table><tr><th>Status</th><th>Header</th><th>Value / why it matters</th><th>Points</th></tr>";
  for(const f of d.findings)h+="<tr><td><span class='pill "+(f.present?"pass'>PASS":"miss'>MISS")+"</span></td><td class='mono'>"+esc(f.header)+"</td><td class='mono'>"+esc(f.present?f.value:f.why_it_matters)+"</td><td>"+f.points+"/"+f.weight+"</td></tr>";
  $("h-out").innerHTML=h+"</table>";jsonTools($("h-out"),d,"sentinelkit-headers.json");
});
$("l-sample").onclick=async()=>{const r=await fetch("/api/sample-log");$("l-text").value=(await r.json()).text;};
$("l-run").onclick=()=>run($("l-run"),$("l-out"),async()=>{
  const d=await post("/api/logs",{text:$("l-text").value,threshold:Number($("l-thr").value)||5,allowlist:$("l-allow").value});
  let h="<b>"+d.lines+" lines · "+d.events+" events · "+d.failures+" failures · "+d.successes+" successes</b>";
  if(!d.suspects.length)h+='<div class="okmsg">No brute-force patterns at or above threshold '+d.threshold+".</div>";
  else{h+="<table><tr><th>Severity</th><th>Source IP</th><th>Failures</th><th>Users targeted</th><th>Compromise?</th></tr>";
    for(const s of d.suspects)h+="<tr><td><span class='pill sev-"+esc(s.severity)+"'>"+esc(s.severity)+"</span></td><td class='mono'>"+esc(s.ip)+"</td><td>"+s.failures+"</td><td>"+esc(s.users.join(", ")||"—")+"</td><td>"+(s.possible_compromise?'<span class="pill sev-critical">possible compromise</span>':"—")+"</td></tr>";
    h+="</table>";}
  $("l-out").innerHTML=h;jsonTools($("l-out"),d,"sentinelkit-logs.json");
});
$("s-run").onclick=()=>run($("s-run"),$("s-out"),async()=>{
  const body=$("s-path").value.trim()?{path:$("s-path").value.trim()}:{text:$("s-text").value};
  const d=await post("/api/secrets",body);
  let h="<b>"+d.total+" potential secret(s)</b> in "+esc(d.source)+" ("+d.lines+" lines)";
  if(!d.findings.length)h+='<div class="okmsg">Clean. No secrets found.</div>';
  else{h+="<table><tr><th>Severity</th><th>Type</th><th>Location</th><th>Value</th></tr>";
    for(const f of d.findings)h+="<tr><td><span class='pill sev-"+esc(f.severity)+"'>"+esc(f.severity)+"</span></td><td>"+esc(f.type)+"</td><td class='mono'>line "+f.line+":"+f.column+"</td><td class='mono'>"+esc(f.value)+"</td></tr>";
    h+="</table><p>Rotate anything real and remove it from the file.</p>";}
  $("s-out").innerHTML=h;jsonTools($("s-out"),d,"sentinelkit-secrets.json");
});
</script></body></html>
"""
