"""Browser interface for the same workflow as the CLI and Tkinter GUI.

Uses only the standard library (no Tkinter). Run:  py gui_web.py
It starts a local server on 127.0.0.1 and opens your browser.
"""

import json
import os
import secrets
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import client
from errors import ClientError

TOKEN = secrets.token_urlsafe(24)
LOCK = threading.Lock()
EVENTS = []  # (kind, message)
STATE = {"busy": False}


def push(kind, message):
    with LOCK:
        EVENTS.append((kind, message))


def ta_dir() -> Path:
    return Path(client.BASE_DIR) / client.TA_INPUT_DIRNAME


def work(default, recipient, self_test, decrypt_path):
    def report(message):
        push("progress", message)

    try:
        if decrypt_path is not None:
            client.decrypt_file(decrypt_path, report=report)
            completed = True
        else:
            completed = client.run_workflow(
                default, recipient, self_test=self_test, report=report
            )
    except ClientError as error:
        push("error", f"{error.category}: {error.message}")
    except Exception:
        push(
            "error",
            "Unexpected failure. Restart the app and retry; no success was reported.",
        )
    else:
        if decrypt_path is not None:
            push("done", "Decryption complete.")
        elif self_test:
            push("done", "Self-test passed.")
        else:
            push(
                "done", "Encryption complete." if completed else "No certificate found."
            )
    finally:
        STATE["busy"] = False


PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>El Gamal and Certificates</title>
<style>
 body{font-family:Segoe UI,system-ui,sans-serif;max-width:680px;margin:32px auto;padding:0 16px;color:#222}
 h1{font-size:22px;margin-bottom:4px} p.sub{margin-top:0;color:#555}
 label{display:block;margin:14px 0 4px;font-size:14px}
 input,select{width:100%;padding:8px;font-size:15px;box-sizing:border-box}
 .row{display:flex;gap:10px;margin-top:16px;flex-wrap:wrap}
 button{padding:9px 16px;font-size:15px;cursor:pointer}
 button:disabled{opacity:.5;cursor:not-allowed}
 #status{margin-top:18px;font-weight:600}
 #log{margin-top:8px;background:#f5f5f5;border:1px solid #ddd;padding:10px;height:220px;
      overflow:auto;white-space:pre-wrap;font-family:Consolas,monospace;font-size:13px}
 small{color:#666}
</style></head><body>
<h1>El Gamal key exchange</h1>
<p class="sub">Encrypt a new AES key or decrypt a file received.</p>

<label for="default">Default username (your server account)</label>
<input id="default" value="__DEFAULT__" autocomplete="off">
<label for="recipient">Recipient username</label>
<input id="recipient" autocomplete="off">

<div class="row">
 <button id="enc">Encrypt AES key</button>
 <button id="test">Test with my keys</button>
</div>

<label for="file">Decrypt a file received from user</label>
<select id="file"></select>
<div class="row"><button id="dec">Decrypt AES key</button>
 <button id="refresh" type="button">Refresh file list</button></div>
<small>Self-test uses your default username. Decryption needs only your local keys.
Generated files are saved in the results folder beside the app.</small>

<div id="status">Ready</div>
<div id="log"></div>

<script>
const TOKEN="__TOKEN__";
let since=0, busy=false;
const $=id=>document.getElementById(id);
const log=m=>{const l=$("log");l.textContent+=m+"\\n";l.scrollTop=l.scrollHeight};
function setBusy(b){busy=b;["default","recipient","file","enc","test","dec","refresh"].forEach(i=>$(i).disabled=b)}

async function loadFiles(){
  const r=await fetch("/files?token="+TOKEN);const j=await r.json();
  const s=$("file");s.innerHTML="";
  if(!j.files.length){s.innerHTML="<option value=''>(no .txt files found)</option>";return}
  j.files.forEach(f=>{const o=document.createElement("option");o.value=o.textContent=f;s.appendChild(o)});
}
async function start(mode){
  if(busy)return;
  $("log").textContent="";
  const body={token:TOKEN,mode,default:$("default").value,recipient:$("recipient").value,file:$("file").value};
  const r=await fetch("/start",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  const j=await r.json();
  if(!j.ok){$("status").textContent="Check your input";log(j.error);return}
  setBusy(true);
  $("status").textContent={encrypt:"Encrypting...",test:"Running self-test...",decrypt:"Decrypting..."}[mode];
}
async function poll(){
  try{
    const r=await fetch("/events?token="+TOKEN+"&since="+since);const j=await r.json();
    j.events.forEach(([k,m])=>{
      log(m);
      if(k==="done"){$("status").textContent=m;setBusy(false)}
      if(k==="error"){$("status").textContent="Operation failed - see details below";setBusy(false)}
    });
    since=j.next;
    if(j.busy&&!busy)setBusy(true);
  }catch(e){}
  setTimeout(poll,400);
}
$("enc").onclick=()=>start("encrypt");
$("test").onclick=()=>start("test");
$("dec").onclick=()=>start("decrypt");
$("refresh").onclick=loadFiles;
document.addEventListener("keydown",e=>{if(e.key==="Enter"&&e.target.tagName==="INPUT")start("encrypt")});
loadFiles();poll();
</script></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _host_ok(self):
        port = self.server.server_address[1]
        return self.headers.get("Host", "") in (
            f"127.0.0.1:{port}",
            f"localhost:{port}",
        )

    def _send(self, code, body, ctype="application/json"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj))

    def do_GET(self):
        if not self._host_ok():
            return self._json({"error": "bad host"}, 403)
        url = urlparse(self.path)
        q = parse_qs(url.query)
        if url.path == "/":
            default = os.environ.get("CRYPTO_USERNAME", "").strip()
            html = PAGE.replace("__TOKEN__", TOKEN).replace(
                "__DEFAULT__", default.replace("&", "&amp;").replace('"', "&quot;")
            )
            return self._send(200, html, "text/html")
        if q.get("token", [""])[0] != TOKEN:
            return self._json({"error": "forbidden"}, 403)
        if url.path == "/files":
            d = ta_dir()
            files = sorted(p.name for p in d.glob("*.txt")) if d.is_dir() else []
            return self._json({"files": files})
        if url.path == "/events":
            try:
                since = int(q.get("since", ["0"])[0])
            except ValueError:
                since = 0
            with LOCK:
                new = EVENTS[since:]
                nxt = len(EVENTS)
            return self._json({"events": new, "next": nxt, "busy": STATE["busy"]})
        self._json({"error": "not found"}, 404)

    def do_POST(self):
        if not self._host_ok():
            return self._json({"ok": False, "error": "bad host"}, 403)
        if self.path != "/start":
            return self._json({"ok": False, "error": "not found"}, 404)
        try:
            length = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(min(length, 10_000)) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return self._json({"ok": False, "error": "Invalid request."}, 400)
        if data.get("token") != TOKEN:
            return self._json({"ok": False, "error": "forbidden"}, 403)
        if STATE["busy"]:
            return self._json(
                {"ok": False, "error": "An operation is already running."}
            )

        mode = data.get("mode")
        default = recipient = ""
        decrypt_path = None
        try:
            if mode == "decrypt":
                name = str(data.get("file", ""))
                d = ta_dir().resolve()
                path = (d / name).resolve()
                if not name or path.parent != d or not path.is_file():
                    return self._json({"ok": False, "error": "Select a valid file."})
                decrypt_path = path
            elif mode in ("encrypt", "test"):
                default = client.validate_username(str(data.get("default", "")))
                recipient = client.validate_username(
                    default if mode == "test" else str(data.get("recipient", "")),
                    recipient=True,
                )
            else:
                return self._json({"ok": False, "error": "Unknown action."})
        except ClientError as error:
            return self._json({"ok": False, "error": error.message})

        STATE["busy"] = True
        with LOCK:
            EVENTS.append(
                (
                    "progress",
                    (
                        "Starting local decryption..."
                        if decrypt_path
                        else (
                            "Connecting and testing with your keys..."
                            if mode == "test"
                            else "Starting encryption..."
                        )
                    ),
                )
            )
        threading.Thread(
            target=work,
            args=(default, recipient, mode == "test", decrypt_path),
            daemon=True,
        ).start()
        self._json({"ok": True})


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/"
    print(f"Open {url} in your browser (Ctrl+C to stop).")
    threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
