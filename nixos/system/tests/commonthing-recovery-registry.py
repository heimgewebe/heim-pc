from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import hashlib, re, json, shutil
root = Path("/etc/recovery-image")
pin = hashlib.sha256((root/"index.json").read_bytes()).hexdigest()
amd = hashlib.sha256((root/"manifest.json").read_bytes()).hexdigest()
class Handler(BaseHTTPRequestHandler):
    def respond(self, body):
        path = self.path.split("?", 1)[0]
        if path in ("/v2", "/v2/"):
            self.send_response(200); self.send_header("Content-Length", "0"); self.send_header("Docker-Distribution-Api-Version","registry/2.0"); self.end_headers(); return
        m=re.fullmatch(r"/v2/library/postgres/(manifests|blobs)/sha256:([a-f0-9]{64})",path)
        if not m:
            self.send_error(404); return
        kind,digest=m.groups()
        if kind=="manifests":
            if digest==pin: f=root/"index.json"
            elif digest==amd: f=root/"manifest.json"
            else: self.send_error(404); return
            media=json.loads(f.read_bytes())["mediaType"]
        else:
            f=root/digest
            media="application/octet-stream"
        if not f.is_file(): self.send_error(404); return
        self.send_response(200); self.send_header("Docker-Distribution-Api-Version","registry/2.0"); self.send_header("Content-Type",media); self.send_header("Docker-Content-Digest","sha256:"+digest); self.send_header("Content-Length",str(f.stat().st_size)); self.end_headers()
        if body:
            with f.open("rb") as stream: shutil.copyfileobj(stream,self.wfile)
    def do_GET(self): self.respond(True)
    def do_HEAD(self): self.respond(False)
ThreadingHTTPServer(("127.0.0.1",5000),Handler).serve_forever()
