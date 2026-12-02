"""Loopback-only registry for the immutable NixOS recovery VM fixture."""
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import shutil

ROOT = Path("/etc/recovery-image")


def catalog():
    """Build all routes and response metadata from trusted local files once."""
    routes = {}
    for name in ("index.json", "manifest.json"):
        file = ROOT / name
        raw = file.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        media = json.loads(raw)["mediaType"]
        routes[f"/v2/library/postgres/manifests/sha256:{digest}"] = (
            file, media, "sha256:" + digest,
        )
    for file in ROOT.iterdir():
        if re.fullmatch(r"[a-f0-9]{64}", file.name) and file.is_file():
            routes[f"/v2/library/postgres/blobs/sha256:{file.name}"] = (
                file, "application/octet-stream", "sha256:" + file.name,
            )
    return routes


ROUTES = catalog()


class Handler(BaseHTTPRequestHandler):
    def respond(self, body):
        path = self.path.split("?", 1)[0]
        if path in ("/v2", "/v2/"):
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.send_header("Docker-Distribution-Api-Version", "registry/2.0")
            self.end_headers()
            return
        entry = ROUTES.get(path)
        if entry is None:
            self.send_error(404)
            return
        file, media, digest = entry
        self.send_response(200)
        self.send_header("Docker-Distribution-Api-Version", "registry/2.0")
        self.send_header("Content-Type", media)
        self.send_header("Docker-Content-Digest", digest)
        self.send_header("Content-Length", str(file.stat().st_size))
        self.end_headers()
        if body:
            with file.open("rb") as stream:
                shutil.copyfileobj(stream, self.wfile)

    def do_GET(self):
        self.respond(True)

    def do_HEAD(self):
        self.respond(False)


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 5000), Handler).serve_forever()
