"""Commonthing – kontrollierter Erstfehler auf dem Heim-PC.

Ausführung als regulärer Benutzer mit python3 commonthing_trace_probe.py.
Benötigt den vorhandenen Podman- und Diagnose-Cache des Heim-PCs.
Der Test unterbricht einen GET im isolierten Browser und vergleicht den
Netzwerk-Trace mit einem direkten GET. Kein Zugriff auf persönliche Profile.
Bei verändertem Frontend oder fehlendem Cache die Bindung neu prüfen.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

PIN = '52fbb15957e6199d94bbcedb050143c6265b8b002aa64ba607fdfb8e910534d7'
CACHE = Path.home() / '.cache/heimgewebe/diagnostic-browser' / PIN

PROBE = r"""
import json
import os
import re
import urllib.parse
import urllib.request
import zipfile

from playwright.sync_api import sync_playwright

origin = 'https://commonthing.net'

def require(ok, phase):
    if not ok:
        raise RuntimeError(phase)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


get = urllib.request.build_opener(NoRedirect).open


def version():
    with get(origin + '/_app/version.json', timeout=8) as r:
        commit = json.load(r)['commit']
        require(re.fullmatch(r'[0-9a-f]{7,64}', commit), 'unexpected revision')
        return commit

rev = version()
with sync_playwright() as pw:
    b = pw.chromium.launch(headless=True)
    ctx = b.new_context(service_workers='block')
    page = ctx.new_page()
    injected = []
    failed = []

    def route(rt):
        req = rt.request
        if req.method != 'GET' or not req.url.startswith(origin + '/'):
            return rt.abort('blockedbyclient')
        path = urllib.parse.urlsplit(req.url).path
        if req.resource_type == 'script' and re.fullmatch(r'/_app/immutable/entry/[\w.-]+\.js', path) and not injected:
            injected.append(req.url)
            return rt.abort('connectionreset')
        rt.continue_()
    ctx.route('**/*', route)
    page.on('requestfailed', lambda req: failed.append((req.url, req.failure)))
    ctx.tracing.start(screenshots=False, snapshots=True, sources=False)
    response = page.goto(origin + '/map', wait_until='domcontentloaded', timeout=15000)
    for _ in range(50):
        if injected and any(url == injected[0] for url, _ in failed):
            break
        page.wait_for_timeout(100)
    ctx.tracing.stop(path='/tmp/first.zip')
    ctx.close()
    b.close()
require(response and response.status == 200 and len(injected) == 1, 'HTML or injection failed')
url = injected[0]
with zipfile.ZipFile('/tmp/first.zip') as archive:
    data = archive.read('trace.network')
    snapshots = (json.loads(line).get('snapshot', {}) for line in data.splitlines())
    errors = [e['response'].get('_failureText') for e in snapshots
              if e.get('request', {}).get('url') == url]
os.remove('/tmp/first.zip')
client = [err for path, err in failed if path == url]
with get(url, timeout=8) as ctrl:
    check = ctrl.status
    js = ctrl.headers.get_content_type() in ('text/javascript', 'application/javascript')
stable = rev == version()
print(json.dumps(dict(commit=rev, stable=stable, html=response.status,
                      asset=urllib.parse.urlsplit(url).path, client=client, trace=errors,
                      traceNetworkBytes=len(data), direct_asset=check, javascript=js,
                      raw_removed=not os.path.exists('/tmp/first.zip'))))
reset = 'net::ERR_CONNECTION_RESET'
require(reset in client and reset in errors, 'client and network trace must agree')
require(check == 200 and js and stable, 'asset control or revision changed')
"""


def pinned_inputs(cache):
    raw = (cache / 'manifest.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != PIN:
        raise ValueError('Unbekanntes Browser-Manifest')
    manifest = json.loads(raw)
    # Derive the entire offline input from the pin, including pip's expected hashes.
    lock = ''.join(f"/wheels/{w['file']} --hash=sha256:{w['sha256']}\n"
                   for w in manifest['wheels'])
    return manifest['image'], lock


def main():
    image, lock = pinned_inputs(CACHE)
    base = [
        'podman', 'run', '--rm', '--pull=never', '--read-only', '--cap-drop', 'ALL',
        '--security-opt', 'no-new-privileges', '--userns=keep-id',
        '--user', f'{os.getuid()}:{os.getgid()}',
        '--tmpfs', '/tmp:rw,nosuid,nodev,size=512m,mode=1777',
        '--env', 'HOME=/tmp', '--env', 'PYTHONDONTWRITEBYTECODE=1',
    ]
    with tempfile.TemporaryDirectory(prefix='diagnostic-renderer-') as d:
        subprocess.run(base + [
            '--network=none', '-i', '-v', f'{CACHE}:/wheels:ro', '-v', f'{d}:/deps',
            image, 'python', '-m', 'pip', '--isolated', 'install', '--quiet',
            '--disable-pip-version-check', '--no-index', '--require-hashes', '--no-deps',
            '--target=/deps', '-r', '/dev/stdin',
        ], input=lock, text=True, check=True, timeout=40)
        subprocess.run(base + [
            '-v', f'{d}:/deps:ro', '--env', 'PYTHONPATH=/deps',
            image, 'python', '-u', '-c', PROBE,
        ], check=True, timeout=55)


if __name__ == '__main__':
    main()
