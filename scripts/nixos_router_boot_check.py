"""Read the current generation's router probe once after the known LAN is ready."""

import hashlib
import json
import re
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path


def current_link():
    routes = [line.split() for line in Path('/proc/net/route').read_text().splitlines()[1:]]
    active = [r for r in routes if len(r) >= 8 and r[1] == r[7] == '00000000' and int(r[3], 16) & 3 == 3]
    if not active:
        return None
    best = min(int(r[6]) for r in active)
    selected = [r for r in active if int(r[6]) == best]
    if len(selected) != 1:
        return None
    row = selected[0]
    gw = socket.inet_ntoa(struct.pack('=I', int(row[2], 16)))
    for line in Path('/proc/net/arp').read_text().splitlines()[1:]:
        cols = line.split()
        if len(cols) == 6 and cols[0] == gw and cols[5] == row[0] and int(cols[2], 16) & 2:
            return hashlib.sha256((row[0] + ' ' + gw + ' ' + cols[3]).encode()).hexdigest()
    return None


PIN = Path.home() / ".config/grabowski/router-link.sha256"
PROBE = '/run/current-system/sw/bin/heim-pc-network-link-diagnostics'


def check():
    expected_link = PIN.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[a-f0-9]{64}", expected_link):
        return 'invalid-link-pin'
    # Wait only for local route and neighbor metadata. Never loop on credentials.
    for _ in range(60):
        if current_link() == expected_link:
            break
        time.sleep(2)
    else:
        return 'known-link-unavailable'
    result = subprocess.run([PROBE, '--router'], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=40, check=False)
    if result.returncode:
        return 'diagnostic-failed'
    data = json.loads(result.stdout)
    router = data.get('router') or {}
    if data.get('mutations_performed') != []:
        return 'unexpected-mutation-state'
    if router.get('credential_state') != 'loaded':
        return 'app-credential-unavailable'
    action = router.get('actions', {}).get('tr064.Hosts.X_AVM-DE_GetSpecificHostEntryByIP', {})
    if action.get('status') != 'ok':
        return 'authenticated-host-read-failed'
    host = router.get('host') or {}
    if host.get('router_ipv4_matches_local') is not True or host.get('active') is not True:
        return 'local-host-mismatch'
    if current_link() != expected_link:
        return 'link-changed'
    wan_status = (router.get('wan') or {}).get('connection_status')
    print(json.dumps({'generation': Path('/run/current-system').resolve().name[:8],
                      'boot': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                      'authenticated_host_read': True,
                      'wan_connected': (wan_status == 'Connected') if wan_status else None,
                      'speed_matches': host.get('router_reported_speed_mbps') is not None and
                      host.get('router_reported_speed_mbps') == data['evidence'].get('negotiated_speed_mbps'),
                      'receipt_sha256': data.get('receipt_sha256')}))
    return None


if __name__ == '__main__':
    try:
        issue = check()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        issue = type(error).__name__
    if issue:
        sys.exit('Router boot check: ' + issue)
