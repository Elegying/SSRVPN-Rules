"""Domestic CIDR sources. Keep the BGP + RIR fallback semantics of older releases."""
import base64
import http.client
import ipaddress
import json
import re
import subprocess
import tempfile
import time
from pathlib import Path

from review import review_changes, write_report

NAME = 'company_asn.yaml'
PRIMARY = 'gaoyifan/china-operator-ip'
SECONDARY = 'Loyalsoldier/geoip'


def revision(fetch, repo, branch):
    obj = json.loads(fetch(f'https://api.github.com/repos/{repo}/git/ref/heads/{branch}'))
    ref = obj.get('object') if isinstance(obj, dict) else None
    if not isinstance(ref, dict) or ref.get('type') != 'commit' or not isinstance(ref.get('sha'), str) or not re.fullmatch('[0-9a-f]{40}', ref['sha']):
        raise ValueError('invalid IP source reference')
    return ref['sha']


def parse(text):
    lines = text.splitlines()
    if not lines or len(lines) > 40000 or any('/' not in s or '%' in s for s in lines):
        raise ValueError('invalid prefix data')
    nets = [ipaddress.ip_network(s, strict=True) for s in lines]
    if any(n.prefixlen < (8 if n.version == 4 else 16) for n in nets):
        raise ValueError('unexpected broad prefix')
    return nets


def collapse(nets):
    return [n for v in (4, 6) for n in ipaddress.collapse_addresses(i for i in nets if i.version == v)]


def validate(nets, previous):
    networks = collapse(nets)
    values = sorted(str(n) for n in networks)
    parse('\n'.join(values))
    if not 5000 <= len(values) <= 20000:
        raise ValueError('unexpected IP list size')
    if previous:
        if not 0.8 * len(previous) <= len(values) <= 1.2 * len(previous):
            raise ValueError('abnormal IP prefix count')
        review_changes({NAME: values}, {NAME: previous}, {NAME})
        old = collapse(parse('\n'.join(previous)))
        union = collapse(old + networks)
    for v in (4, 6):
        def size(items):
            return sum(n.num_addresses for n in items if n.version == v)
        now = size(networks)
        if not now:
            raise ValueError('missing address family')
        if previous:
            before, total = size(old), size(union)
            # Check both directions; equal counts can hide a large replacement.
            if not before or max(total - before, total - now) * 20 > before:
                raise ValueError(f'abnormal IPv{v} address coverage')
    return values


def resolve(fetch, previous):
    for source, repo, branch, files in (
        ('primary', PRIMARY, 'ip-lists', ['china-rir46.txt']),
        ('backup', SECONDARY, 'release', ['text/cn.txt', 'text/cn-without-bgp.txt']),
    ):
        try:
            sha = revision(fetch, repo, branch)
            parts = [parse(fetch(f'https://raw.githubusercontent.com/{repo}/{sha}/{name}')) for name in files]
            if len(parts) == 2:
                raw = [n for part in parts for n in collapse(part)]
                if sum(n.num_addresses for n in raw) != sum(n.num_addresses for n in collapse(raw)):
                    raise ValueError('overlapping backup sources')
            values = validate([n for part in parts for n in part], previous)
            write_report(f'IP provider: {source} {sha} ({len(values)} prefixes)')
            return values, source, sha
        except (ValueError, OSError, http.client.HTTPException, RecursionError) as exc:
            write_report(f'IP provider {source} rejected ({type(exc).__name__})')
    if not previous:
        raise ValueError('no verified IP snapshot to retain')
    write_report('IP update unavailable, retaining the previous signed provider')
    return previous, 'retained', ''


def receipt(root, key, version, source, sha):
    """A no-change scan also produces a receipt, never an empty client update."""
    path = root / 'sync.json'
    now = int(time.time())
    success = 0
    with tempfile.TemporaryDirectory() as temp:
        msg, sig = Path(temp)/'msg', Path(temp)/'sig'
        verify = ['openssl', 'pkeyutl', '-verify', '-rawin', '-pubin', '-inkey',
                  str(root/'public-key.pem'), '-in', str(msg), '-sigfile', str(sig)]
        prefix = b'SSRVPN source v1\n'
        if source in ('primary', 'backup'):
            success = now
        elif path.exists():
            old = json.loads(path.read_bytes())
            data = base64.b64decode(old['payload'], validate=True)
            msg.write_bytes(prefix + data)
            sig.write_bytes(base64.b64decode(old['signature'], validate=True))
            subprocess.run(verify, check=True, capture_output=True)
            success = json.loads(data)['success']
        data = json.dumps(dict(version=version, checked=now, success=success,
                               source=source, revision=sha), sort_keys=True).encode()
        msg.write_bytes(prefix + data)
        subprocess.run(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', str(key),
                        '-in', str(msg), '-out', str(sig)], check=True, capture_output=True)
        subprocess.run(verify, check=True, capture_output=True)
        envelope = dict(payload=base64.b64encode(data).decode(), signature=base64.b64encode(sig.read_bytes()).decode())
        tmp = path.with_suffix('.tmp')
        tmp.write_text(json.dumps(envelope) + '\n')
        tmp.replace(path)
