"""Data-only input for the existing signed rule publisher."""
import base64
import hashlib
import fnmatch
import json
import re
import subprocess
import tempfile
from pathlib import Path

NAMES = {'direct': 'china_domains.yaml', 'proxy': 'user_feedback_rules.yaml'}
EMPTY = dict(direct=[], proxy=[], frozen=False, request='')
HOST = re.compile(r'(?:\+\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')


def validate(direct, proxy):
    if not isinstance(direct, list) or not isinstance(proxy, list):
        raise ValueError('expected domain lists')
    items = direct + proxy
    if any(not isinstance(v, str) or len(v) > 253 or not HOST.fullmatch(v) for v in items):
        raise ValueError('invalid panel domain')
    if len(set(items)) != len(items) or len(items) > 200 or sum(map(len, items)) > 4000:
        raise ValueError('oversize or duplicate domain list')
    for a in direct:
        for b in proxy:
            if (a.removeprefix('+.') == b.removeprefix('+.') or
                    (a.startswith('+.') and b.endswith(a[1:])) or
                    (b.startswith('+.') and a.endswith(b[1:]))):
                raise ValueError('overlapping panel routes')


def verified(root, version):
    if not re.fullmatch(r'[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}', version):
        raise ValueError('invalid snapshot version')
    folder = root / 'snapshots' / version
    index = json.loads((folder / 'version.json').read_bytes())
    raw = (folder / 'manifest.json').read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    manifest = json.loads(raw)
    if (index['manifestSha256'] != digest or index['version'] != version or
            manifest['version'] != version or manifest['schemaVersion'] != 1 or index['schemaVersion'] != 1):
        raise ValueError('invalid snapshot')
    with tempfile.TemporaryDirectory() as tmp:
        message, signature = Path(tmp)/'msg', Path(tmp)/'sig'
        message.write_bytes(f'SSRVPN rules v1\n{version}\n{digest}\n'.encode())
        signature.write_bytes(base64.b64decode(index['signature'], validate=True))
        subprocess.run(['openssl', 'pkeyutl', '-verify', '-rawin', '-pubin', '-inkey',
                        str(root/'public-key.pem'), '-in', str(message), '-sigfile', str(signature)],
                       check=True, capture_output=True)
    return manifest, digest


def prepare(root, previous, request):
    """Return signed panel metadata and an optional frozen data source."""
    before = (previous or {}).get('panel', EMPTY)
    validate(before['direct'], before['proxy'])
    if not request:
        return before, previous if before['frozen'] else None
    if not previous or not isinstance(request, dict):
        raise ValueError('missing baseline')
    manifest, digest = verified(root, previous['version'])
    if request['base'] != digest or previous != manifest or not re.fullmatch('[a-f0-9]{32}', request['id']):
        raise ValueError('stale or invalid request')
    action = request['action']
    if action == 'restore':
        version = request['version']
        target, _ = verified(root, version)
        if tuple(map(int, version.split('.'))) >= tuple(map(int, previous['version'].split('.'))):
            raise ValueError('restore requires an older snapshot')
        meta = dict(target.get('panel', EMPTY), frozen=True)
        validate(meta['direct'], meta['proxy'])
        return dict(meta, request=request['id']), target
    if action == 'resume' and before['frozen']:
        return dict(before, request=request['id'], frozen=False), None
    if action != 'edit' or before['frozen']:
        raise ValueError('invalid transition')
    validate(request['direct'], request['proxy'])
    return dict(direct=sorted(request['direct']), proxy=sorted(request['proxy']), frozen=False,
                request=request['id']), previous


def load_snapshot(root, source, old_entries, read_payload):
    entries = {e['name']: e for e in source['files']}
    if entries.keys() != old_entries.keys() or len(entries) != len(source['files']):
        raise ValueError('incompatible snapshot')
    result = {}
    for name, e in entries.items():
        if e['behavior'] != old_entries[name]['behavior']:
            raise ValueError('provider type changed')
        data = (root/'snapshots'/source['version']/name).read_bytes()
        if hashlib.sha256(data).hexdigest() != e['sha256']:
            raise ValueError('invalid historical payload')
        result[name] = read_payload(data.decode(), e['behavior'])
    return result


def check_direct_targets(panel, payloads):
    """Proxy providers precede the domestic list on all three clients."""
    if not panel['direct']:
        return
    exact, suffixes, patterns = set(), set(), []
    for name in ('gfw.yaml', 'foreign_services.yaml', 'ai_services.yaml',
                 'streaming_services.yaml', 'user_feedback_rules.yaml'):
        for item in payloads[name]:
            base = item.removeprefix('+.')
            if '*' in base or '?' in base:
                patterns.append(item)
            elif item.startswith('+.'):
                suffixes.add(base)
            else:
                exact.add(base)
    for item in panel['direct']:
        domain = item.removeprefix('+.')
        parts = domain.split('.')
        if (domain in exact or any('.'.join(parts[i:]) in suffixes for i in range(len(parts))) or
                any(fnmatch.fnmatchcase(domain, pat.removeprefix('+.')) or
                    (pat.startswith('+.') and fnmatch.fnmatchcase(domain, '*.' + pat[2:])) for pat in patterns)):
            raise ValueError('direct target already covered by a higher-priority proxy provider')
