"""One verified CU-CN allocation event, only for signed snapshot 2.0.68."""
import hashlib
import ipaddress
import os
from pathlib import Path

import ip_source

BEFORE = 'a836e75cd92e2766fdb18978d6c7b7aa218bf140ac4560c57a69ca5928293f79'
AFTER = '8fc63e323bd50c60690034b3a5cbccfa8a86528968f1f20457083cb08265c52d'
OLD_IP = '032bfc847f6d328f0d409750319b79010564c5d1c7fcd74b451c45dd19fa2e62'
NEW_IP = 'de5703bc0db3e774c96aad562b413ea348bad144b518d248b5d9e792a8d18e8c'
PRIMARY = '84ecef74760e3fb28e4a55a54847b0469c161b68'
BACKUP = '59a496cc9dccc27246a0642106218d0defd6a7fe'
APNIC = 'f9cc217ca1010f04f5f7d62f68ef3b4e0ab2b0bf28406f9db0f3f365c7bec16f'
ADDITIONS = ('2408:9000::/20', '2408:a000::/19', '2408:c000::/18')
OLD_RANGE, NEW_RANGE = '2408:8000::/20', '2408:8000::/17'


def check(data, digest):
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError('reviewed input or output changed')


def require_dispatch(previous_digest, request):
    if (os.environ.get('GITHUB_EVENT_NAME') != 'workflow_dispatch' or
            os.environ.get('GITHUB_REF') != 'refs/heads/main' or
            previous_digest != BEFORE or request is not None):
        raise ValueError('requires explicit manual approval on unchanged main snapshot')


def resolve(fetch, old, encode):
    check(encode(old).encode(), OLD_IP)
    evidence = (Path(os.environ['RUNNER_TEMP']) / 'delegated-apnic-20261231').read_bytes()
    check(evidence, APNIC)
    records = set(evidence.decode().splitlines())
    for prefix in ADDITIONS:
        record = 'apnic|CN|ipv6|' + prefix.replace('/', '|') + '|20261222|allocated'
        if record not in records:
            raise ValueError('APNIC allocation not confirmed')
    delta = sorted(str(n) for n in ipaddress.ip_network(NEW_RANGE).address_exclude(ipaddress.ip_network(OLD_RANGE)))
    if delta != sorted(ADDITIONS) or OLD_RANGE not in old:
        raise ValueError('unexpected allocation boundary')

    def load(repo, revision, name, digest):
        raw = fetch(f'https://raw.githubusercontent.com/{repo}/{revision}/{name}')
        check(raw.encode(), digest)
        return ip_source.parse(raw)

    primary = load(ip_source.PRIMARY, PRIMARY, 'china-rir46.txt',
                   'd8c7d10b659fe511db5ed0986509229f53e21a285cb9ee92e3d0039bb605a04d')
    bgp = load(ip_source.SECONDARY, BACKUP, 'text/cn.txt',
               '94176ac1bee29f219139c7a942d266ce8c79c4c115ba2497e68fff09258cbb3d')
    rir = load(ip_source.SECONDARY, BACKUP, 'text/cn-without-bgp.txt',
               '43f7aff0a11cff02bbac3395fc756260e3fe9ffa8a191d9ac50562db038b2439')
    backup = ip_source.collapse(bgp) + ip_source.collapse(rir)
    if sum(n.num_addresses for n in backup) != sum(n.num_addresses for n in ip_source.collapse(backup)):
        raise ValueError('overlapping backup sources')

    # Measure every other change against the original signed denominator.
    # The publisher still reviews all additions/removals of the complete file.
    def validate(nets):
        values = sorted(str(n) for n in ip_source.collapse(nets))
        if NEW_RANGE not in values:
            raise ValueError('source does not confirm the reviewed allocation')
        remaining = [OLD_RANGE if cidr == NEW_RANGE else cidr for cidr in values]
        ip_source.validate(ip_source.parse('\n'.join(remaining)), old)
        return values

    validate(backup)
    values = validate(primary)
    check(encode(values).encode(), NEW_IP)
    print('Reviewed CU-CN 20261222, two pinned sources and APNIC confirmed')
    return values, 'primary', PRIMARY
