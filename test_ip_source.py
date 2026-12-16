"""No network, signing secrets, or customer data."""
import base64
import json
import unittest
from unittest.mock import patch

import ip_source as ip
import test_publish


class Sources(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v4 = [f'20.{i//128}.{(i%128)*2}.0/24' for i in range(5050)]
        cls.v6 = ['240e::/32', '240f:1000::/36']
        cls.old = cls.v4 + cls.v6

    def test_backup_same_revision_and_short_circuit(self):
        calls = []
        def fetch(url):
            calls.append(url)
            if '/git/ref/heads/' in url:
                return json.dumps(dict(object=dict(type='commit',sha='a'*40)))
            if url.endswith('china-rir46.txt'):
                return '0.0.0.0/0'
            return '\n'.join(self.v4 if url.endswith('cn.txt') else self.v6)
        values, source, _ = ip.resolve(fetch, self.old)
        self.assertEqual((values, source), (sorted(self.old), 'backup'))
        self.assertTrue(all('/'+'a'*40+'/text/' in u for u in calls[-2:]))
        calls.clear()
        def ok(url):
            return fetch(url) if '/git/ref/heads/' in url else '\n'.join(self.old)
        self.assertEqual(ip.resolve(ok, self.old)[1], 'primary')
        self.assertEqual(len(calls), 1)

    def test_equal_count_large_coverage_change_fails(self):
        for bad in [self.v4+['240e::/40', self.v6[1]], self.v4+['240d::/32', self.v6[1]],
                    self.v4, self.v4[1:]+['23.0.0.0/8']+self.v6]:
            with self.assertRaises(ValueError):
                ip.validate(ip.parse('\n'.join(bad)), self.old)

    def test_malformed_or_disjoint_failures(self):
        for bad in ['bad','0.0.0.0/0','::/0','1.1.1.1/8','::1','fe80::%lo/64']:
            with self.assertRaises(ValueError):
                ip.parse(bad)
        def fail(url):
            raise TimeoutError()
        self.assertEqual(ip.resolve(fail,self.old), (self.old,'retained',''))
        with self.assertRaises(ValueError):
            ip.resolve(fail,[])

    def test_union_collapses_adjacent_networks(self):
        values = ip.collapse(ip.parse('1.2.0.0/25\n1.2.0.128/25\n240e::/32'))
        self.assertEqual(list(map(str,values)), ['1.2.0.0/24','240e::/32'])


class Publication(unittest.TestCase):
    def test_independent_refresh_and_no_op(self):
        f = test_publish.SignedPanelPublicationTests('test_signed_edit_restore_hold_and_resume')
        self.addCleanup(f.doCleanups)
        f.setUp()
        def status():
            return json.loads(base64.b64decode(json.loads((f.path/'sync.json').read_bytes())['payload']))
        last = status()['success']
        old = (f.path/'latest/company_asn.yaml').read_bytes()
        before = (f.path/'latest/version.json').read_bytes()
        with patch('ip_source.resolve', side_effect=lambda fetch,old: (old,'retained','')):
            f.build()
            self.assertEqual(before,(f.path/'latest/version.json').read_bytes())
            self.assertEqual((status()['source'], status()['success']), ('retained',last))
            (f.path/'lists/direct-apps.json').write_text(json.dumps(
                dict(version='1.0.1', packages=['com.test.example'])))
            f.build()
            self.assertNotEqual(before,(f.path/'latest/version.json').read_bytes())
            self.assertEqual(old,(f.path/'latest/company_asn.yaml').read_bytes())
            self.assertIn('com.test.example',(f.path/'latest/direct_apps.yaml').read_text())
            (f.path/'snapshots/2.0.1/company_asn.yaml').write_text('payload: []')
            with self.assertRaisesRegex(ValueError,'invalid prior IP'):
                f.build()
