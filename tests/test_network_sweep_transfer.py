"""Passive, synthetic network evidence with real-entry-point collection and scoring."""
from copy import deepcopy
import unittest

from oxmole.detection import collect, predict
from oxmole.network_multiservice import DISCOVERY
from oxmole.network_tool_transfers import TRANSFER


T = 1700000000
CLIENT = '192.168.40.7'
SERVER = '9.3.4.5'


def record(ident, stream, second, **fields):
    return ident, {'_source_path': f'data/sensor/{stream}.json', 'ts': T+second, **fields}


def sweep_burst(n, when, networks=None, ports=(3101,3102)):
    records = []
    for i in range(40):
        peer = f'11.{n}.{i+1}.7' if networks is None else networks(i)
        ident = f'scan-{n}-{i}'
        fields = {'uid': ident, 'id.orig_h': CLIENT, 'id.orig_p': 30000+i, 'id.resp_h': peer,
                  'id.resp_p': ports[i%2], 'proto': 'tcp', 'conn_state':'S0', 'history':'S',
                  'orig_pkts':1, 'resp_pkts':0, 'missed_bytes':0}
        records.append(record(ident,'conn',when+i/1000,**fields))
    return records


def scan():
    return sweep_burst(1,200) + sweep_burst(2,700)


def downloads():
    records = []
    for i, variant in enumerate(('x86', 'arm64', 'mips')):
        for attempt, tool in enumerate(('wget', 'curl')):
            suffix = f'{i}-{attempt}'
            at = 100 + 8*i + 2*attempt
            size = 7000 + i*50
            uid, fuid = 'Stage'+suffix, 'File'+suffix
            route = {'id.orig_h': CLIENT, 'id.orig_p': 41000 + 2*i+attempt, 'id.resp_h': SERVER, 'id.resp_p': 80}
            records.extend([
                record('conn-'+suffix,'conn',at-0.1, **route, uid='Conn'+suffix, proto='tcp', service='http',
                       duration=1.1, conn_state='SF', history='ShADadFf', resp_bytes=size+255),
                record('http-'+suffix,'http',at, **route, uid=uid, resp_fuids=[fuid], method='GET', host=SERVER,
                       uri='/tools/collector.'+variant, response_body_len=size, request_body_len=0,
                       status_code=200, resp_mime_types=['application/x-executable'], user_agent=tool+'/1.2'),
                record('file-'+suffix,'files',at+0.1, fuid=fuid, conn_uids=[uid], tx_hosts=[SERVER], rx_hosts=[CLIENT],
                       source='HTTP', mime_type='application/x-executable', depth=0, is_orig=False, total_bytes=size,
                       seen_bytes=size-300, missing_bytes=300, overflow_bytes=0, timedout=False),
            ])
    return records


def inspect(records):
    rows = collect(records)
    return ({row.ident for row in rows if DISCOVERY in row.corroborated_signals},
            {row.ident for row in rows if TRANSFER in row.corroborated_signals}, predict(rows))


def change(records, prefix, **fields):
    return [(ident, {**row, **fields} if ident.startswith(prefix) else row) for ident,row in records]


class NetworkScanTransfers(unittest.TestCase):
    def test_file_records_with_native_connection_tuple(self):
        records = downloads()
        http = {ident.removeprefix('http-'):row for ident,row in records if ident.startswith('http-')}
        modern = []
        agreeing = []
        keys = ('uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p')
        for ident,row in records:
            if ident.startswith('file-'):
                header = http[ident.removeprefix('file-')]
                route = {k:header[k] for k in keys}
                agreeing.append((ident, {**row, **route}))
                row = {k:v for k,v in row.items() if k not in {'tx_hosts','rx_hosts','conn_uids'}}
                row.update(route)
            else:
                agreeing.append((ident,row))
            modern.append((ident,row))
        expected = {ident for ident,_ in records}
        for batch in (modern,agreeing):
            self.assertEqual(inspect(reversed(scan()+batch))[1],expected)
        for fields in ({'uid':'Different'}, {'uid':['Bad','Ambiguous']}, {'id.orig_p':34567},
                       {'id.resp_p':0}, {'id.resp_h':CLIENT}, {'id.orig_h':SERVER}, {'id.orig_p':'-'}):
            self.assertFalse(inspect(scan()+change(modern,'file-',**fields))[1])
        for fields in ({'conn_uids':['Contradictory']}, {'tx_hosts':[SERVER,SERVER]}, {'rx_hosts':[]}):
            self.assertFalse(inspect(scan()+change(agreeing,'file-',**fields))[1])
        self.assertFalse(inspect(scan()+change(records,'file-',uid='Partial'))[1])

    def test_repeated_sweep_and_file_physical_witnesses(self):
        scans, files = scan(), downloads()
        a, b, prediction = inspect(reversed(scans+files))
        self.assertEqual(a, {ident for ident,_ in scans})
        self.assertEqual(b, {ident for ident,_ in files})
        self.assertEqual(set(prediction['physical_id_set']), a | b)
        self.assertEqual({i.partition('-')[0] for i in prediction['ta_physical_ids']['TA0011']},
                         {'http','file','conn'})
        self.assertFalse(inspect(scans)[1])

    def test_unanswered_retry_supports_only_independently_completed_downloads(self):
        records = [(i,r) for i,r in downloads() if i not in {'conn-2-1','file-2-1'}]
        retry = next(r for i,r in records if i=='http-2-1')
        for key in ('resp_fuids','resp_mime_types','status_code'):
            retry.pop(key)
        retry['response_body_len']=0
        expected={i for i,r in records if i!='http-2-1'}
        self.assertEqual(inspect(reversed(scan()+records))[1],expected)
        for fields in ({'status_code':404}, {'uid':'Stage2-0'}, {'id.orig_p':41004},
                       {'user_agent':'wget/1.0'}, {'resp_fuids':['a','b']}, {'response_body_len':1024},
                       {'id.resp_h':'9.4.5.6'}, {'ts':T+270}, {'uri':'/tools/collector.mipsel'}):
            with self.subTest(fields=fields):
                self.assertFalse(inspect(scan()+change(records,'http-2-1',**fields))[1])
        self.assertFalse(inspect(scan()+records+[('dup-retry',retry.copy())])[1])
        fewer=[(i,r) for i,r in records if i not in {'conn-1-1','file-1-1','http-1-1'}]
        self.assertFalse(inspect(scan()+fewer)[1])

    def test_recurrence_requires_fresh_public_networks_and_repeated_services(self):
        first = sweep_burst(1,200)
        cases = {
            'single burst': [],
            'same recurring monitor endpoints': sweep_burst(2,700,lambda i:f'11.1.{i+1}.7'),
            'same recurring networks': sweep_burst(2,700,lambda i:f'11.1.{i+1}.8'),
            'within one prefix': sweep_burst(2,700,lambda i:f'11.4.2.{i+1}'),
            'one port in common': sweep_burst(2,700,ports=(3101,3202)),
            'close retry': sweep_burst(2,206),
            'too distant': sweep_burst(2,5000),
            'private networks': sweep_burst(2,700,lambda i:f'10.2.{i+1}.8'),
            'different observer': change(sweep_burst(2,700),'scan',observer={'name':'south'}),
            'foreign client': change(sweep_burst(2,700),'scan',**{'id.orig_h':'192.168.40.8'}),
            'packet loss': change(sweep_burst(2,700),'scan',missed_bytes=3),
            'unobserved responder count': change(sweep_burst(2,700),'scan',resp_pkts='-'),
        }
        for name, second in cases.items():
            with self.subTest(name=name):
                self.assertFalse(inspect(first+second)[0])
        incidental = sweep_burst(3,700,ports=(4600,4600))
        selected, _, _ = inspect(scan()+incidental)
        self.assertFalse(selected & {ident for ident,_ in incidental})

    def test_ordinary_software_distribution_and_partial_captures(self):
        base, scans = downloads(), scan()
        self.assertFalse(inspect(base)[1])
        cases = {
            'only one CPU family': change(base,'http',uri='/tools/collector.arm64'),
            'package repository host': change(base,'http',host='packages.example.org'),
            'no independent client family': change(base,'http',user_agent='wget/1.0'),
            'unsuccessful HTTP': change(base,'http',status_code=404),
            'request had body': change(base,'http',request_body_len=120),
            'incoherent file size': change(base,'file',seen_bytes=40),
            'foreign file sender': change(base,'file',tx_hosts=['9.3.4.6']),
            'originator file': change(base,'file',is_orig=True),
            'multi-UID file': change(base,'file',conn_uids=['Fork1','Fork2']),
            'blank file UID': change(base,'file',conn_uids=['-']),
            'HTTP and file analyzer UID conflict': change(base,'file',conn_uids=['OtherUID']),
            'file timestamp outside the transport': change(base,'file',ts=T+400),
            'reversed transport': change(base,'conn',**{'id.orig_h':SERVER, 'id.resp_h':CLIENT}),
            'corrupt TCP history': change(base,'conn',history='ShADdc'),
            'missing file observations': [(ident,row) for ident,row in base if not ident.startswith('file')],
            'missing HTTP records': [(ident,row) for ident,row in base if not ident.startswith('http')],
        }
        for name, modified in cases.items():
            with self.subTest(name=name):
                self.assertFalse(inspect(scans+modified)[1])
        ambiguous_names = [(i, {**r, 'uri':r['uri']+'package'}) if i.startswith('http') else (i,r)
                           for i,r in base]
        self.assertFalse(inspect(scans+ambiguous_names)[1])

    def test_ambiguous_response_or_transport_has_no_unique_witness(self):
        base = downloads()
        for prefix in ('http','file','conn'):
            one = next(row for ident,row in base if ident == prefix+'-0-0')
            self.assertFalse(inspect(scan()+base+[('duplicate',deepcopy(one))])[1])
        conflicting = next(deepcopy(row) for ident,row in base if ident == 'conn-0-0')
        conflicting.update({'id.orig_p':62000,'uid':'Stage0-0'})
        self.assertFalse(inspect(scan()+base+[('contradictory-native-uid',conflicting)])[1])


if __name__ == '__main__':
    unittest.main()
