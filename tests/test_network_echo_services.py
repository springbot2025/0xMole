"""Counterfactual tests of native passive flow correlation. No packets are generated."""
from types import SimpleNamespace
import random
import unittest
from unittest.mock import patch

from oxmole.event import normalize
from oxmole.network_echo_services import EchoServiceProbes, _mark_common_windows


def contact(peer, *, udp=False, answered=False, at=1000, sensor='lab', origin='192.0.2.20', **extra):
    ident = ('u' if udp else 'e') + str(peer)
    record = {
        '_source_path': 'data/'+sensor+'/conn.json', 'ts': float(at), 'uid': 'Fixture'+ident,
        'id.orig_h': origin, 'id.resp_h': '198.51.100.'+str(peer),
        'id.orig_p': 44000+peer if udp else 8, 'id.resp_p': 12345 if udp else 0,
        'proto': 'udp' if udp else 'icmp', 'local_orig': False, 'local_resp': True,
        'conn_state': ('SF' if answered else 'S0') if udp else 'OTH',
        'orig_pkts': 1, 'resp_pkts': int(answered), 'missed_bytes': 0,
        'orig_bytes': 32, 'resp_bytes': 16 if answered else 0,
    }
    if udp:
        record['history'] = 'Dd' if answered else 'D'
    record.update(extra)
    return ident, record


def burst():
    # One peer never answers ICMP but does answer the subsequent UDP exchange.
    return ([contact(n,answered=n!=2,at=1000+n) for n in range(1,7)]
            + [contact(n,udp=True,answered=n%2==0,at=1130+n) for n in range(1,5)])


def output(records):
    collector = EchoServiceProbes()
    rows = []
    for ident, data in records:
        event = normalize(data)
        row = SimpleNamespace(ident=ident,timestamp=event.timestamp,corroborated_signals=[])
        rows.append(row)
        collector.feed(row,event,data)
    collector.apply()
    return {r.ident for r in rows if r.corroborated_signals}


def change(records, predicate, **fields):
    return [(key, {**raw,**fields} if predicate(key,raw) else raw) for key,raw in records]


class EchoProbes(unittest.TestCase):
    def test_native_matched_originals_only_and_order(self):
        data = burst()
        expected = {'e1','e2','e3','e4','u1','u2','u3','u4'}
        self.assertEqual(output(data),expected)
        random.Random(73).shuffle(data)
        self.assertEqual(output(data),expected)
        self.assertEqual(output(data+[('duplicate',dict(data[0][1],uid='unrelated',proto='tcp'))]),expected)

    def test_missing_direction_monitoring_and_ambiguous_counters(self):
        data = burst()
        udp = lambda i,r: i.startswith('u')
        variants = [
            (lambda i,r: True,{'local_orig':True}), (udp,{'local_orig':None}),
            (udp,{'local_resp':False}), (udp,{'missed_bytes':1}), (udp,{'history':'dD'}),
            (udp,{'service':'dns'}), (udp,{'id.orig_p':12345}), (udp,{'ip_proto':6}),
            (udp,{'orig_bytes':0}), (udp,{'resp_pkts':None}),
            (lambda i,r:i=='u1',{'id.resp_p':31999}),
            (udp,{'id.orig_h':'192.0.2.88'}), (udp,{'_source_path':'data/another/conn.json'}),
            (udp,{'sensor':'another'}), (lambda i,r:i=='u2',{'orig_bytes':64}),
            (lambda i,r:i=='e3',{'id.orig_p':0}), (udp,{'ts':900}),
            (udp,{'timestamp_ms':1130000,'ts':900}),
        ]
        for pred, fields in variants:
            with self.subTest(fields=fields):
                self.assertEqual(output(change(data,pred,**fields)),set())
        self.assertEqual(output([x for x in data if not udp(*x)]),set())
        self.assertEqual(output([x for x in data if udp(*x)]),set())

    def test_regular_repeated_peers_and_already_contacted_services(self):
        data=burst()
        repeat=[('later-'+k,{**r,'uid':'Later'+r['uid'],'ts':r['ts']+300}) for k,r in data if k.startswith('e')]
        self.assertEqual(output(data+repeat),set())
        periodic=[(f'{n}-{k}',{**r,'uid':str(n)+r['uid'],'ts':r['ts']+120*n})
                  for k,r in data if k.startswith('u') for n in (1,2)]
        self.assertEqual(output(data+periodic),set())
        previous=[('old-'+k,{**r,'uid':'Old'+r['uid'],'ts':r['ts']-250}) for k,r in data if k.startswith('u')]
        self.assertEqual(output(data+previous),set())

    def test_uid_conflicts_duplicates_and_overflow(self):
        data=burst()
        key, record=data[-1]
        self.assertEqual(output(data+[('zdup',dict(record))]),output(data))
        self.assertEqual(output(data+[('other',{**record,'id.resp_h':'198.51.100.70'})]),set())
        self.assertEqual(output(data+[('other',{**record,'id.orig_h':'192.0.2.70'})]),set())
        self.assertEqual(output(data+[('other',{**record,'resp_bytes':77})]),set())
        with patch('oxmole.network_echo_services.MAX_CONTACTS',4):
            self.assertEqual(output(data),set())

    def test_responses_must_mix_and_ping_reply_not_required_per_participant(self):
        for ans in (True,False):
            records = [r for r in burst() if r[0].startswith('e')]
            records.extend(contact(n,udp=True,answered=ans,at=1100+n) for n in range(1,5))
            self.assertEqual(output(records),set())
        self.assertIn('e2',output(burst()))

    def test_noise_on_either_side_cannot_suppress_a_completed_window(self):
        data = burst()
        expected = output(data)
        self.assertEqual(len(expected),8)
        for near in ([contact(20,at=915),contact(21,at=1091)],
                     [contact(20,at=915),contact(21,at=1091),contact(22,at=1178)]):
            self.assertEqual(output(near+data),expected)
            self.assertEqual(output(list(reversed(near+data))),expected)
        # No single local window contains all four paired hosts when two are 91 seconds later.
        distant = [(k,{**r,'ts':r['ts']+92} if k in {'e3','e4'} else r) for k,r in data]
        self.assertEqual(output(distant),set())

    def test_window_sweep_matches_exhaustive_enumeration(self):
        rng = random.Random(127)
        for _ in range(250):
            intervals = []
            for i in range(rng.randrange(1,20)):
                start = rng.randrange(15)
                stop = rng.randrange(start+1,19)
                def item(prefix):
                    return SimpleNamespace(uid=prefix+str(i),answered=bool(rng.randrange(2)),
                                           row=SimpleNamespace(corroborated_signals=[]))
                intervals.append((start, stop, item('e'), item('u')))
            mixed = sorted(rng.sample(range(19),rng.randrange(20)))
            expected = set()
            for end in mixed:
                available=[(e,u) for lo,hi,e,u in intervals if lo <= end < hi]
                if len(available)>=4 and len({u.answered for _,u in available})==2:
                    expected.update(f.uid for pair in available for f in pair)
            actual = set()
            _mark_common_windows(intervals,mixed,actual)
            self.assertEqual(actual,expected)


if __name__=='__main__':
    unittest.main()
