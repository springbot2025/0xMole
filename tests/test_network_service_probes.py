import unittest

from oxmole.detection import collect, predict
from oxmole.network_service_probes import DISCOVERY


def flow(ident, second, peer, source_port, *, service='ssh', **overrides):
    record = {
        '_source_path': 'data/network/conn.json',
        'ts': 1700000000 + second,
        'uid': ident,
        'id.orig_h': '192.168.100.7',
        'id.resp_h': peer,
        'id.orig_p': source_port,
        'id.resp_p': 22,
        'proto': 'tcp',
        'service': service,
        'duration': 2.4,
        'history': 'ShAdDaFf',
        'conn_state': 'SF',
        'orig_bytes': 400,
        'resp_bytes': 1200,
        'orig_pkts': 9,
        'resp_pkts': 8,
        'missed_bytes': 0,
    }
    record.update(overrides)
    return ident, record


def sweep():
    return [
        flow(f'scan{i}', i, f'11.{i}.1.1', 21000 + i, service='-', history='S',
             conn_state='S0', orig_bytes=0, resp_bytes=0, resp_pkts=0)
        for i in range(35)
    ]


def handshakes(peers=None, start=40, **changes):
    if peers is None:
        peers = ['8.3.4.1', '9.5.6.1', '12.7.8.1', '13.9.10.1']
    records = []
    for i, peer in enumerate(peers):
        for retry in range(4):
            n = 4 * i + retry
            records.append(flow(f'ssh{n}', start + 2*i + 5*retry, peer, 30000+n, **changes))
    return records


def irc(**changes):
    fields = {'id.resp_p': 17931, **changes}
    return flow('chat', 30, '8.3.7.3', 23000, service='irc', duration=120, **fields)


def evaluate(records):
    rows = collect(records, review_context=True)
    hits = {row.ident for row in rows if DISCOVERY in row.corroborated_signals}
    return hits, {row.ident: row for row in rows}, predict(rows)


class ServiceProbes(unittest.TestCase):
    def test_answering_services_and_failed_connections_have_separate_citations(self):
        sessions = handshakes()
        records = [irc(), *sessions, *sweep()]
        expected = {ident for ident, _ in sessions}
        hits, rows, result = evaluate(records)
        self.assertEqual(hits, expected)
        self.assertLessEqual(expected, set(result['physical_id_set']))
        citations = set(result['ta_physical_ids']['TA0007'])
        self.assertTrue(citations & expected)
        self.assertTrue(citations - expected)
        self.assertNotIn('chat', result['physical_id_set'])
        self.assertNotIn('TA0011', result['ta_physical_ids'])
        self.assertIn('IRC commands', rows['chat'].review_note[:200])
        self.assertEqual(evaluate(reversed(records))[0], expected)
        deterministic = {r.ident for r in collect(records) if DISCOVERY in r.corroborated_signals}
        self.assertEqual(deterministic, expected)

    def test_benign_sessions_and_mismatched_scans(self):
        cases = {
            'without sweep': handshakes(),
            'one target': handshakes()[:4],
            'private targets': handshakes(peers=[f'10.{i}.0.1' for i in range(4)]),
            'one public prefix': handshakes(peers=[f'8.8.8.{i}' for i in range(1, 5)]),
            'stale sweep': handshakes(start=500),
            'long-lived SSH': handshakes(duration=300),
            'different responder port': handshakes(**{'id.resp_p': 2222}),
            'different client': handshakes(**{'id.orig_h': '192.168.100.8'}),
            'different observer path': handshakes(_source_path='data/other/conn.json'),
        }
        for name, records in cases.items():
            with self.subTest(name=name):
                scans = [] if name == 'without sweep' else sweep()
                hits, rows, _ = evaluate([irc(), *records, *scans])
                self.assertFalse(hits)
                self.assertNotIn('IRC commands', rows['chat'].review_note)
        self.assertFalse(evaluate([irc()])[0])

    def test_recurring_monitor_and_mixed_observers(self):
        scans = [(ident, {**record, 'sensor_name': 'edge-a'}) for ident, record in sweep()]
        self.assertFalse(evaluate(scans + handshakes(sensor_name='edge-b'))[0])
        self.assertFalse(evaluate(scans + handshakes())[0])
        for extra in (flow('monitor', -800, '8.3.4.1', 52000),
                      flow('management', 45, '8.3.4.1', 52000, duration=300)):
            self.assertFalse(evaluate([*sweep(), *handshakes(), extra])[0])

    def test_retransmission_and_partial_flows(self):
        sessions = handshakes()
        for changes in ({'conn_state': 'OTH'}, {'missed_bytes': 1}, {'history': 'ShD'},
                        {'history': 'ShAdDac'}, {'history': 'DSdh'}, {'orig_bytes': 0},
                        {'service': '-'}, {'id.orig_p': 12345}, {'uid': 'same-id'}):
            with self.subTest(changes=changes):
                damaged = [(ident, {**record, **changes}) for ident, record in sessions]
                self.assertFalse(evaluate(sweep() + damaged)[0])
        self.assertFalse(evaluate(sweep() + sessions[::4])[0])
        repeated_export = ('repeat', dict(sessions[0][1]))
        self.assertFalse(evaluate([*sweep(), *sessions, repeated_export])[0])

    def test_incomplete_or_unrelated_irc_is_not_linked(self):
        for altered in (irc(history='ShA'), irc(missed_bytes=1), irc(**{'id.orig_h': '192.168.100.8'}),
                        irc(_source_path='data/other/conn.json')):
            _, rows, _ = evaluate([*sweep(), *handshakes(), altered])
            self.assertNotIn('IRC commands', rows['chat'].review_note)


if __name__ == '__main__':
    unittest.main()
