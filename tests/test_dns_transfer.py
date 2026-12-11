from hashlib import sha256
import unittest

from oxmole.detection import detect


def token(i, segment):
    return sha256(f"telemetry-sample-{i}/{segment}".encode()).hexdigest()


def query(i, width=50):
    count = 2 if width == 50 else 4
    return ".".join(token(i, n)[:width] for n in range(count)) + ".stable.example"


def zeek(i, name, **override):
    row = {"_source_path": "data/zeek/dns.json", "id.orig_h": "192.0.2.2",
           "id.resp_h": "192.0.2.53", "query": name, "qtype_name": "A",
           "ts": 1731000000 + i * 10, "rcode_name": "NOERROR", "answers": ["203.0.113.7"]}
    row.update(override)
    return str(i), row


def resolver(i, name, cl="192.0.2.2", pid="42"):
    head = f"Jun  5 12:00:{i:02d} dnsmasq[{pid}]: "
    lines = [f"query[A] {name} from {cl}", f"forwarded {name} to 192.0.2.53",
             f"reply {name} is 203.0.113.7"]
    return [(f"{i}-{j}", {"_source_path": "data/fw/dnsmasq.log", "raw_text": head + part})
            for j, part in enumerate(lines)]


class DnsTransferTests(unittest.TestCase):
    def test_answered_distinct_payloads_are_independent_of_label_width(self):
        for width in (26, 35, 50):
            records = [zeek(i, query(i, width)) for i in range(8)]
            verdict = detect(reversed(records))
            self.assertEqual(set(verdict["physical_id_set"]), {str(i) for i in range(8)})
            self.assertIn("TA0010", verdict["ta_physical_ids"])

    def test_dnsmasq_requires_complete_observed_transaction(self):
        records = [item for i in range(8) for item in resolver(i, query(i))]
        records += resolver(10, query(10))[:2]
        self.assertEqual(len(detect(records)["physical_id_set"]), 24)

    def test_simultaneous_clients_cannot_share_dnsmasq_reply(self):
        records = []
        for i in range(8):
            records.extend(resolver(i, query(i)))
            records.append((f"other-{i}", resolver(i, query(i), "192.0.2.3")[0][1]))
        self.assertFalse(detect(records)["physical_id_set"])

    def test_benign_single_identifier_and_fixed_suffix_label_do_not_trigger(self):
        sets = [
            [zeek(i, f"{token(i, 0)}.edge.example") for i in range(8)],
            [zeek(i, f"{token(i, 0)[:55]}.{token(0, 1)[:55]}.edge.example") for i in range(8)],
            [zeek(i, query(1)) for i in range(10)],
            [zeek(i, query(i), answers=[]) for i in range(8)],
            [zeek(i, query(i), rcode_name="NXDOMAIN") for i in range(8)],
            [zeek(i, query(i), **{"id.orig_h": f"192.0.2.{i//4 + 1}"}) for i in range(8)],
            [zeek(i, query(i), **{"id.resp_h": f"192.0.2.{i//4 + 53}"}) for i in range(8)],
            [zeek(i, query(i), ts=1731000000 + i*241) for i in range(8)],
        ]
        for rows in sets:
            self.assertFalse(detect(rows)["physical_id_set"])

    def test_worker_changes_and_ambiguous_duplicate_queries(self):
        records = []
        for i in range(8):
            records.extend(resolver(i, query(i))[:2])
            records.extend(resolver(i, query(i), pid="909")[2:])
        self.assertFalse(detect(records)["physical_id_set"])
