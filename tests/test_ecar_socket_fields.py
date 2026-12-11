import unittest

from oxmole.detection import Timeline, collect
from oxmole.event import normalize
from oxmole.connection_context import flow_identity


def endpoint():
    return {"_source_path": "data/client/ecar.json", "hostname": "client.local", "pid": 121, "ppid": 100,
            "timestamp_ms": 1750000000000, "object": "FLOW", "action": "START",
            "properties": {"image_path": "client.exe", "src_ip": "192.0.2.4", "src_port": 18200,
                           "dest_ip": "198.51.100.7", "dest_port": 443, "l4protocol": 6, "direction": "outbound"}}


def sensor(proto=None):
    data = {"_source_path": "data/sensor/conn.json", "ts": 1750000001, "uid": "uniqueConnection",
            "id.orig_h": "192.0.2.4", "id.orig_p": 18200, "id.resp_h": "198.51.100.7", "id.resp_p": 443}
    if proto:
        data["proto"] = proto
    return data


class EcarSocketFields(unittest.TestCase):
    def test_native_optc_and_sensor_use_same_socket(self):
        records = [("endpoint", endpoint()), ("sensor", sensor("tcp")), ("unknown", sensor())]
        rows = collect(records, True)
        time = Timeline(rows)
        key = flow_identity(normalize(endpoint()))
        self.assertEqual(key, ("flow", "192.0.2.4", "18200", "198.51.100.7", "443", "tcp"))
        self.assertEqual(key, flow_identity(normalize(sensor("tcp"))))
        self.assertEqual({rows[i].ident for i in time.near(rows[0], key)}, {"endpoint", "sensor", "unknown"})

    def test_protocol_disagreement_direction_and_invalid_aliases(self):
        records = [("endpoint", endpoint()), ("tcp", sensor("tcp")), ("udp", sensor("udp")), ("unknown", sensor())]
        rows = collect(records, True)
        time = Timeline(rows)
        key = flow_identity(normalize(endpoint()))
        self.assertEqual({rows[i].ident for i in time.near(rows[0], key)}, {"endpoint", "tcp"})
        self.assertFalse(time.near(rows[-1], key[:-1]))
        for bad in ({"dst_ip": "203.0.113.1"}, {"dst_port": 8443}, {"protocol": "udp"},
                    {"dest_port": 70000}, {"src_ip": "not-an-address"}):
            raw = endpoint()
            raw["properties"].update(bad)
            self.assertFalse(flow_identity(normalize(raw)))
        raw = endpoint()
        raw["properties"]["direction"] = "inbound"
        self.assertEqual(flow_identity(normalize(raw)), key)
