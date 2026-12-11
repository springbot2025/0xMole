import unittest

from oxmole.detection import detect
from oxmole.event import normalize


def log(i, path, status=404, client="192.0.2.4", host="v.test", agent="diagnostic", ref="-", t=0, method="GET"):
    prefix = host + " " if host else ""
    line = (f'{prefix}{client} - - [01/Jan/2024:00:{t:02d}:10 +0000] '
            f'"{method} {path} HTTP/1.1" {status} 12 "{ref}" "{agent}"')
    return str(i), {"_source_path": "data/host/web_access.log", "raw_text": line}


class HttpScanTests(unittest.TestCase):
    def test_vhost_and_combined_format(self):
        for host in ("v.test:443", ""):
            item = normalize(log(0, "/", host=host)[1])
            self.assertEqual((item.src_ip, item.fields["vhost"], item.fields["user_agent"]),
                             ("192.0.2.4", host, "diagnostic"))

    def test_distinct_failed_probes_in_one_stream(self):
        sample = [log(i, f"/item{i}", agent="gobuster/3") for i in range(8)]
        sample += [log(20, "/item3?retry=1", agent="gobuster/3", t=1),
                   log(21, "/static.css", agent="gobuster/3"), log(22, "/home", 200)]
        result = detect(iter(sample))
        self.assertEqual(set(result["physical_id_set"]), {str(i) for i in range(8)})
        self.assertIn("TA0043", result["ta_physical_ids"])

    def test_anonymous_scan_needs_independent_sensitive_target_families(self):
        paths = ["/.git/config", "/.env", "/phpmyadmin/"] + [f"/p{i}" for i in range(22)]
        self.assertEqual(len(detect(iter(log(i, p) for i, p in enumerate(paths)))["physical_id_set"]), 25)
        for records in (
            [log(i, f"/pages/{i}") for i in range(35)],
            [log(i, p, ref="https://site.test/catalog") for i, p in enumerate(paths)],
            [log(i, f"/page?q={i}", agent="gobuster") for i in range(10)],
            [log(i, f"/{i}", host="a" if i < 6 else "b", agent="gobuster") for i in range(12)],
            [log(i, f"/{i}", client=f"192.0.2.{i+1}", agent="gobuster") for i in range(12)],
            [log(i, f"/{i}", t=i*2, agent="gobuster") for i in range(10)],
        ):
            self.assertNotIn("TA0043", detect(iter(records))["ta_physical_ids"])

    def test_component_enumeration_counts_distinct_components_and_keeps_vhost_isolation(self):
        def probe(i, path, **kwargs):
            return log(i, path, ref="https://example.test/", agent="client", method="HEAD", **kwargs)
        names = [f"/site/extensions/component-{i}/metadata" for i in range(16)]
        result = detect([probe(i, p) for i, p in enumerate(names)])
        self.assertEqual(set(result["physical_id_set"]), {str(i) for i in range(16)})
        for control in (
            [probe(i, f"/site/extensions/component-a/file-{i}") for i in range(16)],
            [probe(i, p, status=200) for i, p in enumerate(names)],
            [probe(i, p, host=f"vhost{i//8}") for i, p in enumerate(names)],
            [probe(i, p.replace("/site/", f"/site{i//8}/")) for i, p in enumerate(names)],
        ):
            self.assertFalse(detect(control)["physical_id_set"])
