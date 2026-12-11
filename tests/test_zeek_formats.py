import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from oxmole.event import normalize
from oxmole.runner import _file_records, load_indexed_records


HEADER = ["#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)", "#unset_field\t-",
          "#path\tdns", "#fields\tts\tuid\tid.orig_h\tquery\tanswers\trejected\tTTLs",
          "#types\ttime\tstring\taddr\tstring\tvector[string]\tbool\tvector[interval]"]
DATA = "1750100000.125\tCaseUID\t192.0.2.8\titem\\x2eexample\ta\\x2cb,c\tF\t-"


class ZeekFormatTests(unittest.TestCase):
    def test_native_table_preserves_physical_lines_and_opaque_identity(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            (root/"data").mkdir()
            p = root/"data"/"dns.log"
            p.write_text("\n".join(HEADER+[DATA,"#close\tend",DATA]),encoding="utf8")
            ids = {"head":{"filepath":"data/dns.log","linenumber":1},
                   "r":{"filepath":"data/dns.log","linenumber":len(HEADER)+1},
                   "closed":{"filepath":"data/dns.log","linenumber":len(HEADER)+3}}
            index = root/"index.json"
            index.write_text(json.dumps(ids))
            rows = dict(load_indexed_records(index,root/"data"))
            self.assertIn("raw_text", rows["head"])
            self.assertIn("raw_text", rows["closed"])
            native = rows["r"]
            self.assertEqual(native["answers"],["a,b","c"])
            self.assertFalse(native["rejected"])
            self.assertNotIn("TTLs",native)
            event = normalize(native)
            self.assertEqual((event.source,event.timestamp,event.fields["uid"],event.fields["query"]),
                             ("zeek",1750100000.125,"CaseUID","item.example"))
            self.assertEqual(native["_source_path"],"data/dns.log")

    def test_rejects_wrong_stream_conflicting_columns_and_malformed_width(self):
        for header, record in (([s.replace("#path\tdns","#path\thttp") for s in HEADER],DATA),
                               ([s.replace("\tuid\tid.orig_h","\tuid\tuid") for s in HEADER],DATA),
                               ([s.replace("#types\ttime","#types\tstring") for s in HEADER],DATA),
                               (HEADER,DATA+"\textra"), ([],DATA), ([], '{"message":"ordinary log"}')):
            with TemporaryDirectory() as temp:
                p=Path(temp)/"dns.log"
                p.write_text("\n".join(header+[record]))
                self.assertIn("raw_text",list(_file_records(p))[-1])

    def test_json_streams_have_the_same_data_and_sensor_scope_in_four_formats(self):
        payload={"ts":1750100000.125,"uid":"Case001","id.orig_h":"192.0.2.1","id.resp_h":"192.0.2.2"}
        with TemporaryDirectory() as temp:
            base=Path(temp)
            reference=None
            for ext in ("json","jsonl","ndjson","log"):
                p=base/("conn."+ext)
                p.write_text(json.dumps(payload))
                row,=list(_file_records(p))
                e=normalize({**row,"_source_path":"data/tap/"+p.name})
                values=(e.source,e.path,e.src_ip,e.dst_ip,e.timestamp,e.fields["uid"],e.fields["zeek_directory"])
                if reference is None:
                    reference=values
                self.assertEqual(values,reference)
            other=base/"service.log"
            other.write_text(json.dumps(payload))
            self.assertIn("raw_text",list(_file_records(other))[0])
