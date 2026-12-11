from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
from tempfile import TemporaryDirectory
import unittest

from oxmole.event import normalize, original_windows_command
from oxmole.runner import load_indexed_records


NOW = datetime(2025, 11, 4, 6, 10)


def sample(i, host="host.example", offset=330*60, channel="Microsoft-Windows-Sysmon/Operational"):
    local = NOW+timedelta(seconds=i)
    event = {"SourceModuleType":"im_msvistalog","Hostname":host,"EventID":1,"RecordNumber":i+100,
             "Channel":channel, "SourceName":"Microsoft-Windows-Sysmon","ExecutionProcessID":32,
             "EventTime":local.isoformat(" "), "UtcTime":(local+timedelta(seconds=offset)).isoformat(" "),
             "ProcessId":"71","CommandLine":"Example /MixedCase",
             "EventReceivedTime":"2099-01-01 00:00:00","@timestamp":"2099-01-01T00:00:00Z"}
    return event


def indexed(records, ids=None):
    with TemporaryDirectory() as temp:
        root=Path(temp); data=root/"data"; data.mkdir()
        file=data/"events.jsonl"
        with file.open("w",encoding="utf8") as handle:
            for r in records:
                handle.write(json.dumps(r)+"\n")
        ids = ids if ids is not None else list(range(1,len(records)+1))
        index=root/"index.json"
        index.write_text(json.dumps({f"id{i}":{"filepath":"data/events.jsonl","linenumber":i} for i in ids}))
        return {k:normalize(v) for k,v in load_indexed_records(index,data)}


class CollectorTests(unittest.TestCase):
    def test_exporter_process_id_and_subject_pid_are_distinct(self):
        raw={**sample(5),"_source_path":"data/receiver/win.jsonl",
             "channel":"bogus","systemuserid":"unexpected","computer":"other",
             "systemtime":"1990-01-01T00:00:00Z","label":"foo"}
        e=normalize(raw)
        self.assertEqual((e.source,e.fields["executionprocessid"],e.pid),("windows","32","71"))
        self.assertEqual(original_windows_command(raw),"Example /MixedCase")
        self.assertEqual((e.fields["computer"],e.fields["channel"]),("host.example","microsoft-windows-sysmon/operational"))
        self.assertNotIn("label",e.fields)
        self.assertNotIn("systemuserid",e.fields)

    def test_issuer_shape_and_conflicting_operands(self):
        for change in ({"SourceModuleType":"generic"}, {"EventID":999999}, {"RecordNumber":True},
                       {"Hostname":["host"]}, {"commandline":"contradiction"}, {"winlog":{}}):
            raw={**sample(0),"_source_path":"data/win.json",**change}
            self.assertNotEqual(normalize(raw).source,"windows")
            self.assertEqual(original_windows_command(raw),"")

    def test_winlogbeat_clock_and_ecs_process_fields(self):
        raw={"_source_path":"data/win/events.ndjson","agent":{"type":"winlogbeat"},"@timestamp":"2025-01-02T00:00:00Z",
             "event":{"created":"2077-01-02T00:00:00Z"}, "winlog":{"event_id":1,"record_id":10,
             "provider_name":"Microsoft-Windows-Sysmon","channel":"Microsoft-Windows-Sysmon/Operational",
             "computer_name":"host", "process":{"pid":400},"event_data":{"executionprocessid":5000}},
             "process":{"pid":700,"command_line":"Tool /Case","parent":{"pid":600,"executable":"parent.exe"}}}
        e=normalize(raw)
        self.assertEqual((e.pid,e.ppid,e.parent,e.fields["executionprocessid"]),("700","600","parent.exe","400"))
        self.assertEqual(e.timestamp,datetime(2025,1,2,tzinfo=timezone.utc).timestamp())
        self.assertEqual(original_windows_command(raw),"Tool /Case")
        raw['winlog']['event_data']['CommandLine']="different"
        self.assertNotEqual(normalize(raw).source,"windows")

    def test_security_logon_process_name_is_distinct_from_writer_and_pid(self):
        meta={"event_id":4624,"record_id":12,"channel":"Security","computer_name":"host",
              "provider_name":"Microsoft-Windows-Security-Auditing","process":{"pid":560},
              "event_data":{"ProcessName":r"C:\Windows\System32\services.exe","ProcessId":"0x2cc"}}
        win={"agent":{"type":"winlogbeat"},"winlog":meta,"_source_path":"data/events.jsonl"}
        nx={"SourceModuleType":"im_msvistalog","SourceName":meta["provider_name"],"Channel":"Security",
            "Hostname":"host","EventID":4624,"RecordNumber":12,"ExecutionProcessID":560,
            **meta["event_data"],"_source_path":"data/events.jsonl"}
        for record in [nx,win]:
            e=normalize(record)
            self.assertEqual(e.image,r"c:\windows\system32\services.exe")
            self.assertEqual(e.fields["executionprocessid"],"560")
            self.assertNotEqual(e.pid,"560")

    def test_sysmon_utc_fallback_needs_verified_channel_and_valid_native_time(self):
        w={"event_id":1,"record_id":10,"computer_name":"host","provider_name":"Microsoft-Windows-Sysmon",
           "channel":"Microsoft-Windows-Sysmon/Operational","event_data":{"UtcTime":"2025-01-02 00:00:00.250"}}
        record={"winlog":w,"agent":{"type":"winlogbeat"},"_source_path":"data/events.jsonl",
                "process":{"working_directory":r"C:\Windows\Temp"}}
        e=normalize(record)
        self.assertEqual(e.timestamp,datetime(2025,1,2,0,0,0,250000,tzinfo=timezone.utc).timestamp())
        self.assertEqual(e.fields["currentdirectory"],r"c:\windows\temp")
        stamped={**record,"@timestamp":"2025-01-03T00:00:00Z"}
        self.assertEqual(normalize(stamped).timestamp,datetime(2025,1,3,tzinfo=timezone.utc).timestamp())
        for changed in ({"provider_name":"Other"},{"channel":"Application"},
                        {"event_data":{"UtcTime":"2025-01-02T00:00:00+06:00"}},
                        {"event_data":{"UtcTime":"2025-01-02"}},{"event_data":{"UtcTime":"invalid"}}):
            self.assertIsNone(normalize({**record,"winlog":{**w,**changed}}).timestamp)
        bad={**record,"winlog":{**w,"event_data":{**w["event_data"],"CurrentDirectory":"different"}}}
        self.assertNotEqual(normalize(bad).source,"windows")

    def test_unzoned_time_requires_indexed_brackets_on_same_host(self):
        target=sample(10);del target['UtcTime']
        target['SourceName']='Microsoft-Windows-Security-Auditing';target['Channel']='Security'
        for samples,ids,key in (([target,sample(20),sample(0)],None,"id1"),
                                ([sample(20),target,sample(0)],None,"id2")):
            e=indexed(samples,ids)[key]
            self.assertEqual(e.fields['source_clock_basis'],'same-host-bracketed-event-time')
            self.assertEqual(e.timestamp,(NOW+timedelta(seconds=10+330*60)).replace(tzinfo=timezone.utc).timestamp())
        for samples,ids in (([target,sample(20),sample(0)],[1,2]),([target,sample(20),sample(0,"other")],None),
                            ([target,sample(20),sample(0,offset=0)],None),
                            ([target,sample(20),sample(0),sample(4,offset=0)],None),
                            ([target,sample(20),sample(0,channel="Application")],None),
                            ([target,sample(400),sample(0)],None)):
            self.assertIsNone(indexed(samples,ids)['id1'].timestamp)
        target.update(_source_path="data/a.json",_derived_windows_time="2025-01-01T00:00:00Z")
        self.assertIsNone(normalize(target).timestamp)
