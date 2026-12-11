from datetime import datetime, timedelta, timezone
from xml.etree import ElementTree as ET
import unittest

from oxmole.detection import collect, predict
from oxmole.event import normalize
from oxmole.windows_rdp_context import CLIENT, CLIENT_CHANNEL, MANAGER, SECURITY
from oxmole.windows_signals import detect_windows


USER = "S-1-5-21-22222-33333-44444-500"
OTHER = "S-1-5-21-33333-33333-44444-500"
ACTIVITY = "{811e7111-2222-4444-9826-abcde0000000}"
EXTERNAL = "1.1.1.1"
ROLES = {
    "auth": (1149, MANAGER, MANAGER + "/Operational", 11, 1, {"Param1": "operator", "Param3": EXTERNAL}),
    "login": (4624, SECURITY, "Security", 41, 3, {"LogonType": "10", "TargetUserName": "operator",
              "TargetDomainName": "LAB", "TargetUserSid": USER, "TargetLogonId": "0x123a", "IpAddress": EXTERNAL}),
    "end": (4634, SECURITY, "Security", 42, 5, {"TargetUserSid": USER, "TargetLogonId": "0x123a"}),
    "service": (7045, "Service Control Manager", "System", 60, 35, {"ServiceName": "fixture",
                "ImagePath": r"C:\Windows\System32\fixture.exe", "AccountName": "LocalSystem",
                "StartType": "auto start", "ServiceType": "user mode service"}),
    "client": (1024, CLIENT, CLIENT_CHANNEL, 23, 65, {"Name": "Server Name", "Value": "internal.lab.test"}),
    "address": (1102, CLIENT, CLIENT_CHANNEL, 24, 67, {"Name": "ServerAddress", "Value": "10.44.55.66"}),
}


def native(role, *, host="hop.lab.test", sid=USER, activity=ACTIVITY, pid="870", provider=None,
           channel=None, second=None, rid=None, audit=True, payload=None, **fields):
    eid, default_provider, default_channel, record, when, values = ROLES[role]
    root = ET.Element("Event")
    sys = ET.SubElement(root, "System")
    ET.SubElement(sys, "Provider", Name=provider or default_provider)
    for name, value in (("Channel", channel or default_channel), ("EventID", eid),
                        ("Computer", host), ("EventRecordID", rid or record)):
        ET.SubElement(sys, name).text = str(value)
    stamp = datetime(2025, 5, 1, tzinfo=timezone.utc) + timedelta(seconds=when if second is None else second)
    ET.SubElement(sys, "TimeCreated", SystemTime=stamp.isoformat())
    if audit:
        ET.SubElement(sys, "Keywords").text = "0x8020000000000000"
    if sid:
        ET.SubElement(sys, "Security", UserID=sid)
    if activity:
        ET.SubElement(sys, "Correlation", ActivityID=activity)
    if pid:
        ET.SubElement(sys, "Execution", ProcessID=pid)
    data = ET.SubElement(root, "EventData")
    for name, value in {**values, **fields}.items():
        ET.SubElement(data, "Data", Name=name).text = str(value)
    if payload:
        data.append(ET.fromstring(payload))
    return {"_source_path": "data/machine/event.xml", "raw_text": ET.tostring(root, encoding="unicode")}


def timeline():
    return {r: native(r) for r in ROLES if r != "end"}


def result(data):
    return predict(collect(data.items(), review_context=True))


class RdpContextTests(unittest.TestCase):
    def test_roles_require_the_same_principal_and_preserve_native_rows(self):
        data = timeline()
        output = result(dict(reversed(data.items())))
        self.assertEqual(set(output["physical_id_set"]), set(data))
        self.assertEqual({t: set(v) for t, v in output["ta_physical_ids"].items()},
                         {"TA0001": {"auth", "login"}, "TA0003": {"service"}, "TA0008": {"client", "address"}})

    def test_roles_do_not_bridge_ambiguous_or_unobserved_identities(self):
        cases = [
            ("auth", {"Param3": "172.18.0.1"}), ("auth", {"Param2": "OTHER"}), ("auth", {"second": 4}),
            ("login", {"LogonType": "3"}), ("login", {"audit": False, "Keywords": "0x8020000000000000"}),
            ("service", {"sid": OTHER}), ("service", {"sid": "", "SystemUserID": USER}),
            ("service", {"host": "hop.other.test"}), ("service", {"StartType": "demand start"}),
            ("client", {"Value": "hop"}), ("address", {"Value": "127.0.0.1"}), ("address", {"Value": "8.8.8.8"}),
            ("address", {"activity": ACTIVITY.replace("9826", "9854")}), ("address", {"pid": "991"}),
            ("address", {"second": 200}), ("address", {"channel": "Application"}),
            ("address", {"rid": 23}), ("client", {"Value": "10.1.1.1"}),
        ]
        for role, changes in cases:
            with self.subTest(role=role, fields=changes):
                data = timeline()
                data[role] = native(role, **changes)
                self.assertFalse(result(data)["physical_id_set"])
        for role in timeline():
            with self.subTest(missing=role):
                data = timeline()
                del data[role]
                self.assertFalse(result(data)["physical_id_set"])

    def test_competing_local_logon_duplicate_installs_and_closed_logon(self):
        for extra in (native("login", LogonType="2", rid=56, second=17),
                      native("service", rid=75, second=45), native("auth"), native("end")):
            data = timeline()
            data["other"] = extra
            self.assertEqual(result(data)["physical_id_set"], [])
        data = timeline()
        data.update(end=native("end"), auth2=native("auth", second=10, rid=12),
                    login2=native("login", second=12, rid=43, TargetLogonId="0x123b"))
        self.assertEqual(set(result(data)["physical_id_set"]), set(data) - {"end"})

    def test_windows_system_and_event_data_must_remain_distinct(self):
        real = normalize(native("address", provider="Microsoft-Windows-Eventlog", channel="Security"))
        self.assertTrue(any(f == "security-audit-log-cleared" for _, _, f in detect_windows(real)))
        self.assertFalse(detect_windows(normalize(native("address"))))
        raw = native("address", sid="", pid="", activity="", SystemUserId=USER, ExecutionProcessID="870",
                     SystemActivityId=ACTIVITY, payload="<systemuserid>" + USER + "</systemuserid>")
        fields = normalize(raw).fields
        self.assertFalse({"systemuserid", "systemactivityid", "executionprocessid"} & fields.keys())
        fields = normalize(native("address", SystemUserId=OTHER, SystemActivityID="{0000}")).fields
        self.assertEqual(fields["systemuserid"], USER.lower())
        self.assertEqual(fields["systemactivityid"], ACTIVITY.lower())
