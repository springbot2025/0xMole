"""Regression tests for evidence required to attribute a remote Windows service."""

import base64
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import unittest

from benchmarks.otrf import render_event
from oxmole.event import normalize
from oxmole.windows_remote_service import remote_service_fact, refine_remote_services


SECURITY = "Microsoft-Windows-Security-Auditing"
SYSMON = "Microsoft-Windows-Sysmon"
SID = "S-1-5-21-100-200-300-1000"
HOST = "endpoint.example.test"
SESSION = {"TargetUserSid": SID, "TargetLogonId": "0x12468", "LogonType": "3",
           "IpAddress": "192.0.2.12", "IpPort": "51234"}
SUBJECT = {"SubjectUserSid": SID, "SubjectLogonId": "0x12468"}
PIPE = {**SUBJECT, "ShareName": r"\\*\IPC$", "RelativeTargetName": "svcctl",
        "ObjectType": "File", "Keywords": str(1 << 53), "AccessMask": "0x12019f",
        "IpAddress": "192.0.2.12", "IpPort": "51234"}
INSTALL = {**SUBJECT, "ServiceName": "example", "ServiceAccount": "LocalSystem"}
LAUNCH = {"ParentImage": r"C:\Windows\System32\services.exe", "Image": r"C:\Windows\System32\cmd.exe"}


def shell(code):
    return "powershell.exe -enc " + base64.b64encode(code.encode("utf-16le")).decode()


# These intentionally invalid token fragments exercise representation matching only.
MARKERS = "[fixture]! DownloadString( [ ) /// Invoke-Expression <fixture"


def sample(role, offset=0, host=HOST, **fields):
    providers = {"logon": (SECURITY, 4624, SESSION), "pipe": (SECURITY, 5145, PIPE),
                 "install": (SECURITY, 4697, {**INSTALL, "ServiceFileName": shell(MARKERS)}),
                 "register": ("Service Control Manager", 7045, {"ServiceName": "example", "ImagePath": shell(MARKERS)}),
                 "launch": (SYSMON, 1, {**LAUNCH, "CommandLine": shell(MARKERS)})}
    provider, event_id, defaults = providers[role]
    channel = "sysmon" if role == "launch" else "system" if role == "register" else "security"
    native = {"EventID": event_id, "Hostname": host, "Channel": channel, "SourceName": provider, **defaults, **fields}
    stamp = (datetime(2022, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=offset)).strftime("%Y-%m-%d %H:%M:%S")
    record = {"_source_path": f"data/{host}/windows_event_{channel}.xml", "raw_text": render_event(native, stamp)}
    event = normalize(record)
    return SimpleNamespace(timestamp=event.timestamp, corroborated_signals=[]), remote_service_fact(event, record)


def marked(*examples):
    refine_remote_services([(o, f) for o, f in examples if f])
    return [{ta for ta, _, _ in o.corroborated_signals} for o, _ in examples]


class RemoteService(unittest.TestCase):
    def test_complete_timeline(self):
        self.assertEqual(marked(sample("logon"), sample("pipe", 1), sample("install", 2),
                                sample("register", 2), sample("launch", 3)),
                         [{"TA0008"}] * 4 + [{"TA0002"}])

    def test_tcp_does_not_require_an_smb_pipe(self):
        self.assertEqual(marked(sample("logon"), sample("install", 1), sample("launch", 2)),
                         [{"TA0008"}, {"TA0008"}, {"TA0002"}])

    def test_query_is_not_an_install(self):
        self.assertEqual(marked(sample("logon"), sample("pipe", 1)), [set(), set()])

    def test_common_deployments_and_maintenance(self):
        for config in [r"C:\Program Files\Example\UpdateService.exe", shell("Get-Process"),
                       "powershell -enc thisisnotvalidbase64text==="]:
            with self.subTest(config=config):
                self.assertEqual(marked(sample("logon"), sample("pipe", 1),
                                        sample("install", 1, ServiceFileName=config)), [set()] * 3)

    def test_logon_must_identify_remote_account_and_non_ambiguous_session(self):
        for logon in [sample("logon", host="endpoint.other.test"), sample("logon", -130),
                      sample("logon", LogonType="2"), sample("logon", TargetLogonId="0x12469"),
                      sample("logon", TargetUserSid="S-1-5-21-100-200-300-1001"),
                      sample("logon", IpAddress="::ffff:127.0.0.1")]:
            self.assertEqual(marked(logon, sample("install")), [set(), set()])
        self.assertEqual(marked(sample("logon", -5), sample("logon", -3), sample("install")), [set()] * 3)

    def test_pipe_must_match_source_and_write_check(self):
        for changes in [dict(IpAddress="192.0.2.13"), dict(IpPort="52123"), dict(AccessMask="0x1"),
                        dict(Keywords=str(1 << 52)), dict(ObjectType="Directory")]:
            self.assertEqual(marked(sample("logon"), sample("install", 1), sample("pipe", 1, **changes)),
                             [{"TA0008"}, {"TA0008"}, set()])

    def test_registration_must_match_name_config_and_window(self):
        for registration in [sample("register", 1, ServiceName="other"), sample("register", 9),
                             sample("register", ImagePath="   " + shell(MARKERS))]:
            self.assertEqual(marked(sample("logon"), sample("install"), registration)[-1], set())

    def test_launch_requires_observed_scm_parent_and_exact_hash(self):
        for launch in [sample("launch", 1, CommandLine=shell(MARKERS.upper())),
                       sample("launch", 1, ParentImage=r"C:\Windows\System32\svchost.exe"),
                       sample("launch", 50), sample("launch", 1, host="endpoint.other.test")]:
            self.assertEqual(marked(sample("logon"), sample("install"), launch)[-1], set())
        self.assertEqual(marked(sample("logon"), sample("install"), sample("install", 2),
                                sample("launch", 1))[-1], set())


if __name__ == "__main__":
    unittest.main()
