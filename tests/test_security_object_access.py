import unittest

if __package__ == "scripts":
    from .test_windows_sigma import SEC,record
else:
    from test_windows_sigma import SEC,record
from oxmole.detection import collect, predict


USER={"SubjectUserSid":"S-1-5-21-444-555-666-1018","SubjectUserName":"Casey","SubjectLogonId":"0x289"}
IMAGE=r"C:\Windows\System32\cscript.exe"
OBJECT=r"\Device\HarddiskVolume9\Windows\System32\lsass.exe"


def audit(code,number,second,fields):
    raw=record(code,fields,provider=SEC)
    raw["raw_text"]=raw["raw_text"].replace("</System>",f"<EventRecordID>{number}</EventRecordID></System>").replace(
        "09:32:01Z",f"09:32:{second:02d}Z")
    return raw


def pair():
    common=dict(USER, ObjectType="Process",ObjectName=OBJECT,ProcessName=IMAGE,ProcessId="0xf8",HandleId="0x88")
    return [(4656,101,12,dict(common,AccessMask="0x1410")),(4663,102,12,dict(common,AccessMask="0x10"))]


def outcome(events):
    inputs=[(str(i),audit(*v)) for i,v in enumerate(events)]
    rows=collect(reversed(inputs),True)
    known={r.ident for r in rows for _,_,why in r.corroborated_signals if why.startswith("Security 46")}
    review={r.ident for r in rows if r.review_role=="security-object-access"}
    return known,review


class SecurityObjectTests(unittest.TestCase):
    def test_original_record_order_handle_logon_and_vm_read_must_agree(self):
        self.assertEqual(outcome(pair()),({"0","1"},set()))
        for row,changes in ((0,{"AccessMask":"0x1000"}),(1,{"AccessMask":"0x1000"}),
                            (1,{"ObjectType":"File"}),(1,{"SubjectLogonId":"0x378"}),(1,{"ProcessId":"7"}),
                            (1,{"ObjectName":r"\Device\HarddiskVolume2\Windows\System32\lsass.exe"}),
                            (1,{"HandleId":"0x89"}),(1,{"ObjectName":r"C:\Temp\lsass.exe"})):
            sample=pair();sample[row][3].update(changes)
            with self.subTest(changes=changes): self.assertFalse(outcome(sample)[0])
        for marker in (4658,4688,4689):
            sample=pair()
            sample[1]=(4663,104,14,sample[1][3])
            common=dict(sample[0][3],NewProcessId="0xf8")
            sample.append((marker,103,13,common))
            with self.subTest(marker=marker): self.assertFalse(outcome(sample)[0])
        sample=pair();sample[0]=(4656,103,12,sample[0][3])
        self.assertFalse(outcome(sample)[0])

    def test_lone_task_manager_read_is_reviewable_and_service_reads_stay_unselected(self):
        sample=pair()[1:]
        sample[0][3]["ProcessName"]=r"C:\Windows\System32\taskmgr.exe"
        self.assertEqual(outcome(sample),(set(),{"0"}))
        service=pair()
        for item in service:
            item[3].update(SubjectUserSid="S-1-5-18",SubjectUserName="MACHINE$",ProcessName=r"C:\Windows\Sysmon.exe")
        self.assertEqual(outcome(service),(set(),set()))
        self.assertEqual(outcome(pair()[:1]),(set(),set()))

    def test_reading_multiple_cross_profile_credential_stores_requires_the_same_process(self):
        prefix=r"C:\Users\Casey\AppData"
        targets=(r"\Roaming\Mozilla\Firefox\Profiles\abc.default\key4.db",
                 r"\Roaming\Mozilla\Firefox\Profiles\abc.default\logins.json",
                 r"\Local\Microsoft\Edge\User Data\Profile 3\Login Data")
        def fixture():
            return [(4663,100+i,10+i,dict(USER,ObjectType="File",ObjectName=prefix+t,
                     ProcessName=r"C:\Users\Other\inventory.exe",ProcessId="909",HandleId="21",AccessMask="1"))
                    for i,t in enumerate(targets)]
        self.assertEqual(outcome(fixture())[0],{"0","1","2"})
        for changes in ({"AccessMask":"0x80"},{"ProcessId":"48"},{"ObjectName":prefix+r"\Local\Temp\Login Data"},
                        {"ProcessName":r"C:\Program Files\Backup\inventory.exe"},{"SubjectLogonId":"555"}):
            sample=fixture();sample[2][3].update(changes)
            with self.subTest(changes=changes): self.assertFalse(outcome(sample)[0])
        own=fixture()
        for row in own: row[3]["ProcessName"]=r"C:\Users\Casey\AppData\Local\Browser\browser.exe"
        self.assertFalse(outcome(own)[0])

if __name__=="__main__":
    unittest.main()
