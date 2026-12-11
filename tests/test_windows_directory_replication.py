"""Apply only completed domain replication accesses to a corroborated client logon."""
import copy
from datetime import datetime, timedelta, timezone
import unittest
from xml.etree import ElementTree as ET

from oxmole.detection import collect, predict
from oxmole.windows_directory_replication import CHANGES, DOMAIN_CLASS, REASON, SECRET_CHANGES


SID = "S-1-5-21-111-222-333-1104"
OBJECT = "%{543210aa-1234-1234-1234-123456789012}"
GUID = "{a1234567-1234-1234-1234-123456789012}"
CLIENT = "192.0.2.10"
DC = "192.0.2.20"


def bundle():
    rights = dict(SubjectUserSid=SID,SubjectUserName="tester",SubjectDomainName="LAB",SubjectLogonId="0x4880",
                  ObjectName=OBJECT,ObjectType="%{"+DOMAIN_CLASS+"}",AccessMask="0x100",ObjectServer="DS")
    connect = dict(Image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",ProcessGuid=GUID,
                   SourceIp=CLIENT,DestinationIp=DC,User=r"LAB\tester",Initiated="true",Protocol="tcp")
    return {
        "mapper":[3,"w.lab",0,{**connect,"SourcePort":"51478","DestinationPort":"135"}],
        "net":[3,"w.lab",1,{**connect,"SourcePort":"51479","DestinationPort":"50007"}],
        "in":[5156,"dc.lab",2,dict(SourceAddress=CLIENT,SourcePort="51479",DestAddress=DC,DestPort="50007",
               Protocol="6",Direction="%%14592",Application=r"\device\harddiskvolume2\windows\system32\lsass.exe")],
        "login":[4624,"dc.lab",3,dict(TargetUserName="tester",TargetUserSid=SID,TargetDomainName="lab.example",
                 TargetLogonId="0x4880",LogonType="3",IpAddress=CLIENT,IpPort="51479",AuthenticationPackageName="Kerberos")],
        "general":[4662,"dc.lab",4,{**rights,"Properties":"%%7688\r\n{"+CHANGES+"}\r\n{"+DOMAIN_CLASS+"}"}],
        "restricted":[4662,"dc.lab",5,{**rights,"Properties":"%%7688\r\n{"+SECRET_CHANGES+"}\r\n{"+DOMAIN_CLASS+"}"}],
    }


def run(records):
    source=[]
    for n,(key,(code,host,second,fields)) in enumerate(records.items(),1):
        f=fields.copy()
        root=ET.Element("Event")
        system=ET.SubElement(root,"System")
        provider="Microsoft-Windows-Sysmon" if code==3 else "Microsoft-Windows-Security-Auditing"
        channel="Microsoft-Windows-Sysmon/Operational" if code==3 else "Security"
        ET.SubElement(system,"Provider",Name=provider)
        for k,v in (("EventID",code),("Computer",host),("EventRecordID",n),("Channel",channel),
                    ("Keywords",f.pop("keywords","0x8020000000000000"))):
            ET.SubElement(system,k).text=str(v)
        stamp=datetime(2020,1,1,tzinfo=timezone.utc)+timedelta(seconds=second)
        ET.SubElement(system,"TimeCreated",SystemTime=stamp.isoformat())
        data=ET.SubElement(root,"EventData")
        for k,v in f.items():
            ET.SubElement(data,"Data",Name=k).text=str(v)
        source.append((key,{"_source_path":f"data/{host}/security.xml","raw_text":ET.tostring(root,encoding="unicode")}))
    rows=collect(iter(reversed(source)))
    selected={r.ident for r in rows if any(s[2]==REASON for s in r.corroborated_signals)}
    return selected,predict(rows)


class DirectoryReplication(unittest.TestCase):
    def test_confirmed_direct_rights_only(self):
        r=bundle()
        r["restricted"][3]["keywords"]="-9214364837600034816" # Signed representation of the native success mask.
        selected,pred=run(r)
        self.assertEqual(selected,{"restricted","general"})
        self.assertEqual(pred["ta_physical_ids"]["TA0006"][0],"restricted")

    def test_separate_host_session_transport_and_object(self):
        for key,update in (
            ("in",{"Direction":"%%14593"}), ("in",{"DestPort":"50008"}),
            ("net",{"SourcePort":"51490"}), ("mapper",{"ProcessGuid":OBJECT.strip("%")}),
            ("mapper",{"DestinationIp":"192.0.2.17"}), ("net",{"Initiated":"false"}),
            ("login",{"TargetUserSid":SID[:-1]+"9"}), ("login",{"LogonType":"5"}), ("login",{"IpAddress":"127.0.0.1"}),
            ("restricted",{"ObjectName":GUID}), ("restricted",{"SubjectLogonId":"0x4999"}),
            ("restricted",{"ObjectType":"user"}), ("restricted",{"ObjectServer":"SAM"}),
            ("restricted",{"AccessMask":"0x10"}), ("restricted",{"keywords":"0x8010000000000000"}),
            ("restricted",{"Properties":"Example comment: {"+SECRET_CHANGES+"}"}),
        ):
            r=bundle();r[key][3].update(update)
            with self.subTest(key=key,update=update):
                self.assertFalse(run(r)[0])
        for key in ("mapper","in","login","restricted"):
            r=bundle();r.pop(key)
            self.assertFalse(run(r)[0])

    def test_synchronization_service_and_conflicted_session(self):
        r=bundle()
        for k in ("mapper","net"):
            r[k][3]["Image"]=r"C:\Program Files\Example Directory Synchronizer\sync.exe"
        self.assertFalse(run(r)[0])
        r=bundle()
        r["duplicate-login"]=copy.deepcopy(r["login"])
        r["duplicate-login"][3]["TargetUserSid"]=SID[:-1]+"9"
        self.assertFalse(run(r)[0])
        r=bundle()
        for k in ("general","restricted"):r[k][3]["SubjectUserName"]="MACHINE$"
        self.assertFalse(run(r)[0])
        r=bundle();r["in"][1]="otherdc.lab"
        self.assertFalse(run(r)[0])
        r=bundle();r["restricted"][2]+=100
        self.assertFalse(run(r)[0])
