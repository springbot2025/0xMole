import copy
from datetime import datetime, timedelta, timezone
import unittest

if __package__ == "scripts":
    from .test_windows_sigma import record, SEC
else:
    from test_windows_sigma import record, SEC
from oxmole.detection import collect
from oxmole.event import normalize
from oxmole.windows_browser_delivery import firefox_endpoint, wfp_permit


BROWSER = r"c:\program files\mozilla firefox\firefox.exe"
PLUGIN = r"c:\program files\mozilla firefox\plugin-container.exe"
SOURCE = r"e:\users\morgan\package.exe"
TARGET = r"d:\users\pat\downloads\package.exe"
DEV = r"\device\harddiskvolume7"
ORIG = "10.78.60.22"
DEST = "10.77.50.19"
PEER = "203.0.113.18"
BASE = datetime(2025,1,12,9,32,tzinfo=timezone.utc)


def permit(path, pid, direction, local_ip, local_port, remote_ip, remote_port):
    return {"Application":path,"ProcessId":pid,"Direction":direction,"SourceAddress":local_ip,
            "SourcePort":str(local_port),"DestAddress":remote_ip,"DestPort":str(remote_port),"Protocol":"6"}


def scene():
    account = {"SubjectUserName":"Morgan","SubjectDomainName":"lab","SubjectLogonId":"0x45bd"}
    target_account = {"SubjectUserName":"Pat","SubjectDomainName":"office","SubjectLogonId":"0xa990"}
    source_socket = DEV + SOURCE[2:]
    target_socket = DEV + TARGET[2:]
    rows = {
        "file":("one",1,4663,{"ObjectType":"File","ObjectName":SOURCE,"ProcessName":PLUGIN,"ProcessId":"123",
                              "AccessMask":"0x6","AccessList":"WriteData (or AddFile)",**account}),
        "exec-a":("one",10,4688,{"NewProcessName":SOURCE,"NewProcessId":"0xf3","ProcessId":"232",**account}),
        "serve":("one",25,5156,permit(r"\Device\HarddiskVolume9\server\portal.exe","553",
                                      "%%14592",ORIG,9023,DEST,39103)),
        "fetch":("two",25,5156,permit(DEV+BROWSER[2:],"445","%%14593",DEST,39103,ORIG,9023)),
        "uri":("two",25,0,"V/nsHttp uri=http://"+ORIG+":9023/resources/package.exe"),
        "exec-b":("two",38,4688,{"NewProcessName":TARGET,"NewProcessId":"0x2ee","ProcessId":"467",**target_account})
    }
    for group,scope,offset,path,pid,ip in (("a","one",11,source_socket,"243",ORIG),
                                          ("b","two",39,target_socket,"750",DEST)):
        for i in range(3):
            rows[group+str(i)]=(scope,offset+i,5156,permit(path,pid,"Outbound",ip,41111+i,PEER,19050))
    return rows


def raw(scope, when, code, fields):
    stamp=BASE+timedelta(seconds=when)
    if code == 0:
        return {"_source_path":"data/"+scope+"/client.log","raw_text":
            stamp.strftime("%Y-%m-%d %H:%M:%S.%f UTC - [Main Thread]: ")+fields}
    r=record(code,fields,provider=SEC)
    r["_source_path"]="data/"+scope+"/security.xml"
    r["raw_text"]=r["raw_text"].replace("station.branch.local",scope+".station.test").replace(
        "2025-01-12T09:32:01Z",stamp.isoformat().replace("+00:00","Z"))
    return r


def output(samples):
    observations=collect((key,raw(*v)) for key,v in reversed(samples.items()))
    prefixes=("Browser plugin wrote", "Observed process creation after", "Browser wrote the executable",
              "Local process creation in", "Browser URI and matching", "Repeated permitted contacts")
    return {r.ident:t for r in observations for t,_,why in r.corroborated_signals if why.startswith(prefixes)}


class BrowserDeliveryTests(unittest.TestCase):
    def test_wfp_permit_accepts_native_direction_codes_and_preserves_volume_and_endpoint_orientation(self):
        p=wfp_permit(normalize(raw(*scene()["serve"])))
        self.assertEqual((p.direction,p.protocol,p.local_ip,p.local_port,p.remote_ip,p.remote_port),
                         ("inbound","tcp",ORIG,9023,DEST,39103))
        self.assertEqual(p.application,r"\device\harddiskvolume9\server\portal.exe")
        for fields in ({"Direction":"unknown"},{"Protocol":"1"},{"SourcePort":"65536"},{"ProcessId":"-1"},
                       {"ProcessId":"0x100000000"},{"Application":"portal.exe"},{"DestAddress":"0.0.0.0"}):
            with self.subTest(fields=fields):
                scope,stamp,code,data=scene()["serve"]
                self.assertIsNone(wfp_permit(normalize(raw(scope,stamp,code,{**data,**fields}))))
        wrong=raw(*scene()["serve"])
        wrong["raw_text"]=wrong["raw_text"].replace(SEC,"Example Auditor")
        self.assertIsNone(wfp_permit(normalize(wrong)))

    def test_two_sided_connection_is_bound_to_each_process_lifetime_and_the_browser_partition(self):
        rows=scene()
        self.assertEqual(output(rows), {"file":"","exec-a":"TA0002","exec-b":"TA0002","uri":"TA0008",
            "serve":"TA0008","fetch":"TA0008",**{s+str(i):"TA0011" for s in ("a","b") for i in range(3)}})
        for key,update in (("serve",{"Direction":"Outbound"}),("serve",{"DestPort":"39104"}),
                           ("exec-b",{"NewProcessId":"0x311"}),("a1",{"ProcessId":"998"}),
                           ("b1",{"Application":DEV+r"\users\another\downloads\package.exe"}),
                           ("b1",{"Application":r"\device\harddiskvolume3"+TARGET[2:]}),
                           ("file",{"AccessMask":"0x1","AccessList":"ReadData"}),
                           ("file",{"ProcessId":""}),
                           ("file",{"Image":PLUGIN,"ProcessName":r"c:\temp\drop.exe"}),
                           ("file",{"SubjectLogonId":"0x601"}),
                           ("file",{"ProcessName":r"e:\users\logs\plugin-container.exe"})):
            with self.subTest(change=(key,update)):
                data=scene()
                data[key][3].update(update)
                self.assertTrue(set(output(data).values()).isdisjoint({"TA0008","TA0011"}))
        data=scene()
        data["uri"]=("unrelated",*data["uri"][1:])
        self.assertTrue(set(output(data).values()).isdisjoint({"TA0008","TA0011"}))
        data=scene()
        data["reuse"]=("two",39,4688,{"NewProcessName":r"d:\system\other.exe","NewProcessId":"750","ProcessId":"78"})
        self.assertTrue(set(output(data).values()).isdisjoint({"TA0008","TA0011"}))
        data=scene()
        data["changed"]=copy.deepcopy(data["file"])
        data["changed"]=("one",5,*data["changed"][2:])
        data["changed"][3]["ProcessName"]=r"c:\program files\office\other.exe"
        self.assertEqual(output(data),{})

    def test_one_endpoint_supports_only_local_file_placement_and_process_creation(self):
        rows={k:v for k,v in scene().items() if v[0]=="one"}
        self.assertEqual(output(rows),{"file":"","exec-a":"TA0002"})
        self.assertEqual(output({"fetch":scene()["fetch"],"uri":scene()["uri"]}),{})
        rows["file"][3]["ProcessName"]=BROWSER
        self.assertEqual(output(rows),{})

    def test_native_firefox_uri_keeps_a_literal_ipv6_endpoint_and_rejects_ambiguous_operands(self):
        def parse(uri):
            r=raw("browser",2,0,"V/nsHttp uri="+uri)
            return firefox_endpoint(normalize(r),r["raw_text"])
        self.assertEqual(parse("https://[2001:db8::a]:9443/bin/Review.exe")[2:],("2001:db8::a",9443,"review.exe"))
        for uri in ("http://10.8.1.5:0/task.exe","http://user@10.8.1.5/task.exe",
                    "http://10.8.1.5/%2fother.exe","http://10.8.1.5/../task.exe",
                    "http://10.8.1.5:99999/task.exe","http://unknown.invalid/task.exe"):
            self.assertIsNone(parse(uri))

    def test_a_second_host_sharing_one_log_partition_makes_the_browser_uri_ambiguous(self):
        data=scene()
        records=[(k,raw(*v)) for k,v in data.items()]
        duplicate=raw(*data["exec-a"])
        duplicate["_source_path"]="data/two/security.xml"
        records.append(("misfiled",duplicate))
        rows=collect(records)
        self.assertFalse(any(t=="TA0008" for r in rows for t,_,_ in r.corroborated_signals))

if __name__ == "__main__":
    unittest.main()
