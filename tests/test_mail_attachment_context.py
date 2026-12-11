import unittest
from datetime import datetime, timezone
from xml.etree import ElementTree as ET

from oxmole.detection import collect, predict
from oxmole.event import normalize
from oxmole.mail_attachment_context import MailAttachmentCollector, REASON, _calibrate


T = 1730802000
CLIENT = "192.0.2.30"
PEER = "198.51.100.14"
PATH = r"C:\Users\mira\AppData\Local\Temp\email-attachments\brief.exe"
WRITER = r"C:\Program Files\Mail\reader.exe"
PARENT = "{37cd20ab-3482-4b8a-9aad-53abad210b61}"
CHILD = "{fa265458-5f02-464d-a8ad-3b23dd6da3cc}"


def win(eid, seconds, **values):
    stamp = datetime.fromtimestamp(T+seconds, timezone.utc).isoformat()
    event = ET.Element("Event")
    system = ET.SubElement(event,"System")
    ET.SubElement(system,"Provider", Name="Microsoft-Windows-Sysmon")
    ET.SubElement(system,"EventID").text = str(eid)
    ET.SubElement(system,"Computer").text = "workstation.example"
    ET.SubElement(system,"TimeCreated",SystemTime=stamp)
    data = ET.SubElement(event,"EventData")
    for k,v in values.items():
        ET.SubElement(data,"Data",Name=k).text = str(v)
    return dict(_source_path="data/workstation/sysmon.xml",raw_text=ET.tostring(event,encoding="unicode"))


def mail(prog, text, when=-1, queue="AB9123"):
    stamp = datetime.fromtimestamp(T+when,timezone.utc).isoformat()
    return dict(_source_path="data/mail/syslog",raw_text=f"{stamp} gateway postfix/{prog}[123]: {queue}: {text}")


def socket(guid, image, destination, t, sport, user="mira@example.test", port=443):
    return win(3,t,ProcessGuid=guid,Image=image,User=user,Initiated="true",Protocol="tcp",
               SourceIp=CLIENT,DestinationIp=destination,SourcePort=sport,DestinationPort=port)


def scenario(user="mira@example.test"):
    return {
        "received":mail("smtpd","client=relay.example["+PEER+"]"),
        "message":mail("cleanup","message-id=<58a9@example.test>"),
        "sender":mail("qmgr","from=<service@example.test>, size=31207, nrcpt=1 (queue active)"),
        "delivered":mail("lmtp","to=<mira@example.test>, relay=local, dsn=2.0.0, status=sent (250 2.0.0 saved)"),
        "created":win(11,0,Image=WRITER,TargetFilename=PATH,ProcessGuid=PARENT),
        "started":win(1,1,Image=PATH,User=user,ParentImage=WRITER,ParentProcessGuid=PARENT,ProcessGuid=CHILD),
        "first":socket(CHILD,PATH,PEER,65,50001,user=user),
        "later":socket(CHILD,PATH,PEER,147,50015,user=user),
    }


def joined(records):
    collector = MailAttachmentCollector()
    for uid, r in records.items():
        collector.feed(uid,normalize(r),r)
    out = []
    collector.apply(out)
    return {r.ident for r in out}


class MailAttachmentTests(unittest.TestCase):
    def test_verified_mail_records_remain_local_to_one_transaction(self):
        fixture = scenario()
        for review in (False,True):
            observed = collect(reversed(list(fixture.items())), review_context=review)
            chosen = {r.ident for r in observed if any(s[2]==REASON for s in r.corroborated_signals)}
            self.assertEqual(chosen, {"received","message","sender","delivered"})
            result = predict(observed)
            self.assertIn("delivered",result["ta_physical_ids"]["TA0001"])

    def test_deleting_a_witness_abstains(self):
        for name in scenario():
            with self.subTest(name=name):
                rows = scenario()
                del rows[name]
                self.assertFalse(joined(rows))

    def test_conflicting_identity_or_transaction_abstains(self):
        for row, original, other in (
            ("later",PEER,"203.0.113.85"), ("later","50015","50001"), ("later",CHILD,PARENT),
            ("first","workstation.example","other.example"),("created",PARENT,CHILD),
            ("created",WRITER,"c:\\other.exe"), ("received",PEER,"203.0.113.99"),
            ("delivered","mira@example.test","mira@different.test"), ("delivered","status=sent","status=deferred"),
            ("sender","nrcpt=1","nrcpt=2"), ("message","AB9123","AB9124"),
            ("started","email-attachments","downloads"), ("later","mira@example.test","other@example.test"),
            ("later","true","false"),
        ):
            with self.subTest(row=row,changed=original):
                rows = scenario()
                rows[row]["raw_text"] = rows[row]["raw_text"].replace(original,other)
                self.assertFalse(joined(rows))
        rows = scenario()
        for label in ("received","message","sender","delivered"):
            r=rows[label]
            rows[label+"2"]={**r,"raw_text":r["raw_text"].replace("AB9123","BC9456")}
        self.assertFalse(joined(rows))

    def test_windows_account_requires_separate_prior_mailbox_binding(self):
        user = r"WORK\mira"
        rows = scenario(user)
        self.assertFalse(joined(rows))
        for n,t in enumerate((-160,-65)):
            q = "BA113"+str(n)
            rows["client"+q] = mail("smtpd","client=internal["+CLIENT+"]",t,q)
            rows["sender"+q] = mail("qmgr","from=<mira@example.test>, size=100, nrcpt=1 (queue active)",t,q)
            rows["sent"+q] = socket(PARENT,WRITER,"203.0.113.15",t,41001+n,user=user,port=25)
        self.assertEqual(joined(rows),{"received","message","sender","delivered"})
        del rows["sentBA1131"]
        self.assertFalse(joined(rows))

    def test_calibration_needs_two_independent_sources_and_one_timezone(self):
        groups = {}
        clients = {}
        for k in range(2):
            ip = f"192.0.2.{40+k}"
            client_times = [T + 11*k + 60*i + i%7 for i in range(32)]
            clients[ip] = {"203.0.113.15":client_times}
            for i,ts in enumerate(client_times):
                stamp = datetime.fromtimestamp(ts+5400,timezone.utc).strftime("%b %d %H:%M:%S")
                groups[k,i] = [("client",str(i),stamp,ip)]
        self.assertEqual(_calibrate(groups,clients,2024),5400)
        self.assertIsNone(_calibrate(groups,{ip:clients[ip]},2024))
        for routes in clients.values():
            routes["203.0.113.15"] += [t+3600 for t in routes["203.0.113.15"]]
        self.assertIsNone(_calibrate(groups,clients,2024))
