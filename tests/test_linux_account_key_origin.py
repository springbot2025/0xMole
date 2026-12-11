"""Inert public-key wire records, literal parser controls and complete account lifecycle replays."""
import base64
import hashlib
import unittest

from oxmole.detection import collect, predict
from oxmole.linux_account_key_origin import _fingerprint, _literal_commands, _provision
from test_linux_account_audit import entry
from test_linux_account_origin import argv, process
from test_linux_account_wall import wall


def pack(*parts):
    return b"".join(len(p).to_bytes(4, "big") + p for p in parts)


PUBLIC = pack(b"ssh-ed25519", bytes(range(32)))
OTHER = pack(b"ssh-ed25519", bytes(reversed(range(32))))
ABSOLUTE_HOME = "/home/synthetic_a"
ACCOUNT = "synthetic_a"


def encoded(raw):
    return base64.b64encode(raw).decode()


def printed(raw):
    return "SHA256:" + encoded(hashlib.sha256(raw).digest()).rstrip("=")


def intent(key=PUBLIC, grant=True):
    # Synthetic public data only. The resulting text is passed to the parser as a log field.
    commands = [f"useradd -m {ACCOUNT}",
                f"echo 'ssh-ed25519 {encoded(key)} deterministic-fixture' >> {ABSOLUTE_HOME}/.ssh/authorized_keys"]
    if grant:
        commands.append(f"echo '{ACCOUNT} ALL=(ALL:ALL) NOPASSWD: ALL' > /etc/sudoers.d/test-policy")
    return "; ".join(commands)


def native(row):
    raw = row["raw_text"].replace("auid=1005", "auid=4294967295").replace("ses=6", "ses=4294967295")
    return dict(row, _source_path="data/server.lab/audit.log", raw_text=raw)


def fixture():
    def executable(image, pid, ppid, seq, uid, euid):
        row = process(image,pid,ppid,seq)
        row["raw_text"] = row["raw_text"].replace(" uid=0 euid=0", f" uid={uid} euid={euid}")
        return native(row)
    records = {
        "first":executable("/var/tmp/fixture-app",410,17,1,1011,1011),
        "broker":executable("/usr/bin/pkexec",410,17,2,1011,0),
        "elevated":executable("/usr/bin/bash",410,17,3,0,0),
        "parent":executable("/usr/bin/bash",420,410,4,0,0),
        "statement":native(argv(["bash","-c",intent()],4)),
        "launch":executable("/usr/sbin/useradd",430,420,5,0,0),
        "request":native(argv(["useradd","-m",ACCOUNT],5)),
        "result":native(entry("ADD_USER",6,6,f"pid=430 uid=0 auid=1005 ses=6 msg='op=adding user "
                              f'acct="{ACCOUNT}" id=1821 exe="/usr/sbin/useradd" hostname=server.lab addr=? terminal=pts/7 res=success\'')),
        "shadow":wall(7,"useradd[430]",f"new user: name={ACCOUNT}, UID=1821, GID=1821, home={ABSOLUTE_HOME}, shell=/bin/bash"),
        "login":wall(15,"sshd[989]",f"Accepted publickey for {ACCOUNT} from 192.0.2.29 port 41000 ssh2: ED25519 {printed(PUBLIC)}"),
        "pam":wall(16,"sshd[989]",f"pam_unix(sshd:session): session opened for user {ACCOUNT}(uid=1821) by (uid=0)"),
    }
    return records


def changed(data,key,before,after):
    assert before in data[key]["raw_text"]
    data[key]=dict(data[key],raw_text=data[key]["raw_text"].replace(before,after))


def outcome(records,review):
    rows=collect(records.items(),review)
    strong={r.ident for r in rows if any(tag=="TA0003" and reason=="elevated-account-provisioning-with-matching-ssh-key"
                                         for tag,_,reason in r.corroborated_signals)}
    by_id={r.ident:r for r in rows}
    matched={r.ident for r in rows if any(relation=="parent-specified-matching-key" for _,relation in r.account_links)}
    return strong,matched,by_id


class KeyProvisionTests(unittest.TestCase):
    def test_elevated_shell_and_its_direct_full_identity_query_have_separate_tactics(self):
        data = fixture()
        data["identity"] = native(process("/usr/bin/id", 490, 410, 11))
        data["identity-args"] = native(argv(["id"], 11))
        original = predict(collect(data.items()))["ta_physical_ids"]
        self.assertEqual(set(original["TA0004"]), {"broker", "elevated"})
        self.assertEqual(set(original["TA0007"]), {"identity", "identity-args"})
        for name in ("routine-startup", "unrelated-parent", "unmatched-key"):
            facts = data.copy()
            if name == "routine-startup":
                facts["identity-args"] = native(argv(["id", "-u"], 11))
            elif name == "unrelated-parent":
                facts["identity"] = native(process("/usr/bin/id", 490, 499, 11))
            else:
                changed(facts, "login", printed(PUBLIC), printed(OTHER))
            tactics = predict(collect(facts.items()))["ta_physical_ids"]
            self.assertNotIn("TA0007", tactics)
            self.assertEqual("TA0004" in tactics, name != "unmatched-key")

    def test_wire_is_canonical_ssh_binary(self):
        self.assertEqual("ED25519 "+printed(PUBLIC),_fingerprint("ssh-ed25519",encoded(PUBLIC)))
        self.assertNotEqual(_fingerprint("ssh-ed25519",encoded(PUBLIC)),_fingerprint("ssh-ed25519",encoded(OTHER)))
        modulus=b"\x00\xd3"+b"\x7f"*255
        rsa=pack(b"ssh-rsa",b"\x01\x00\x01",modulus)
        self.assertEqual("RSA "+printed(rsa),_fingerprint("ssh-rsa",encoded(rsa)))
        for name,wire in (("ssh-ed25519",PUBLIC+b"extra"),("ssh-rsa",PUBLIC),("ssh-ed25519",PUBLIC[:-1]),
                          ("ssh-ed25519",pack(b"ssh-ed25519",bytes(31))),("ssh-ed25519",b"\xff"*8),
                          ("ssh-rsa",pack(b"ssh-rsa",b"\x00",modulus)),("ssh-rsa",pack(b"ssh-rsa",b"\x02",modulus)),
                          ("ssh-rsa",pack(b"ssh-rsa",b"\x00\x03",modulus)),("ssh-rsa",pack(b"ssh-rsa",b"\x03",modulus[1:])),
                          ("ssh-rsa",pack(b"ssh-rsa",b"\x03",b"\0"*128)),("ssh-rsa",pack(b"ssh-rsa",b"\x03",modulus[:-1]+b"\x02"))):
            with self.subTest(name=name,shape=(len(wire),wire[:18])):
                self.assertEqual("",_fingerprint(name,encoded(wire)))
        for value in ("not base64!",encoded(PUBLIC)+"\n","A"*5000):
            self.assertEqual("",_fingerprint("ssh-ed25519",value))

    def test_literal_commands_and_redirects(self):
        self.assertEqual([(["echo","a>b"],"/tmp/x"),(["echo","b"],"")],_literal_commands("echo 'a>b' >> /tmp/x; echo b;"))
        self.assertEqual(ACCOUNT,_provision("test",["/bin/bash","-c",intent()]).account)
        self.assertFalse(_provision("test",["/bin/bash","-c",intent(grant=False)]).unrestricted)
        for text in (intent()+" &&",intent()+" | other",intent().replace(" >> "," 2>> "),
                     intent().replace(" >> "," > /tmp/side > "),intent().replace(" >> "," > /tmp/side "),
                     intent().replace(" >> "," '>>' "),intent().replace("ssh-ed25519 ","ssh-$algorithm "),
                     intent()+"; echo", "echo '"+intent()+"'", intent()+"; "+intent().split("; ")[1],
                     intent().replace("synthetic_a ALL","other ALL")+"; unknown"):
            with self.subTest(case=text[:45]):
                self.assertIsNone(_provision("test",["bash","-c",text]))
        for grant in ("(root) NOPASSWD: ALL","(ALL) PASSWD: ALL","(ALL) NOPASSWD: /usr/bin/id"):
            self.assertFalse(_provision("test",["sh","-c",intent().replace("(ALL:ALL) NOPASSWD: ALL",grant)]).unrestricted)

    def test_complete_lifecycle_retains_physical_evidence_and_redacts_key(self):
        records=fixture()
        expected={"request","result","shadow"}
        strong,matched,rows=outcome(records,True)
        self.assertEqual(expected,strong)
        self.assertEqual(expected,matched)
        self.assertEqual(expected,outcome(records,False)[0])
        self.assertEqual(expected,set(predict(collect(records.items()))["ta_physical_ids"]["TA0003"]))
        for name in expected:
            self.assertEqual({"statement","first","broker","elevated"},set(rows[name].account_origin_ids))
        self.assertEqual("same-public-key-accepted",dict(rows["statement"].account_links)["login"])
        self.assertNotIn(encoded(PUBLIC),str(rows["statement"].review_activity)+rows["statement"].review_note)

    def test_credential_object_provenance_and_replay(self):
        for case in ("wrong-key","password","different-host","wrong-uid","wrong-home","traversal","unconfirmed-session",
                     "wrong-sshd-pid","wrong-account","double-statement","wrong-boot","missing-useradd-argument"):
            data=fixture()
            if case=="wrong-key": changed(data,"login",printed(PUBLIC),printed(OTHER))
            elif case=="password": changed(data,"login","Accepted publickey","Accepted password")
            elif case=="different-host": changed(data,"login"," server.lab "," server.other ")
            elif case=="wrong-uid": changed(data,"pam","uid=1821","uid=1800")
            elif case=="wrong-home": changed(data,"shadow",ABSOLUTE_HOME,"/srv/elsewhere")
            elif case=="traversal": changed(data,"shadow",ABSOLUTE_HOME,"/home/../home/"+ACCOUNT)
            elif case=="unconfirmed-session": del data["pam"]
            elif case=="wrong-sshd-pid": changed(data,"pam","sshd[989]","sshd[990]")
            elif case=="wrong-account": changed(data,"login",ACCOUNT,"other_account")
            elif case=="double-statement": data["duplicate"]=dict(data["statement"])
            elif case=="missing-useradd-argument": del data["request"]
            else: data["result"]=dict(data["result"],boot_id="a"*32)
            with self.subTest(case=case):
                self.assertEqual((set(),set()),outcome(data,True)[:2])

    def test_normal_deployment_authorization_and_process_boundaries(self):
        for case in ("normal-deploy","authorized","without-open-grant","pid-exit","pid-birth","different-parent",
                     "ordinary-binary","no-elevation","missing-login-fields","mismatched-real-uid","scope-collision"):
            data=fixture()
            if case=="normal-deploy":
                for key in ("first","broker","elevated"): del data[key]
            elif case=="authorized":
                data["approval"]=native(entry("USER_AUTH",2,208,"pid=410 uid=0 auid=1005 ses=6 "
                    "msg='op=PAM:authentication acct=\"operator\" exe=\"/usr/bin/pkexec\" terminal=pts/7 res=success'"))
            elif case=="without-open-grant": data["statement"]=native(argv(["bash","-c",intent(grant=False)],4))
            elif case in {"pid-exit","pid-birth"}:
                raw=(process("/usr/bin/pkexec",410,17,2,231,0) if case=="pid-exit" else process("/usr/bin/bash",67,17,2,57,410))
                data["boundary"]=native(dict(raw,raw_text=raw["raw_text"].replace(":2)",":208)")))
            elif case=="different-parent": changed(data,"broker","ppid=17","ppid=22")
            elif case=="ordinary-binary": changed(data,"first","/var/tmp/fixture-app","/usr/bin/fixture-app")
            elif case=="no-elevation": changed(data,"broker","euid=0","euid=1011")
            elif case=="mismatched-real-uid": changed(data,"broker"," uid=1011 "," uid=1012 ")
            elif case=="scope-collision": data["broker"]=dict(data["broker"],boot_id="b"*32)
            else:
                for key in ("parent","first","broker","elevated"):
                    changed(data,key,"auid=4294967295 ses=4294967295 ","")
            with self.subTest(case=case):
                strong,matched,_=outcome(data,True)
                self.assertFalse(strong)
                self.assertEqual({"request","result","shadow"},matched)
                self.assertFalse(outcome(data,False)[0])
