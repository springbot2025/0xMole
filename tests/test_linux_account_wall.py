"""RFC3164 evidence order, uncertain clocks, reuse and stage-specific citations."""
import unittest
from datetime import datetime, timedelta, timezone
from oxmole.linux_account_links import AccountLinkCollector
from oxmole.event import normalize
from test_linux_account_audit import launch, effect

MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def wall(seconds, sender, body, *, path="data/server.lab/auth.log", offset=345):
    dt = datetime.fromtimestamp(1700000000 + seconds, timezone.utc) + timedelta(minutes=offset)
    return {"_source_path": path, "raw_text":f"{MONTHS[dt.month-1]} {dt.day:2d} {dt:%H:%M:%S} server.lab {sender}: {body}"}


def fixture(uid=True, result=False):
    cmd, args = launch("useradd", (["-u", "2319"] if uid else []) + ["-m", "new_hire"], 44, 0, 40)
    rows = {"exec":cmd,"argv":args}
    if result:
        rows["result"]=effect("ADD_USER", 1, 41, 44, "adding user", 'acct="new_hire" id=2319', "/usr/sbin/useradd")
    for row in rows.values():
        row["_source_path"] = "data/server.lab/audit.log"
        row["raw_text"] = row["raw_text"].replace("auid=1005","auid=4294967295").replace("ses=6","ses=4294967295")
    rows.update({"new":wall(3,"useradd[44]","new user: name=new_hire, UID=2319, GID=2319, home=/home/new_hire, shell=/bin/bash"),
                 "auth":wall(20,"sshd[91]","Accepted password for new_hire from 192.0.2.7 port 51000 ssh2"),
                 "open":wall(20,"sshd[91]","pam_unix(sshd:session): session opened for user new_hire by (uid=0)")})
    return rows


def observe(logs, review=True):
    collector=AccountLinkCollector(review)
    for k,r in logs.items():
        collector.feed(k,normalize(r),r)
    rows=[]
    collector.apply(rows)
    return {r.ident:r for r in rows}


class WallAccountTests(unittest.TestCase):
    def test_normal_entry_exposes_full_host_evidence_edges(self):
        from oxmole.detection import Timeline, collect
        from oxmole.investigation_tools import InvestigationTools

        rows=collect(fixture().items(),True)
        lookup=InvestigationTools(rows,Timeline(rows))
        by_id={p.ident:i for i,p in enumerate(rows)}
        output=lambda key: {rows[i].ident for i in lookup.account_links(by_id[key])}
        self.assertEqual({"new","auth","open"},output("argv"))
        self.assertEqual({"auth","open"},output("new"))
        self.assertEqual({"open"},output("auth"))
        self.assertTrue(all(rows[by_id[k]].timestamp is None for k in ("new","auth","open")))

        both = fixture()
        for ident, record in fixture().items():
            raw = record["raw_text"]
            # A single collector forwards two domains with identical short name,
            # account, timestamps, UIDs and PIDs.
            raw = ("node=server.other " + raw if ident in {"exec","argv"}
                   else raw.replace(" server.lab ", " server.other "))
            both["other-"+ident] = dict(record,raw_text=raw)
        rows=collect(both.items(),True)
        by_id={p.ident:i for i,p in enumerate(rows)}
        lookup=InvestigationTools(rows,Timeline(rows))
        for prefix in ("","other-"):
            self.assertEqual({prefix+k for k in ("new","auth","open")},output(prefix+"argv"))
            self.assertEqual({prefix+k for k in ("auth","open")},output(prefix+"new"))

    def test_same_file_has_no_synthetic_time_or_tactic(self):
        lines={k:v for k,v in fixture().items() if k in {"new","auth","open"}}
        rows=observe(lines)
        self.assertEqual(set(lines),set(rows))
        self.assertTrue(all(r.timestamp is None and r.review_only and not r.corroborated_signals for r in rows.values()))
        self.assertEqual({},observe(lines,False))
        self.assertEqual({"auth":"same-file-later-account-authentication","open":"same-file-later-account-session"},
                         dict(rows["new"].account_links))
        self.assertEqual({"open":"same-sshd-session"},dict(rows["auth"].account_links))
        self.assertEqual((),rows["open"].account_links)
        self.assertNotIn("UID",rows["open"].review_note)
        del lines["open"]
        partial=observe(lines)
        self.assertEqual("account-created",partial["new"].review_role)
        self.assertIn("session has not been verified",partial["new"].review_note)

    def test_valid_pid_and_numeric_identity_or_native_result(self):
        for uid, result in ((True,False),(False,True),(True,True)):
            for login in ("4294967295","unset","absent"):
                with self.subTest(uid=uid,result=result,login=login):
                    lines=fixture(uid,result)
                    raw=lines["exec"]["raw_text"]
                    lines["exec"]["raw_text"]=(raw.replace("auid=4294967295 ","").replace("ses=4294967295 ","")
                                                if login=="absent" else raw.replace("4294967295",login))
                    rows=observe(lines)
                    self.assertEqual(set(lines),set(rows))
                    self.assertTrue(all(not r.corroborated_signals for r in rows.values()))
                    self.assertIsNone(rows["new"].timestamp)
                    self.assertIsNotNone(rows["exec"].timestamp)
                    self.assertEqual("pid-account-reported-account-creation",dict(rows["argv"].account_links)["new"])
                    self.assertEqual("pid-account-later-account-session",dict(rows["argv"].account_links)["open"])
                    self.assertIn("no verified initiating login",rows["exec"].review_note)
                    self.assertEqual({},observe(lines,False))

    def test_clock_scope_and_identity_break_only_the_cross_source_link(self):
        for change in ("name-only","other-host","same-short","boot","creator-pid","uid","clock","date",
                       "duplicate-exec","reuse-name","result-conflict","other-operator","other-tty","same-date-other-stream"):
            lines=fixture(change!="name-only",change in {"result-conflict","other-operator","other-tty"})
            if change=="other-host":
                for p in ("exec","argv"): lines[p]["_source_path"]="data/elsewhere/audit.log"
            elif change=="same-short":
                for p in ("exec","argv"): lines[p]["raw_text"]="node=server.other "+lines[p]["raw_text"]
            elif change=="boot":
                for p in ("exec","argv"): lines[p]["boot_id"]="a"*32
            elif change=="creator-pid":
                lines["new"]["raw_text"]=lines["new"]["raw_text"].replace("useradd[44]","useradd[100]")
            elif change=="uid":
                lines["argv"]["raw_text"]=lines["argv"]["raw_text"].replace("2319","2320")
            elif change in {"clock","date"}:
                for p in ("exec","argv"):
                    lines[p]["raw_text"]=lines[p]["raw_text"].replace("1700000000","1700000070" if change=="clock" else "1700600000")
            elif change in {"duplicate-exec","reuse-name"}:
                alt=dict(lines["exec"])
                if change=="reuse-name":
                    alt["raw_text"]=alt["raw_text"].replace(":40)",":43)").replace("pid=44 ","pid=94 ")
                    lines["argv2"]=dict(lines["argv"],raw_text=lines["argv"]["raw_text"].replace(":40)",":43)"))
                lines["exec2"]=alt
            elif change=="result-conflict":
                lines["result"]["raw_text"]=lines["result"]["raw_text"].replace("id=2319","id=3300")
            elif change in {"other-operator","other-tty"}:
                if change=="other-operator":
                    lines["exec"]["raw_text"]=lines["exec"]["raw_text"].replace("auid=4294967295","auid=90")
                    lines["result"]["raw_text"]=lines["result"]["raw_text"].replace("auid=4294967295","auid=95")
                else:
                    lines["result"]["raw_text"]=lines["result"]["raw_text"].replace("pts/7","pts/2")
            elif change=="same-date-other-stream":
                for p in ("exec","argv"): lines[p]["_source_path"]="data/new-sensor/audit.log"
            with self.subTest(change=change):
                self.assertEqual({"new","auth","open"},set(observe(lines)))

    def test_replay_boundaries_and_reversed_source_lines(self):
        for case in ("dupe-new","dupe-auth","dupe-open","recreation","deleted","backward","same-second-swap","different-file",
                     "different-date","wrong-user","wrong-pam-uid","out-of-order","rollback","late"):
            rows=fixture()
            if case.startswith("dupe-"): rows["copy"]=dict(rows[case[5:]])
            elif case=="recreation": rows["again"]=wall(5,"useradd[150]","new user: name=new_hire, UID=2319, GID=2319, home=/home/new_hire, shell=/bin/bash")
            elif case=="deleted": rows["del"]=wall(9,"userdel[48]","delete user 'new_hire'")
            elif case=="out-of-order": rows=dict(reversed(rows.items()))
            elif case=="same-second-swap": before=rows.pop("auth"); rows["auth"]=before
            elif case=="different-file": rows["auth"]["_source_path"] += ".1"
            elif case=="different-date": rows["auth"]["raw_text"]=rows["auth"]["raw_text"].replace("Nov 15","Nov 16")
            elif case=="wrong-user": rows["open"]["raw_text"]=rows["open"]["raw_text"].replace("new_hire","staff")
            elif case=="wrong-pam-uid": rows["open"]["raw_text"]=rows["open"]["raw_text"].replace("new_hire by","new_hire(uid=66) by")
            elif case=="backward": rows["auth"]=wall(2,"sshd[91]","Accepted password for new_hire from 192.0.2.7 port 40000 ssh2")
            elif case=="late": rows["auth"]=wall(950,"sshd[91]","Accepted password for new_hire from 192.0.2.7 port 40000 ssh2")
            elif case=="rollback":
                a,b=rows.pop("auth"),rows.pop("open")
                rows["background"]=wall(30,"sshd[57]","Accepted password for other from 192.0.2.2 port 58000 ssh2")
                rows["auth"],rows["open"]=a,b
            with self.subTest(case=case): self.assertEqual({},observe(rows))

    def test_unrelated_syslog_lines_split_local_clock_segments(self):
        for name in ("date","rollback","unrelated-host","other-file"):
            logs=fixture()
            auth,opened=logs.pop("auth"),logs.pop("open")
            when=86410 if name=="date" else 1
            unrelated=wall(when,"cron[76]","daily inventory check")
            if name=="unrelated-host":
                unrelated["raw_text"]=unrelated["raw_text"].replace("server.lab","elsewhere.lab")
            if name=="other-file":
                unrelated["_source_path"]+=".3"
            logs["background"]=unrelated
            logs["auth"],logs["open"]=auth,opened
            with self.subTest(name=name):
                rows=observe(logs)
                if name in {"date","rollback"}:
                    self.assertEqual({},rows)
                else:
                    self.assertEqual("account-created-and-used",rows["new"].review_role)
