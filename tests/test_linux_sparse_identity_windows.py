"""Sparse account evidence must remain local to the observed identity and request window."""
import unittest

from oxmole.detection import collect, predict
from oxmole.linux_audit_fragments import ROLE
from test_linux_ausearch import entry, rows


def at(kind, body, serial, second, **kw):
    return entry(kind, body, serial, time="09:%02d:%02d.100" % divmod(second, 60), **kw)


def title(argv, serial, second):
    return at("PROCTITLE", "proctitle=" + argv, serial, second)


def change(name, uid, serial, second, kind="ADD_USER", result="success"):
    operation, exe = ("adding user", "useradd") if kind == "ADD_USER" else ("deleting user", "userdel")
    return at(kind, "pid=144 uid=root auid=unset ses=unset "
              + f"msg='op={operation} acct=\"{name}\" id={uid} exe=\"/usr/sbin/{exe}\" "
                f"hostname=? addr=? terminal=? res={result}'", serial, second)


def login(kind, serial, second):
    op = "PAM:authentication" if kind == "USER_AUTH" else "PAM:session_open"
    return at(kind, "pid=611 uid=root auid=unset ses=unset "
              + f"msg='op={op} acct=\"new_acct\" exe=\"/usr/sbin/sshd\" hostname=? "
                "addr=192.0.2.49 terminal=ssh res=success'", serial, second)


def base():
    return {"request": title("useradd new_acct", 100, 1), "created": change("new_acct", 1913, 101, 2),
            "auth": login("USER_AUTH", 105, 10), "session": login("USER_START", 106, 11)}


def siblings(recs, key="request"):
    out = rows(recs.items())
    return {k for k, v in out.items() if v.review_group == out[key].review_group and k != key}


class SparseAccountWindowTests(unittest.TestCase):
    def test_interleaved_distinct_accounts_do_not_break_observed_login(self):
        for kind in ("ADD_USER", "DEL_USER"):
            with self.subTest(kind=kind):
                recs = base() | {"unrelated": change("other_acct", 2020, 104, 7, kind)}
                self.assertEqual(siblings(recs), {"created", "auth", "session"})
                self.assertEqual(siblings(dict(reversed(recs.items()))), {"created", "auth", "session"})
                self.assertFalse(predict(collect(recs.items(), False))["physical_id_set"])

    def test_same_name_same_uid_unknown_or_failure_does_not_bridge(self):
        for record in (change("new_acct", 1913, 104, 7, "DEL_USER"),
                       change("other_acct", 1913, 104, 7),
                       at("USER_MGMT", "uninterpreted-change", 104, 7),
                       change("other_acct", 2020, 104, 7, result="failed")):
            self.assertEqual(siblings(base() | {"barrier": record}), {"created"})
        failed = base() | {"created": change("new_acct", 1913, 101, 2, result="failed")}
        self.assertFalse(siblings(failed))
        twice = base() | {"different-create": change("new_acct", 2999, 101, 2)}
        self.assertFalse(siblings(twice))

    def test_multiple_requested_configurations_cannot_claim_one_creation(self):
        recs = base() | {"second": title("/usr/sbin/useradd -s /bin/bash new_acct", 99, 0)}
        for records in (recs, dict(reversed(recs.items()))):
            self.assertFalse(siblings(records))
            self.assertFalse(siblings(records, "second"))
        false_image=base() | {"request": title("/opt/local/useradd new_acct", 100, 1)}
        self.assertNotIn("request", rows(false_image.items()))

    def test_identical_auth_reexport_is_one_event_and_conflict_is_rejected(self):
        records = base() | {"z-copy": base()["auth"]}
        for order in (records, dict(reversed(records.items()))):
            self.assertEqual(siblings(order), {"created", "auth", "session"})
        conflict = {**base()["auth"], "raw_text": base()["auth"]["raw_text"].replace("res=success", "res=failed")}
        rows_with_conflict = rows((base() | {"failed-same-event": conflict}).items())
        self.assertNotIn("auth", rows_with_conflict)
        self.assertNotIn("failed-same-event", rows_with_conflict)

    def test_explicit_uid_contradictions_and_sensor_boundaries(self):
        recs = base()
        self.assertFalse(siblings(recs | {"request": title("useradd -u 1555 new_acct", 100, 1)}))
        self.assertEqual(siblings(recs | {"request": title("useradd -u 1913 new_acct", 100, 1)}),
                         {"created", "auth", "session"})
        other_uid = {**recs["session"], "raw_text": recs["session"]["raw_text"].replace('acct="new_acct"', 'acct="new_acct" id=1555')}
        self.assertEqual(siblings(recs | {"session": other_uid}), {"created"})
        for changed in ({"boot_id": "b"*32}, {"_source_path": "data/alternate/collected/interpret.txt"}):
            for name in ("auth", "session"):
                recs[name] = base()[name] | changed
            self.assertEqual(siblings(recs), {"created"})

    def test_same_audit_key_disagreeing_account_arguments_cannot_establish_a_request(self):
        exe = at("EXECVE", "argc=4 a0=useradd a1=-u a2=1913 a3=new_acct", 100, 1)
        title_other = title("useradd -u 1555 new_acct", 100, 1)
        records = base() | {"request": exe, "contradiction": title_other}
        for order in (records, dict(reversed(records.items()))):
            observed = rows(order.items())
            self.assertNotIn("request", observed)
            self.assertNotIn("contradiction", observed)

    def test_repeated_titles_do_not_slide_the_window_or_move_result_to_a_distant_root(self):
        for times in ((0, 29), tuple(range(0, 175, 29))):
            records = {f"request-{t}": title("useradd new_acct", 10 + i, t) for i, t in enumerate(times)}
            latest = times[-1]
            near_result = change("new_acct", 1913, 500, latest + 1)
            for items in (records | {"created": near_result}, dict(reversed((records | {"created": near_result}).items()))):
                data = rows(items.items())
                roots = [r for r in data.values() if r.review_role == ROLE]
                self.assertEqual([r.ident for r in roots if "ADD_USER reports success" in r.review_note], [f"request-{latest}"])
                self.assertEqual(data["created"].review_group, data[f"request-{latest}"].review_group)
                if latest > 30:
                    self.assertNotEqual(data["request-0"].review_group, data["created"].review_group)
                for root in roots:
                    local = [r for r in data.values() if r.review_group == root.review_group and r.operation == "PROCTITLE"]
                    clocks = [int(r.audit_event[4]) for r in local]
                    self.assertLessEqual(max(clocks) - min(clocks), 30)
            far_result = change("new_acct", 1913, 500, latest + 6)
            self.assertFalse(any("ADD_USER reports success" in v.review_note for v in rows((records | {"created": far_result}).items()).values()))

    def test_separated_attribute_observations_have_distinct_review_contexts(self):
        # Repeating a title within a kernel process is not an additional execution.
        records = {}
        for prefix, minute, serial in (("morning", 0, 10), ("later", 20, 90)):
            for delta in (0,1):
                k = prefix+str(delta)
                records[k] = title("chattr -i /etc/cron.d/maintenance", serial+delta, minute*60+delta)
            records[prefix+"-wrapped"]=title("sudo chattr -i /etc/cron.d/maintenance",serial+2,minute*60+2)
            records[prefix+"-copy"] = records[prefix+"1"]
        res = rows(records.items())
        roots = [v for v in res.values() if v.review_role==ROLE]
        self.assertEqual(len(roots),2)
        self.assertEqual(len({v.review_group for v in roots}),2)
        self.assertEqual(set(res), set(rows(reversed(list(records.items())))))
        for v in roots:
            self.assertIn("3 observed audit events",v.review_note)
            self.assertFalse(v.witnesses)
        self.assertFalse(predict(collect(records.items(), False))["physical_id_set"])


if __name__=="__main__":unittest.main()
