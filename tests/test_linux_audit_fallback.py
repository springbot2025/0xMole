import unittest
from unittest.mock import patch

from test_native_audit_evidence import kernel, obj, request
from test_native_linux_audit import line
from oxmole.detection import predict
from oxmole.event import normalize
from oxmole.native_linux_audit import NativeAuditCollector


def process(records, review=True):
    collector = NativeAuditCollector(review)
    for ident, rec in records.items():
        collector.feed(ident, normalize(rec), rec)
    rows = []
    collector.apply(rows)
    collector.apply_fallback(rows)
    return {r.ident: r for r in rows}


def fixture(image="/opt/repository/revision", target="/srv/untagged/arbitrary-record"):
    return (request("exec", ["revision", "--publish", target], 10, image=image) |
            {"rename": kernel(image, 82, 12), "destination": obj(target, "CREATE", 12)})


class AuditOperationFallbackTest(unittest.TestCase):
    def test_unknown_tool_and_target_get_only_a_tactic_neutral_review(self):
        inputs = fixture()
        rows = process(dict(reversed(list(inputs.items()))))
        root = rows["destination"]
        self.assertEqual(root.review_signals, [("", 60, "audit-operation-review")])
        self.assertEqual(root.witnesses, ("exec", "exec-sys", "rename"))
        self.assertNotEqual(root.audit_event, rows["exec"].audit_event)
        self.assertEqual(root.audit_event, rows["rename"].audit_event)
        self.assertTrue(all(r.review_only and not r.corroborated_signals for r in rows.values()))
        self.assertFalse(predict(list(rows.values()))["physical_id_set"])
        self.assertFalse(process(inputs, False))
        for missing in inputs:
            self.assertFalse(process({k: r for k, r in inputs.items() if k != missing}))

    def test_credential_scoring_and_generic_source_isolation(self):
        inputs = (request("exec", ["cat", "/etc/gshadow"], 1) |
                  {"open": kernel("/usr/bin/cat", 257, 2, result=3), "path": obj("/etc/gshadow", "NORMAL", 2)})
        self.assertFalse(any(r.review_role == "audit-operation-review" for r in process(inputs).values()))
        self.assertEqual(process(inputs)["exec"].corroborated_signals[0][0], "TA0006")
        target = "/srv/untagged/arbitrary-record"
        for fields in [dict(pid=456), dict(ppid=301), dict(tty="pts3"), dict(euid=103), dict(user=100),
                       dict(session=23), dict(node="other"), dict(stamp="1760000032.124"), dict(success="no", result=-2)]:
            changed = dict(fixture(), rename=kernel("/opt/repository/revision", 82, 12, **fields))
            self.assertFalse(process(changed))
        no_tty = request("exec", ["revision",target],10,image="/opt/repository/revision",tty="(none)")
        self.assertFalse(process(fixture() | no_tty | {"rename": kernel("/opt/repository/revision",82,12,tty="(none)")}))
        self.assertFalse(process(fixture() | {"destination":obj(target, "NORMAL",12)}))
        self.assertFalse(process(fixture() | {"rename":kernel("/opt/repository/revision",257,12,result=4),
                                              "destination":obj(target,"NORMAL",12)}))
        self.assertFalse(process(fixture() | {"extra_path":fixture()["destination"]}))

    def test_relative_operand_and_dirfd_rules(self):
        image, path = "/opt/tools/sync", "/srv/objects/book"
        command = request("exec", ["sync","./objects/book"],4,image=image)
        cwd = line("CWD",'cwd="/srv"',serial=4)
        base = command | {"arg-cwd":cwd,"op":kernel(image,82,6),"dest":obj("objects/book","CREATE",6),
                          "output-cwd":line("CWD",'cwd="/srv"',serial=6)}
        self.assertEqual(process(base)["dest"].review_activity[1], path)
        self.assertFalse(process({k:v for k,v in base.items() if k!="output-cwd"}))
        self.assertFalse(process(base | {"op":kernel(image,264,6,a2="5")}))
        self.assertFalse(process(base | {"dest":obj("../srv/objects/book","CREATE",6)}))
        self.assertFalse(process(base | {"duplicate-cwd":cwd}))

    def test_pid_reuse_group_limits_and_rename_chooses_final_path(self):
        image, path = "/opt/repository/revision", "/srv/untagged/arbitrary-record"
        intervening = request("other", ["revision","--quiet"],11,image=image)
        self.assertFalse(process(fixture() | intervening))
        self.assertFalse(process(fixture() | request("other", ["delegate"],11,image="/usr/bin/delegate")))
        first = request("exec", ["revision","/srv/old",path],10,image=image)
        paired = fixture() | first | {"old":obj("/srv/old","DELETE",12)}
        self.assertEqual(process(paired)["destination"].review_role, "audit-operation-review")
        new = request("new",["revision",path],20,image=image,pid=980)
        new.update(move=kernel(image,82,21,pid=980), add=obj(path,"CREATE",21))
        roots = [r for r in process(paired | new).values() if r.review_role=="audit-operation-review"]
        self.assertEqual(len(roots), 1)
        with patch("oxmole.linux_audit_fallback.PER_PROCESS",1):
            self.assertFalse(process(fixture()))


if __name__ == "__main__":
    unittest.main()
