"""Sparse, independently reported sudo requests after a service-account transition."""
import unittest

from oxmole.detection import collect, predict


def records():
    def auth(seconds, body):
        return {"_source_path": "data/frontend/auth.log.1",
                "raw_text": f"Jan 12 09:31:{seconds:02} frontend {body}"}
    return {
        "switched": auth(10, "su[1244]: Successful su for river by apache"),
        "opened": auth(10, "su[1244]: pam_unix(su:session): session opened for user river by (uid=48)"),
        "rights": auth(15, "sudo: river : TTY=pts/5 ; PWD=/srv/http/app ; USER=root ; COMMAND=list"),
        "request": auth(17, "sudo: river : TTY=pts/5 ; PWD=/srv/http/app ; USER=root ; COMMAND=/bin/cat /etc/shadow"),
    }


def hits(data, review=False):
    rows = collect(data.items(), review)
    selected = predict([r for r in rows if not r.review_only] if review else rows)
    return set(selected["physical_id_set"])


class SparsePamShadow(unittest.TestCase):
    def test_rotated_unix_log_with_unknown_year_both_modes(self):
        data = records()
        for review in (False, True):
            self.assertEqual(hits(data, review), set(data))

    def test_pivot_requires_distinct_corroboration_for_both_actions(self):
        for missing in records():
            data = records()
            del data[missing]
            self.assertFalse(hits(data), missing)
        for key, before, after in (
            ("switched", "apache", "operator"), ("opened", "1244", "1245"),
            ("opened", "river", "other"), ("rights", "pts/5", "pts/2"),
            ("request", "/etc/shadow", "/etc/passwd"), ("request", "/srv/http/app", "/home/river"),
            ("request", "USER=root", "USER=other"), ("request", "09:31:17", "10:31:17"),
            ("request", "09:31:17", "09:10:17"), ("request", "Jan 12", "Jan 13"),
            ("request", " frontend ", " replica "),
        ):
            with self.subTest(key=key, after=after):
                data = records()
                data[key]["raw_text"] = data[key]["raw_text"].replace(before, after)
                self.assertFalse(hits(data))

    def test_boundaries_paths_and_duplicates(self):
        for change in ("close", "unexpected-source", "duplicate-open", "duplicate-command", "boot-change"):
            with self.subTest(change=change):
                data = records()
                request = data.pop("request")
                if change == "close":
                    data["closed"] = {**request, "raw_text":
                        "Jan 12 09:31:16 frontend su[1244]: pam_unix(su:session): session closed for user river"}
                elif change == "unexpected-source":
                    request["_source_path"] = "data/frontend/secure"
                elif change == "duplicate-open":
                    data = {"same": dict(data["opened"]), **data}
                elif change == "duplicate-command":
                    data["same"] = dict(request)
                else:
                    request["boot_id"] = "6" * 32
                data["request"] = request
                self.assertFalse(hits(data))
