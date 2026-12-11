import unittest

from oxmole.detection import collect, predict


PATH = r"\Device\HarddiskVolume5\Windows\System32\plink.exe"
ACTOR = "5a889c77-44c7-42c3-b373-9f798ab87f70"
FILE = "9790d4a3-0e3d-4996-86f4-0eb57046abd0"
CHILD = "d8dc42b0-fd65-4c22-88fb-5c4f0378ef98"
OTHER = "3ad20296-70e9-4ec9-b2c2-1ba7152c0946"


def records():
    meta = {"hostname": "ws.corp.test", "actorID": ACTOR, "_source_path": "data/ws/ecar.json"}
    return {
        "write": {**meta, "object": "FILE", "action": "WRITE", "objectID": FILE, "timestamp_ms": 1750000000000,
                  "properties": {"file_path": PATH, "image_path": "powershell.exe"}},
        "process": {**meta, "object": "PROCESS", "action": "CREATE", "objectID": CHILD, "timestamp_ms": 1750000010000,
                    "properties": {"image_path": PATH, "parent_image_path": "powershell.exe",
                                   "command_line": r'"C:\Windows\system32\plink.exe" 192.0.2.9 -R 9991:localhost:80'}},
    }


def retained(data):
    rows = collect(data.items(), True)
    return predict(rows), {r.ident: r for r in rows}


class ObservedForward(unittest.TestCase):
    def test_write_and_actual_child_have_same_native_image_and_actor(self):
        result, rows = retained(records())
        self.assertEqual(set(result["physical_id_set"]), {"write", "process"})
        self.assertEqual(result["ta_physical_ids"], {"TA0011": ["process"]})
        self.assertIn("requested", rows["process"].review_activity[1])

    def test_different_actor_versions_options_and_hosts(self):
        for case in ("other-actor", "other-parent", "other-device", "other-host", "rename", "local-forward",
                     "move-between-native-paths", "equal-time", "stale", "wrong-case", "same-time-writers", "wrong-dos-dir"):
            with self.subTest(case=case):
                data = records()
                launch, write = data["process"], data["write"]
                props = launch["properties"]
                if case == "other-actor":
                    launch["actorID"] = OTHER
                elif case == "other-parent":
                    props["parent_image_path"] = "explorer.exe"
                elif case == "other-device":
                    props["image_path"] = PATH.replace("Volume5", "Volume3")
                elif case == "other-host":
                    launch["hostname"] = "ws.other.test"
                elif case == "rename":
                    data["mutation"] = {**write, "action": "RENAME", "timestamp_ms": write["timestamp_ms"] + 1}
                elif case == "move-between-native-paths":
                    data["move"] = {**write, "action": "RENAME", "timestamp_ms": write["timestamp_ms"] + 1,
                                    "properties": {**write["properties"], "new_path": PATH.replace("System32", "SysWOW64")}}
                elif case == "same-time-writers":
                    data["conflict"] = {**write, "actorID": OTHER}
                elif case == "stale":
                    launch["timestamp_ms"] += 7200000
                elif case == "equal-time":
                    launch["timestamp_ms"] = write["timestamp_ms"]
                elif case == "wrong-dos-dir":
                    props["command_line"] = props["command_line"].replace("system32", "syswow64")
                else:
                    props["command_line"] = props["command_line"].replace("-R", "-L" if case == "local-forward" else "-r")
                self.assertFalse(retained(data)[0]["physical_id_set"])
