import json
import unittest
from xml.etree import ElementTree as ET

from oxmole.detection import collect, predict


PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
GUID = "a04b62dc-9433-4307-a053-f75c32c11249"
SECOND = "b56b6827-57cf-4d68-af58-efd2108e127f"
THIRD = "66a8319f-a8ad-4277-a7ce-904dd6eef264"
LAUNCH = PS + " -NoProfile -WindowStyle Hidden -EncodedCommand " + "QQAA"*11
BASE = 1750000000000


def module(command, **bindings):
    kind = "Function" if command == "Invoke-ARPScan" else "Cmdlet"
    context = "\n".join(f"    {k} = {v}" for k, v in {
        "Host ID": GUID, "Runspace ID": SECOND, "Host Application": LAUNCH, "Command Name": command,
        "Command Type": kind, "Pipeline ID": "1", "Sequence Number": "3"}.items())
    payload = "\n".join([f'CommandInvocation({command}): "{command}"',
                         *(f'ParameterBinding({command}): name="{k}"; value="{v}"' for k, v in bindings.items())])
    return {"_source_path": "data/host/ecar.json", "hostname": "host.lab", "timestamp_ms": BASE,
            "pid": 53, "actorID": GUID, "objectID": THIRD, "object": "SHELL", "action": "COMMAND",
            "properties": {"image_path": PS, "context_info": context, "payload": payload}}


def subscription():
    return module("Set-WmiInstance", Namespace=r"root\subscription", Class="__FilterToConsumerBinding",
                  Arguments="System.Collections.Hashtable")


def process(action, name, cmd, elapsed, actor=GUID):
    return {"_source_path": "data/host/ecar.json", "hostname": "host.lab", "timestamp_ms": BASE + elapsed * 1000,
            "pid": 53, "actorID": actor, "objectID": SECOND, "object": "PROCESS", "action": action,
            "properties": {"image_path": name, "command_line": cmd}}


def xml_module(r, code="4103"):
    root = ET.Element("Event")
    system = ET.SubElement(root, "System")
    ET.SubElement(system, "Provider", Name="Microsoft-Windows-PowerShell")
    ET.SubElement(system, "EventID").text = code
    ET.SubElement(system, "TimeCreated", SystemTime="2025-06-15T15:06:40Z")
    ET.SubElement(system, "Channel").text = "Microsoft-Windows-PowerShell/Operational"
    ET.SubElement(system, "Computer").text = "host.lab"
    data = ET.SubElement(root, "EventData")
    ET.SubElement(data, "Data", Name="ContextInfo").text = r["properties"]["context_info"]
    ET.SubElement(data, "Data", Name="Payload").text = r["properties"]["payload"]
    return {"_source_path": "data/host/windows_event.xml", "raw_text": ET.tostring(root, encoding="unicode")}


def selected(records, review=False):
    rows = collect(records, review)
    return predict([r for r in rows if not r.review_only]), rows


def ordered(event, n):
    event["timestamp_ms"] += n*1000
    p = event["properties"]
    p["context_info"] = p["context_info"].replace("Number = 3", f"Number = {n}")
    return event


class PipelineInvocationEvidence(unittest.TestCase):
    def test_permanent_filter_and_consumer_only_qualify_with_a_unique_binding_sequence(self):
        def component(cls, n):
            return ordered(module("Set-WmiInstance", Class=cls, Namespace=r"root\subscription",
                                  Arguments="System.Collections.Hashtable"), n)
        components = [("filter", component("__EventFilter", 1)), ("consumer", component("CommandLineEventConsumer", 2))]
        joined = ordered(subscription(), 3)
        self.assertFalse(selected(components)[0]["physical_id_set"])
        for src in [components+[("binding", joined)], list(reversed(components+[("binding", joined)]))]:
            self.assertEqual(set(selected(src)[0]["ta_physical_ids"]["TA0003"]), {"filter", "consumer", "binding"})
        duplicate = components+[("second-filter", component("__EventFilter", 0)), ("binding", joined)]
        self.assertEqual(selected(duplicate)[0]["physical_id_set"], ["binding"])
        out_of_run = component("CommandLineEventConsumer", 2)
        out_of_run["properties"]["context_info"] = out_of_run["properties"]["context_info"].replace(SECOND, THIRD)
        self.assertEqual(selected([components[0], ("other", out_of_run), ("binding", joined)])[0]["physical_id_set"],
                         ["binding"])

    def test_module_handler_writes_require_same_runspace_followed_by_the_actual_launch_request(self):
        path = r"HKCU:\Software\Classes\ms-settings\Shell\Open\command"
        before = ordered(module("New-ItemProperty", Path=path, Name="DelegateExecute", Value=""), 1)
        set_command = ordered(module("Set-ItemProperty", Path=path, Name="(default)", Value=PS+' -Command "Get-Date"'), 2)
        launch = ordered(module("Start-Process", FilePath=r"C:\Windows\System32\fodhelper.exe", WindowStyle="Hidden"), 3)
        for r in (before, set_command, launch):
            r["properties"]["context_info"] = r["properties"]["context_info"].replace("-WindowStyle", "-Win")
        originals = [("create", before), ("replace", set_command), ("launch", launch)]
        self.assertEqual(set(selected(originals)[0]["ta_physical_ids"]["TA0004"]), {"create", "replace", "launch"})
        for changed in (originals[1:], originals[:2], [originals[0], originals[2]],
                        originals[:2]+[("late", launch | {"timestamp_ms": BASE+120000})],
                        originals[:2]+[("other", launch | {"hostname": "other.lab"})]):
            self.assertFalse(selected(changed)[0]["physical_id_set"])
        for test, old, new in ((before, 'DelegateExecute', 'DisplayName'),
                               (set_command, PS+' -Command "Get-Date"', r'C:\Program Files\Vendor\Settings.exe'),
                               (launch, "WindowStyle", "OtherParameter")):
            altered = json.loads(json.dumps(test))
            altered["properties"]["payload"] = altered["properties"]["payload"].replace(old, new)
            self.assertFalse(selected([(i, altered if r is test else r) for i,r in originals])[0]["physical_id_set"])
        preview = ordered(module("Set-ItemProperty", Path=path, Name="(default)", Value=PS+" -Command Get-Date",
                                 WhatIf="True"), 2)
        self.assertFalse(selected([originals[0], ("simulated", preview), originals[2]])[0]["physical_id_set"])

    def test_native_and_xml_exact_invocation(self):
        for row in (subscription(), xml_module(subscription())):
            for review in (True, False):
                result, _ = selected([("action", row)], review)
                self.assertEqual(result["ta_physical_ids"], {"TA0003": ["action"]})
        self.assertFalse(selected([("xml", xml_module(subscription(), code="4104"))])[0]["physical_id_set"])

    def test_copied_payloads_and_flags_are_not_an_executed_module(self):
        for damage in ("definition", "different-command", "unclosed-output", "binding-conflict", "parameters-only",
                       "different-type", "file-argument", "visible-host", "other-action"):
            r = subscription()
            p = r["properties"]
            if damage == "definition":
                p["payload"] = "function example {\n" + p["payload"] + "\n}"
            elif damage == "different-command":
                p["context_info"] = p["context_info"].replace("Name = Set-WmiInstance", "Name = Write-Output")
            elif damage == "unclosed-output":
                p["payload"] = p["payload"].replace("ParameterBinding", 'ParameterBinding(Set-WmiInstance): name="InputObject"; value="example\nParameterBinding', 1)
            elif damage == "binding-conflict":
                p["payload"] += '\nParameterBinding(Set-WmiInstance): name="Class"; value="Ordinary"'
            elif damage == "parameters-only":
                p["payload"] = p["payload"].split("\n", 1)[1]
            elif damage == "different-type":
                p["context_info"] = p["context_info"].replace("Cmdlet", "Alias")
            elif damage == "file-argument":
                p["context_info"] = p["context_info"].replace(PS+" ", PS+" -File inventory.ps1 ")
            elif damage == "visible-host":
                p["context_info"] = p["context_info"].replace("Hidden", "Normal")
            else:
                r["action"] = "INFO"
            with self.subTest(damage=damage):
                self.assertFalse(selected([("text", r)])[0]["physical_id_set"])

    def test_duplicate_capture_cannot_add_support_or_two_ids(self):
        a = subscription()
        b = json.loads(json.dumps(a))
        self.assertEqual(selected([("z", a), ("a", b)])[0]["physical_id_set"], ["a"])
        b["timestamp_ms"] += 1100
        self.assertFalse(selected([("z", a), ("a", b)])[0]["physical_id_set"])

    def test_ordinary_office_inventory_requires_separate_sensitive_process_access(self):
        a = module("Get-WmiObject", Class="Win32_Process")
        b = module("Get-WmiObject", Class="Win32_NetworkAdapterConfiguration")
        b["properties"]["context_info"] = b["properties"]["context_info"].replace("Number = 3", "Number = 4")
        b["timestamp_ms"] += 5000
        source = [("first", a), ("next", b)]
        self.assertFalse(selected(source)[0]["physical_id_set"])
        shadow = process("OPEN", PS, r"C:\Windows\System32\lsass.exe", 10)
        self.assertEqual(set(selected(source + [("request", shadow)])[0]["physical_id_set"]), {"first", "next"})
        for change in ({"actorID": THIRD}, {"hostname": "other.lab"}, {"timestamp_ms": BASE + 1500*1000}):
            self.assertFalse(selected(source+[("other", shadow | change)])[0]["physical_id_set"])

    def test_network_probe_attempt_requires_independent_same_actor_activity(self):
        a = module("Invoke-ARPScan")
        a["properties"]["payload"] += '\nTerminatingError(Invoke-ARPScan): "invalid argument"'
        path = r"C:\Windows\System32\ping.exe"
        p = process("CREATE", path, f'"{path}" -n 1 -w 95 192.0.2.1', 120)
        self.assertEqual(selected([("shell", a), ("echo", p)])[0]["ta_physical_ids"], {"TA0007": ["shell"]})
        self.assertFalse(selected([("shell", a), ("echo", p | {"actorID": THIRD})])[0]["physical_id_set"])
        rows = selected([("shell", a)], True)[1]
        self.assertTrue(rows[0].review_only)
        self.assertNotIn("success", rows[0].review_activity[1].casefold())
