"""Windows log signals for defensive ATT&CK evidence selection."""

from __future__ import annotations

import ipaddress
import base64
import ntpath
import re
import shlex
from typing import TYPE_CHECKING

from .windows_evidence_context import task_payload_risky
from .event import original_windows_command

if TYPE_CHECKING:
    from .event import Event


Signal = tuple[str, int, str]

EXECUTION = "TA0002"
PERSISTENCE = "TA0003"
PRIVILEGE = "TA0004"
EVASION = "TA0005"
DEFENSE_IMPAIRMENT = "TA0112"
CREDENTIALS = "TA0006"
DISCOVERY = "TA0007"
LATERAL = "TA0008"
COLLECTION = "TA0009"
EXFILTRATION = "TA0010"
COMMAND_CONTROL = "TA0011"
IMPACT = "TA0040"

SHELLS = {"cmd", "powershell", "pwsh", "cscript", "wscript", "mshta"}
SHELL_OR_TOOLS = SHELLS | {"regsvr32", "rundll32", "certutil", "curl", "bitsadmin"}
POWERSHELL = {"powershell", "pwsh"}
WEB_WORKERS = {"w3wp", "httpd", "nginx", "php-cgi", "tomcat"}
REMOTE_PARENTS = {"wsmprovhost", "wmiprvse", "psexesvc", "paexec"}
REMOTE_TOOLS = {"psexec", "psexec64", "psexesvc", "paexec", "remcom", "remcomsvc"}
BROWSER_OR_MAIL = {"winword", "excel", "powerpnt", "outlook", "thunderbird", "acrord32"}
LOLBINS = {"regsvr32", "rundll32", "mshta", "msiexec", "installutil", "regasm", "regsvcs"}
USER_PATH = re.compile(
    r"(?:[\\/]users[\\/](?!default[\\/])|[\\/]temp[\\/]|[\\/]downloads[\\/]"
    r"|[\\/]appdata[\\/]|%temp%|%appdata%|%public%|%userprofile%)"
)
REMOTE_URL = re.compile(r"\bhttps?://")
ENCODED_PS = re.compile(r"(?:^|\s)[-/](?:e|ec|enc|encodedcommand)\s+[\"']?[a-z0-9+/=]{12,}")
USER_OS_DIRECTORY = re.compile(r"(?:\\registry\\user\\s-1-5-\d+(?:-\d+)+|hkcu|hkey_current_user)"
                               r"\\environment\\(?:windir|systemroot)$")
POWERSHELL_EXE = re.compile(r'^"?(?:[a-z]:\\windows\\(?:system32|syswow64)\\windowspowershell\\v1\.0\\)?'
                            r'(?:powershell|pwsh)\.exe"?\s')
DYNAMIC_PS = re.compile(r"\b(?:invoke-expression|iex|frombase64string|downloadstring|downloadfile)\b")
HIDDEN_PS = re.compile(r"(?:^|\s)-(?:windowstyle|w)\s+['\"]?hidden\b")
BYPASS_PS = re.compile(r"(?:^|\s)-(?:executionpolicy|exec|ep)\s+['\"]?bypass\b")
RTLO_FILENAME = re.compile(r"(?:\u202e|\u00e2\u20ac\u00ae|%e2%80%ae)[^\\/]*\.(?:exe|scr|com)$")
READ_ONLY_ACCOUNT_LOOKUP = re.compile(
    r'^"?(?:[^"]*\\)?net1?(?:\.exe)?"?\s+(?:accounts|user(?:\s+[^\s/"&|;]+)?)\s*$'
)
DISCOVERY_ACTION = re.compile(
    r"\b(?:whoami(?:\.exe)?|systeminfo(?:\.exe)?|nltest(?:\.exe)?|dsquery(?:\.exe)?|"
    r"(?:net1?|net1?\.exe)\s+(?:group|localgroup|user|share|view)|"
    r"get-ad(?:user|computer|group|domain|forest)|get-(?:localuser|localgroup))\b"
)
DEFENDER_DOWN = re.compile(r"\bset-mppreference\b.*\bdisablerealtimemonitoring\b\s+(?:\$?true|1)\b")
FILE_EXT = re.compile(r"\.(?:exe|dll|ps1|vbs|js|hta|bat|cmd|scr|lnk)(?:[\"'\s<]|$)")
SCRIPT_EXT = re.compile(r"\.(?:exe|dll|ps1|vbs|js|hta|bat|cmd|aspx|php|jsp)(?:[\"'\s<]|$)")
ARCHIVE_EXT = re.compile(r"\.(?:zip|7z|rar|tar|gz)(?:[\"'\s<]|$)")
LSASS_ARTIFACT = re.compile(r"(?:^|[\\/\s])lsass[^\\/\s]{0,32}\.(?:dmp|mdmp|dump)(?:[\"'\s]|$)")
SENSITIVE_REGISTRY = re.compile(r"\b(?:hklm|hkey_local_machine)[\\/](?:sam|security|system)\b")
AUTORUN_TARGET = re.compile(
    r"[\\/]currentversion[\\/](?:run(?:once)?|policies[\\/]explorer[\\/]run)(?:[\\/]|$)"
)
AUTORUN_KEY = re.compile(
    r"(?:\\\\[a-z0-9.-]+\\)?(?:hkcu|hkey_current_user|hklm|hkey_local_machine|"
    r"(?:hku|hkey_users)\\s-1-[\d-]+)\\software\\(?:wow6432node\\)?microsoft\\windows"
    r"\\currentversion\\(?:run(?:once)?|policies\\explorer\\run)"
)
AUTORUN_STAGING = re.compile(
    r"^(?:[a-z]:[\\/](?:windows[\\/]temp|temp|users[\\/]public|"
    r"users[\\/][^\\/]+[\\/](?:downloads|appdata[\\/]local[\\/]temp))|"
    r"%(?:temp|tmp|public)%|%localappdata%[\\/]temp|%userprofile%[\\/]downloads)[\\/]"
)
STARTUP_TARGET = "\\start menu\\programs\\startup\\"
SCRIPT_DOWNLOAD = {"curl", "wget", "certutil", "bitsadmin"}
CRED_TOOL = re.compile(r"(?:^|[^a-z0-9_])(?:mimikatz|nanodump|pypykatz|lazagne|dumpert)(?:[^a-z0-9_]|$)")
TUNNEL_TOOL = {"chisel", "ligolo", "frpc"}
ARCHIVE_TOOLS = {"7z", "7za", "rar", "winrar", "tar"}
APPDATA = re.compile(r"\\appdata\\(?:roaming|local)\\")
SERVICE_REGISTRY = re.compile(r"[\\/](?:currentcontrolset|controlset\d+)[\\/]services[\\/].+[\\/]imagepath$")
WINDOWS_DIR = re.compile(r"(?:[a-z]:|%systemdrive%)\\windows\\")
SYSTEM_DLL_DIRS = ("\\system32\\", "\\syswow64\\", "\\winsxs\\", "\\servicing\\")
CORE_DLLS = {
    "combase.dll", "cryptbase.dll", "cryptsp.dll", "dbghelp.dll", "dnsapi.dll",
    "dwmapi.dll", "kernel32.dll", "kernelbase.dll", "netapi32.dll", "ntdll.dll",
    "ole32.dll", "oleaut32.dll", "profapi.dll", "rpcrt4.dll", "secur32.dll",
    "shell32.dll", "shlwapi.dll", "user32.dll", "uxtheme.dll", "version.dll",
    "windowscodecs.dll", "winhttp.dll", "wininet.dll", "winmm.dll", "ws2_32.dll",
}
SYSTEM_PAYLOAD = re.compile(r"\.(?:dll|exe|pri|ps1|vbs|sys)(?:[\"'\s<]|$)")
SHELL_COPY = re.compile(r"\b(?:copy|xcopy|robocopy|move|expand|copy-item)\s")
SHELL_SCRIPT_WRITE = re.compile(r"\b(?:echo|set-content|out-file|add-content)\b")
WINDOWS_ADMIN_PARENTS = {"svchost", "services", "taskeng", "taskhostw", "wmiprvse"}
WINDOWS_EXECUTABLES = (SHELL_OR_TOOLS - {"curl"}) | REMOTE_TOOLS
WINDOWS_PARENTS = REMOTE_PARENTS | BROWSER_OR_MAIL | (WEB_WORKERS - {"nginx", "httpd"})
WMI_EXECUTABLE_CONSUMER = re.compile(r"\b(?:commandlineeventconsumer|activescripteventconsumer)\b")
WMI_INTERPRETER = re.compile(
    r"\b(?:cmd|powershell|pwsh|wscript|cscript|mshta)(?:\.exe)?(?=\s|[\"']|$)"
)
PS_TEXT_TOKEN = re.compile(
    r"""(?P<quoted>'(?:''|[^'])*'|"(?:`.|[^"`])*")|<\#[\s\S]*?\#>|\#[^\r\n]*"""
)
AUDIT_REMOVAL = re.compile(r"(?:%%8448|%%8450|\b(?:success|failure) removed\b)")
CRITICAL_AUDIT_SUBCATEGORY = {
    # Logon, process creation, audit policy change, and credential validation.
    f"0cce{suffix}-69ae-11d9-bed3-505054503030"
    for suffix in ("9215", "922b", "922f", "923f")
}
ADMIN_SHARE_STAGING = ("temp\\", "windows\\temp\\", "users\\public\\",
                       "programdata\\")


def _field(event: Event, *keys: str) -> str:
    for key in keys:
        value = event.fields.get(key)
        if value and value not in {"-", "null", "none", "(null)"}:
            return value
    return ""


def _binary(value: str) -> str:
    base = value.strip(' "\'').replace("/", "\\").rsplit("\\", 1)[-1]
    return base.removesuffix(".exe").removesuffix(".com")


WINRM_ENCODED = re.compile(
    r'^"?(?:[a-z]:\\windows\\(?:system32|syswow64)\\windowspowershell\\v1\.0\\)?powershell(?:\.exe)?"?'
    r'(?:\s+-(?:noninteractive|noni|noprofile|nop|sta|nologo))*'
    r'\s+-(?:enc|encodedcommand)\s+([a-z0-9+/]{16,8192}={0,2})$', re.I)
CONSOLE_ENCODING = re.compile(r'^\s*\[console\]::inputencoding\s*=\s*new-object\s+text\.utf8encoding'
                              r'\s+\$false\s*;\s*', re.I)
PREFERENCE = re.compile(r'set-mppreference\s+-([a-z]+)\s+(\$?[a-z0-9]+)', re.I)


def winrm_control_change(event, record):
    """Read a complete straight-line policy request from recorded bytes, without evaluating PowerShell."""
    if (event.source != "windows" or event.event_id != "1" or not event.parent.endswith("\\wsmprovhost.exe")
            or not event.image.endswith("\\powershell.exe") or "-enc" not in event.command
            or event.fields.get("provider") != "microsoft-windows-sysmon"
            or event.fields.get("channel") != "microsoft-windows-sysmon/operational"):
        return False
    command = original_windows_command(record)
    encoded = WINRM_ENCODED.fullmatch(command.strip())
    if not encoded or command.strip().casefold() != event.command:
        return False
    try:
        script = base64.b64decode(encoded[1], validate=True).decode("utf-16le")
    except (ValueError, UnicodeError):
        return False
    lines = CONSOLE_ENCODING.sub("", script, count=1).splitlines()
    lowered = False
    for line in (v.strip() for v in lines):
        if not line or line.startswith("#"):
            continue
        setting = PREFERENCE.fullmatch(line)
        if not setting:
            return False
        if setting[1].casefold() == "disablerealtimemonitoring":
            lowered = setting[2].casefold() in {"$true", "1"}
    return lowered


NATIVE_POWERSHELL = re.compile(r"[a-z]:\\windows\\(?:system32|syswow64)\\windowspowershell\\v1\.0\\powershell\.exe")
POLICY_PROBE = re.compile(r"[a-z]:\\(?:windows\\temp|users\\[^\\]+\\appdata\\local\\temp)"
                          r"\\__psscriptpolicytest_[a-z0-9]{8}\.[a-z0-9]{3}\.psm?1")
RUNTIME_DLL = re.compile(r"[a-z]:\\(?:windows\\(?:system32|syswow64|microsoft\.net\\framework(?:64)?\\v[\d.]+)"
                         r"|programdata\\microsoft\\windows defender\\platform\\[\d.-]+)\\.+\.dll")


def native_powershell_runtime(event):
    """Recognize interpreter initialization records that cannot inherit the caller's attack tactic."""
    if (event.event_id not in {"7", "11", "23", "26"} or not NATIVE_POWERSHELL.fullmatch(event.image)
            or event.fields.get("provider") != "microsoft-windows-sysmon"
            or event.fields.get("channel") != "microsoft-windows-sysmon/operational"):
        return False
    if event.event_id == "7":
        f = event.fields
        return bool(f.get("signed") == "true" and f.get("signaturestatus") == "valid" and
                    f.get("signature") in {"microsoft corporation", "microsoft windows", "microsoft windows publisher"} and
                    RUNTIME_DLL.fullmatch(ntpath.normpath(f.get("imageloaded", ""))))
    return bool(POLICY_PROBE.fullmatch(ntpath.normpath(event.target)))


def _executable_in_command(command: str) -> str:
    if command.startswith('"'):
        return _binary(command[1:].split('"', 1)[0])
    return _binary(command.split(maxsplit=1)[0]) if command else ""


def _numeric(value: str) -> int:
    try:
        return int(value, 16 if value.startswith("0x") else 10)
    except ValueError:
        return 0


def _remote_address(value: str) -> bool:
    if not value:
        return False
    try:
        address = ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return not (address.is_loopback or address.is_unspecified or address.is_link_local or address.is_multicast)


def _payload_path(value: str) -> bool:
    return bool(USER_PATH.search(value) or REMOTE_URL.search(value) or value.lstrip(' "\'').startswith("\\\\"))


def autorun_operands(command: str) -> tuple[str, str, str] | None:
    """Read the registry key and data operands from an observed reg.exe invocation."""
    try:
        tokens = shlex.split(command, posix=False)
    except ValueError:
        return None
    if (len(tokens) < 5 or _binary(tokens[0]) != "reg" or tokens[1] != "add" or
            not AUTORUN_KEY.fullmatch(tokens[2].strip('"').rstrip("\\"))):
        return None
    values = {}
    args = iter(tokens[3:])
    for token in args:
        if token in {"/f", "/reg:32", "/reg:64", "/ve"}:
            continue
        if token not in {"/v", "/t", "/d"} or token in values:
            return None
        value = next(args, "").strip('"')
        if not value or value.startswith("/"):
            return None
        values[token] = value
    if values.get("/t", "reg_sz") in {"reg_sz", "reg_expand_sz"} and "/d" in values:
        return tokens[2].strip('"').rstrip("\\"), values.get("/v", ""), values["/d"]
    return None


def _process_signals(command: str, image_path: str, parent_path: str) -> list[Signal]:
    signals: list[Signal] = []
    if not command and not image_path:
        return signals

    command_image = _executable_in_command(command)
    tool = _binary(image_path) or command_image
    parent = _binary(parent_path)
    interprets = tool in POWERSHELL or "powershell" in command or "pwsh " in command
    encoded = interprets and ENCODED_PS.search(command)
    dynamic = interprets and DYNAMIC_PS.search(command)
    url = REMOTE_URL.search(command)

    if tool in {"net", "net1"} and READ_ONLY_ACCOUNT_LOOKUP.fullmatch(command.strip()):
        signals.append(("", 0, "read-only-local-account-query"))
    if RTLO_FILENAME.search(image_path):
        signals.append((EVASION, 93, "executed-image-with-disguised-extension"))
    if CRED_TOOL.search(f"{tool} {command}") or "sekurlsa::" in command or "lsadump::" in command:
        signals.append((CREDENTIALS, 96, "credential-dumping-tool"))
    elif LSASS_ARTIFACT.search(command) and tool in {"rundll32", "procdump", "procdump64", "cmd", "powershell"}:
        signals.append((CREDENTIALS, 94, "lsass-dump-command"))
    elif SENSITIVE_REGISTRY.search(command) and re.search(r"\b(?:save|export)\b", command):
        signals.append((CREDENTIALS, 82, "sensitive-hive-export"))
    elif tool in {"ntdsutil", "esentutl"} and ("ntds.dit" in command or "create full" in command):
        signals.append((CREDENTIALS, 88, "directory-database-copy"))

    if parent in WEB_WORKERS and tool in SHELL_OR_TOOLS:
        signals.append((EXECUTION, 90, "web-worker-launches-interpreter"))
    elif parent in BROWSER_OR_MAIL and tool in SHELL_OR_TOOLS:
        signals.append((EXECUTION, 87, "document-app-launches-interpreter"))
    elif encoded:
        signals.append((EXECUTION, 88 if dynamic and url else 62, "encoded-interpreter-payload"))
    elif dynamic and url:
        signals.append((EXECUTION, 88, "interpreter-remote-payload"))
    elif dynamic:
        signals.append((EXECUTION, 69, "dynamic-interpreter-expression"))
    elif tool in {"cscript", "wscript", "mshta"} and _payload_path(command):
        signals.append((EXECUTION, 79, "interpreter-untrusted-script-location"))
    elif tool in SHELLS and USER_PATH.search(command) and FILE_EXT.search(command):
        signals.append((EXECUTION, 60, "interpreter-user-directory-script"))
    if tool in SHELLS and USER_PATH.search(parent_path):
        score = 80 if "\\downloads\\" in parent_path else 68
        signals.append((EXECUTION, score, "user-directory-application-launches-shell"))
    if tool in SHELLS and parent in WINDOWS_ADMIN_PARENTS and SHELL_COPY.search(command):
        if WINDOWS_DIR.search(command) and SYSTEM_PAYLOAD.search(command):
            signals.append((EVASION, 86, "service-shell-copies-protected-payload"))
            signals.append((EXECUTION, 75, "service-shell-copies-protected-payload"))
    if tool in SHELLS and SHELL_SCRIPT_WRITE.search(command) and FILE_EXT.search(command) and USER_PATH.search(command):
        signals.append((EXECUTION, 79, "shell-writes-script-in-user-directory"))

    if tool in LOLBINS and (url or USER_PATH.search(command)):
        signals.append((EVASION, 84 if url else 69, "signed-binary-untrusted-payload"))
    if DEFENDER_DOWN.search(command):
        signals.append((DEFENSE_IMPAIRMENT, 94, "endpoint-protection-disabled"))
    if tool == "wevtutil" and re.search(r"\b(?:cl|clear-log)\s+(?:security|system|microsoft-windows-)", command):
        signals.append((DEFENSE_IMPAIRMENT, 93, "audit-log-clear-command"))

    if parent in REMOTE_PARENTS and tool in SHELL_OR_TOOLS:
        score = 84 if parent in {"psexesvc", "paexec"} else 73
        if parent == "wsmprovhost" and tool in POWERSHELL and not any(q >= 73 for _, q, _ in signals):
            # WinRM hosts also start PowerShell for ordinary remote management.
            # Forward the candidate for review; require a separate action before
            # this process can assign attack evidence to its neighbors.
            signals.append(("", 64, "winrm-powershell-session"))
        else:
            signals.append((LATERAL, score, "remote-provider-launches-interpreter"))
    elif tool in REMOTE_TOOLS and ("\\\\" in command or parent == "services"):
        signals.append((LATERAL, 88, "remote-execution-tool-context"))
    elif re.search(r"\b(?:enter-pssession|invoke-command|new-pssession)\b", command) and "computername" in command:
        signals.append((LATERAL, 73 if dynamic or url or parent in REMOTE_PARENTS else 61, "remote-powershell"))
    elif tool == "wmic" and "/node:" in command and re.search(r"\bprocess\s+call\s+create\b", command):
        signals.append((LATERAL, 85, "remote-wmi-process-creation"))

    if tool == "schtasks" and "/create" in command and _payload_path(command):
        signals.append((PERSISTENCE, 84, "task-registered-with-untrusted-payload"))
    if tool == "reg" and (operands := autorun_operands(command)):
        data = operands[2]
        staged = AUTORUN_STAGING.match(data) or data.startswith(("\\\\", "https://", "http://"))
        signals.append((PERSISTENCE, 84 if staged else 69, "autorun-registered-by-command"))
    if tool == "sc" and re.search(r"\bcreate\b", command) and _payload_path(command):
        signals.append((PERSISTENCE, 84, "service-registered-with-untrusted-payload"))

    if tool in TUNNEL_TOOL:
        signals.append((COMMAND_CONTROL, 86, "tunneling-binary"))
    elif (dynamic and url) or (tool in SCRIPT_DOWNLOAD and url and USER_PATH.search(command)):
        signals.append((COMMAND_CONTROL, 71, "scripted-payload-transfer"))
    matches = list(DISCOVERY_ACTION.finditer(command))
    if matches:
        signals.append((DISCOVERY, 75 if len(matches) > 1 else 56, "host-or-directory-enumeration"))
    if tool in ARCHIVE_TOOLS or "compress-archive" in command:
        if ARCHIVE_EXT.search(command) and USER_PATH.search(command):
            signals.append((COLLECTION, 63, "archive-staging-in-user-directory"))
    if tool == "rclone" and re.search(r"\b(?:copy|move|sync)\b", command):
        signals.append((EXFILTRATION, 67, "command-line-cloud-transfer"))
    if tool in {"vssadmin", "wmic", "wbadmin"} and "delete" in command and any(
        word in command for word in ("shadow", "backup", "catalog")
    ):
        signals.append((IMPACT, 86, "recovery-material-removed"))
    return signals


def _sysmon_signals(event: Event, image_path: str, parent_path: str) -> list[Signal]:
    kind = event.event_id
    if kind == "1":
        signals = _process_signals(event.command, image_path, parent_path)
        if (
            _field(event, "integritylevel") in {"high", "system"}
            and HIDDEN_PS.search(event.command) and BYPASS_PS.search(event.command)
            and any(reason == "dynamic-interpreter-expression" for _, _, reason in signals)
        ):
            signals.append((EXECUTION, 83, "elevated-hidden-dynamic-interpreter"))
        return signals
    if kind == "7":
        return _module_signals(
            image_path,
            _field(event, "imageloaded", "image_loaded"),
            _field(event, "signaturestatus", "signature_status"),
        )
    if kind == "6":
        driver = _field(event, "imageloaded", "image_loaded")
        signed = _field(event, "signed")
        if signed == "false" and driver.endswith(".sys") and USER_PATH.search(driver):
            return [(PRIVILEGE, 83, "unsigned-driver-loaded-from-user-directory")]
    if kind == "10" and _binary(_field(event, "targetimage")) == "lsass":
        source = _field(event, "sourceimage")
        mask = _numeric(_field(event, "grantedaccess"))
        if mask & 0x10 and USER_PATH.search(source):
            return [(CREDENTIALS, 88, "user-directory-process-reads-lsass")]
        if mask & 0x10 and CRED_TOOL.search(source):
            return [(CREDENTIALS, 94, "credential-tool-reads-lsass")]
    if kind == "8" and USER_PATH.search(_field(event, "sourceimage")):
        return [(EVASION, 83, "remote-thread-from-user-directory")]
    if kind == "25":
        return [(EVASION, 90, "sysmon-process-tampering")]
    if kind in {"11", "23", "26"}:
        target = _field(event, "targetfilename", "target_file_name", "target_path")
        return _file_signals(target, _binary(image_path), created=kind == "11")
    if kind in {"12", "13", "14"}:
        key = _field(event, "targetobject", "target_object")
        details = _field(event, "details")
        return _registry_signals(key, details, deleted="delete" in _field(event, "eventtype"))
    if kind in {"19", "20", "21"}:
        if _field(event, "operation") in {"deleted", "delete"}:
            return []
        destination = _field(event, "destination", "consumer", "name")
        if _payload_path(destination) or WMI_INTERPRETER.search(destination):
            return [(PERSISTENCE, 84, "wmi-subscription-launches-payload")]
    if kind == "3":
        return _connection_signals(_binary(image_path), _field(event, "destinationip", "destination_ip"))
    return []


def _security_signals(event: Event, image_path: str, parent_path: str) -> list[Signal]:
    kind = event.event_id
    provider, channel = _field(event, "provider"), _field(event, "channel")
    if kind == "1102":
        if provider == "microsoft-windows-eventlog" and channel == "security":
            return [(DEFENSE_IMPAIRMENT, 94, "security-audit-log-cleared")]
        return []
    if kind == "7045":
        if provider and provider not in {"service control manager", "system"} or channel and channel != "system":
            return []
    elif (provider and provider not in {"microsoft-windows-security-auditing", "security"}
          or channel and channel != "security"):
        return []
    if kind == "4688":
        return _process_signals(event.command, image_path, parent_path)
    if kind == "4719":
        change = _field(event, "auditpolicychanges", "audit_policy_changes")
        subcategory = _field(event, "subcategoryguid", "subcategory_guid").strip("{}")
        if subcategory in CRITICAL_AUDIT_SUBCATEGORY and AUDIT_REMOVAL.search(change):
            sid = _field(event, "subjectusersid", "subject_user_sid")
            score = 78 if sid and sid != "s-1-5-18" else 67
            return [(DEFENSE_IMPAIRMENT, score, "critical-audit-policy-removed")]
    if kind in {"4698", "4702"}:
        if task_payload_risky(event):
            return [(PERSISTENCE, 87, "task-payload-at-untrusted-location")]
    if kind in {"4697", "7045"}:
        service = _field(event, "servicename", "service_name")
        payload = _field(event, "servicefilename", "imagepath", "service_file_name")
        if _binary(service) in REMOTE_TOOLS or _executable_in_command(payload) in REMOTE_TOOLS:
            return [(LATERAL, 91, "remote-execution-service-installed")]
        if _payload_path(payload):
            return [(PERSISTENCE, 86, "service-payload-at-untrusted-location")]
        if any(binary in payload for binary in ("cmd.exe", "powershell", "mshta")):
            return [(PERSISTENCE, 78, "service-launches-interpreter")]
    if kind == "5145":
        return _admin_share_signals(event)
    if kind in {"4728", "4732", "4756"}:
        group = _field(event, "targetsid", "targetusersid")
        if group == "s-1-5-32-544" or group.endswith(("-512", "-518", "-519")):
            return [(PRIVILEGE, 70, "privileged-group-member-added")]
    if kind in {"4624", "4648"} and _remote_address(_field(event, "ipaddress")):
        logon_type = _field(event, "logontype", "logon_type")
        user = _field(event, "targetusername", "target_user_name")
        if user and not user.endswith("$") and (logon_type == "10" or kind == "4648"):
            return [(LATERAL, 54, "remote-interactive-or-explicit-logon")]
    return []


def _admin_share_signals(event: Event) -> list[Signal]:
    share = _field(event, "sharename", "share_name").replace("/", "\\").rsplit("\\", 1)[-1]
    path = _field(event, "relativetargetname", "relative_target_name").replace("/", "\\").lstrip("\\")
    mask = _numeric(_field(event, "accessmask", "access_mask"))
    # Event 5145 records an access check. A failed check cannot establish a write.
    outcome = _field(event, "outcome", "keywords")
    keywords = _numeric(_field(event, "keywords"))
    if keywords & 0x0010000000000000 or outcome in {"audit failure", "failure", "failed", "denied"}:
        return []
    if share not in {"admin$", "c$"} or not FILE_EXT.search(path) or not mask & 0x6:
        return []
    granted = bool(keywords & 0x0020000000000000) or outcome in {
        "audit success", "success", "succeeded", "allowed", "granted",
    }
    if granted and _binary(path) in REMOTE_TOOLS:
        return [(LATERAL, 89, "remote-service-binary-admin-share-access")]
    if granted and path.startswith(ADMIN_SHARE_STAGING) and _remote_address(event.src_ip):
        return [(LATERAL, 76, "remote-admin-share-executable-staging")]
    return [(LATERAL, 64, "admin-share-executable-write-access")]


def _operational_signals(event: Event, provider: str) -> list[Signal]:
    if event.event_id == "4104" and "powershell" in provider:
        script = _field(event, "scriptblocktext", "script_block_text")
        if not script:
            return []
        script = PS_TEXT_TOKEN.sub(lambda match: match["quoted"] or " ", script)
        return _process_signals(script, "powershell.exe", "")
    if event.event_id == "5861" and "wmi-activity" in provider:
        consumer = _field(event, "consumer", "possiblecause", "potentialcause")
        if WMI_EXECUTABLE_CONSUMER.search(consumer):
            payload = _field(event, "commandlinetemplate", "executablepath", "scriptfilename")
            score = 87 if _payload_path(payload) or WMI_INTERPRETER.search(payload) else 69
            return [(PERSISTENCE, score, "wmi-permanent-executable-consumer")]
    return []


def _file_signals(target: str, image: str, *, created: bool) -> list[Signal]:
    if not target:
        return []
    target = target.replace("/", "\\")
    if LSASS_ARTIFACT.search(target):
        return [(CREDENTIALS, 90, "lsass-dump-file")]
    if created and STARTUP_TARGET in target and FILE_EXT.search(target):
        return [(PERSISTENCE, 84, "executable-created-in-startup-folder")]
    if created and "\\inetpub\\" in target and SCRIPT_EXT.search(target) and image in SHELL_OR_TOOLS:
        return [(PERSISTENCE, 83, "shell-writes-executable-to-web-root")]
    if created and ARCHIVE_EXT.search(target) and image in ARCHIVE_TOOLS and USER_PATH.search(target):
        return [(COLLECTION, 59, "archive-created-in-user-directory")]
    if created and image in SHELLS and WINDOWS_DIR.search(target) and SYSTEM_PAYLOAD.search(target):
        if re.search(r"(?:[a-z]:|%systemdrive%)\\windows\\temp\\", ntpath.normpath(target)):
            return [("", 62, "shell-writes-temporary-executable")]
        return [(EVASION, 81, "shell-writes-payload-to-windows-directory")]
    if created and APPDATA.search(target) and FILE_EXT.search(target) and image in SHELL_OR_TOOLS:
        return [(EXECUTION, 68, "interpreter-writes-user-directory-payload")]
    return []


def _module_signals(image_path: str, module: str, signature: str) -> list[Signal]:
    image_path = image_path.replace("/", "\\")
    module = module.replace("/", "\\")
    directory, _, filename = module.rpartition("\\")
    if filename not in CORE_DLLS or any(part in module for part in SYSTEM_DLL_DIRS) or signature == "valid":
        return []
    if not directory or image_path.rpartition("\\")[0] != directory:
        return []
    if USER_PATH.search(module):
        return [(EVASION, 93 if signature else 85, "core-dll-loaded-from-user-directory")]
    if WINDOWS_DIR.search(module):
        return [(EVASION, 91 if signature else 81, "core-dll-loaded-from-application-directory")]
    return []


def _registry_signals(key: str, details: str, *, deleted: bool) -> list[Signal]:
    if not key or deleted:
        return []
    if AUTORUN_TARGET.search(key) and _payload_path(details):
        return [(PERSISTENCE, 85, "registry-autorun-untrusted-payload")]
    if SERVICE_REGISTRY.search(key) and _payload_path(details):
        return [(PERSISTENCE, 81, "registry-service-untrusted-payload")]
    if "\\image file execution options\\" in key and key.endswith("\\debugger"):
        return [(PERSISTENCE, 86, "image-debugger-redirection")]
    return []


def _connection_signals(image: str, address: str) -> list[Signal]:
    if image not in {"powershell", "pwsh", "mshta", "regsvr32", "rundll32"} | TUNNEL_TOOL:
        return []
    if not _remote_address(address):
        return []
    if image in TUNNEL_TOOL:
        return [(COMMAND_CONTROL, 88, "tunneling-process-network-connection")]
    if image in {"mshta", "regsvr32"}:
        return [(COMMAND_CONTROL, 74, "signed-proxy-execution-network-connection")]
    return [(COMMAND_CONTROL, 58, "interpreter-network-connection")]


def detect_windows(event: Event) -> list[Signal]:
    """Return tactic, confidence and reason for an observed event."""
    if event.source not in {"windows", "ecar"}:
        return []

    image_path = event.image
    parent_path = event.parent
    if event.source == "windows":
        provider = " ".join((event.path, _field(event, "provider"), _field(event, "channel")))
        if "sysmon" in provider:
            return _sysmon_signals(event, image_path, parent_path)
        if event.event_id in {"4104", "5861"}:
            return _operational_signals(event, provider)
        return _security_signals(event, image_path, parent_path)

    # eCAR may also describe Linux. Only send unmistakably Windows events to these rules.
    if image_path.startswith("/"):
        return []
    image = _binary(image_path)
    parent = _binary(parent_path)
    windows = (
        "\\" in image_path
        or ":\\" in event.command
        or image_path.endswith(".exe")
        or image in WINDOWS_EXECUTABLES
        or parent in WINDOWS_PARENTS
        or "windows" in _field(event, "platform", "os", "properties.os")
    )
    if not windows:
        return []
    action = event.action
    obj = event.object_type
    if obj in {"flow", "connection", "network", "socket"}:
        return _connection_signals(image, _field(event, "dst_ip", "dest_ip", "destination_ip", "properties.dst_ip", "properties.destination_ip"))
    if obj in {"module", "image"} and action in {"load", "loaded"}:
        return _module_signals(
            image_path,
            _field(event, "file_path", "imageloaded", "properties.file_path"),
            _field(event, "signature_status", "signaturestatus"),
        )
    if obj in {"file", "file_object"}:
        return _file_signals(
            _field(event, "targetfilename", "file_path", "path", "properties.path", "properties.file_path", "properties.target_path"),
            image,
            created=action in {"create", "created", "write", "modify"},
        )
    if obj in {"registry", "registry_key", "registry_value"}:
        if action not in {"add", "create", "set", "setvalue", "write", "modify", "update", "edit"}:
            return []
        key = _field(event, "key", "targetobject", "properties.key", "properties.key_path", "properties.target_object")
        details = _field(event, "value_data", "details", "properties.value_data", "properties.details")
        native = _field(event, "data") if _field(event, "type") in {"reg_sz", "reg_expand_sz"} else ""
        value_name = _field(event, "value")
        if native and value_name and key.rsplit("\\", 1)[-1] != value_name:
            return []
        if details and native and details != native:
            return []
        if native:
            if (USER_OS_DIRECTORY.fullmatch(key) and POWERSHELL_EXE.match(native)
                    and HIDDEN_PS.search(native) and (ENCODED_PS.search(native) or
                        re.search(r"\s-(?:c|command)\s+\S", native))):
                # An OS directory override contains a hidden interpreter command.
                # The write alone does not show a subsequent launch or change of privileges.
                return [("", 85, "os-directory-value-replaced-with-hidden-interpreter")]
        if native and not details:
            # Native eCAR stores the value name in 'value' and the bytes/string in 'data'.
            # Run values in ordinary per-user application directories are common.
            candidate = native.lstrip('"')
            if (AUTORUN_STAGING.match(candidate) and ".." not in candidate.replace("/", "\\").split("\\")
                    and re.search(r'\.(?:exe|com|vbs|js|wsf|ps1|cmd|bat)(?=["\s]|$)', candidate)):
                details = native
        return _registry_signals(key, details, deleted=False)
    if obj in {"process", "process_object"} and action in {"create", "start", "execute", "exec", "launch"}:
        return _process_signals(event.command, image_path, parent_path)
    return []
