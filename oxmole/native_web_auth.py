"""Parse native access and SSH identity fields while preserving the source clock."""

from datetime import date
from ipaddress import ip_address
import re
from typing import NamedTuple


MISSING_REQUEST = re.compile(
    r'^(?:(\S+) )?(\S+) \S+ \S+ \[([^\]]+)\] "-" ([1-5]\d\d) (\d+|-)'
    r'(?: "(?:[^"\\]|\\.)*" "(?:[^"\\]|\\.)*")?\s*$'
)
ROTATED_AUTH = re.compile(r"(?:auth\.log|secure)(?:\.\d{1,4})?\Z")
HOST = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}"
ISO = r"\d{4}-\d\d-\d\d[Tt]\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:[Zz]|[+-]\d\d:\d\d)"
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
WALL = r"(?P<month>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<wall>(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d)"
PROC = r"(?P<app>sshd(?:-session)?)(?:\[(?P<pid>[1-9]\d{0,9})\])?: "
CLASSIC = re.compile(
    rf"^(?:<\d{{1,3}}>)?(?:(?P<iso>{ISO}) )?(?:{WALL} )?(?P<host>{HOST}) {PROC}(?P<body>.+)$"
)
STRUCTURED = re.compile(
    rf"^<\d{{1,3}}>1 (?P<iso>{ISO}) (?P<host>{HOST}) (?P<app>sshd(?:-session)?) "
    r"(?P<pid>[1-9]\d{0,9}|-) [^ ]{1,32} - (?P<body>.+)$"
)
OUTCOME = re.compile(
    r"(Accepted|Failed) (password|publickey|keyboard-interactive(?:/pam)?) for "
    r"(invalid user )?([A-Za-z0-9_][A-Za-z0-9_.@-]{0,126}\$?) from ([A-Fa-f0-9:.]{2,45}) "
    r"port ([1-9]\d{0,4}) ssh2(?:: [^\r\n]{1,512})?(?: \[preauth\])?$"
)
SYSLOG_HOST = re.compile(HOST)
SOURCE_TIME = re.compile(ISO)
WEB_APP = re.compile(r"(?:apache2?|httpd|nginx)(?:[-.][A-Za-z0-9_-]{1,64})?")
JOURNAL_IDS = re.compile(r"[a-fA-F0-9]{32}")
SSHD_IMAGES = {
    "sshd": {"/usr/sbin/sshd", "/usr/local/sbin/sshd"},
    "sshd-session": {"/usr/lib/openssh/sshd-session", "/usr/libexec/openssh/sshd-session",
                     "/usr/libexec/sshd-session", "/usr/lib/ssh/sshd-session"},
}


class ServiceMessage(NamedTuple):
    host: str
    app: str
    pid: str
    reported: str
    received: str
    body: str
    machine: str = ""


def receiver_message(record):
    """Recognize native receiver properties without treating arbitrary JSON messages as syslog."""
    reported = record.get("timereported")
    host = record.get("hostname")
    declared = record.get("app_name", record.get("app-name"))
    program = record.get("programname")
    app = program if declared in (None, "", "-") else declared
    if (not isinstance(reported, str) or not SOURCE_TIME.fullmatch(reported)
            or not isinstance(host, str) or not SYSLOG_HOST.fullmatch(host)
            or not isinstance(app, str) or not app or program not in (None, "", "-", app)
            or (app not in ("sshd", "sshd-session") and not WEB_APP.fullmatch(app))):
        return None
    if "app_name" in record and record.get("app-name", declared) != declared:
        return None
    msg = record.get("message", record.get("msg"))
    if (not isinstance(msg, str) or len(msg) > 8192 or "\n" in msg or "\r" in msg
            or ("message" in record and record.get("msg", msg) != msg)):
        return None
    pid = record.get("procid")
    if pid not in (None, "", "-") and (type(pid) not in (str, int)
            or not re.fullmatch(r"[1-9][0-9]{0,9}", str(pid)) or int(pid) >= 2**32):
        return None
    received = record.get("timegenerated")
    return ServiceMessage(host.lower(), app, "" if pid in (None, "", "-") else str(pid), reported,
                          received if isinstance(received, str) and SOURCE_TIME.fullmatch(received) else "",
                          msg.lstrip(" "))


def journal_message(record):
    """Read individually typed journal fields; the client-supplied identifier alone cannot identify sshd."""
    app, image, pid = (record.get(k) for k in ("_COMM", "_EXE", "_PID"))
    host, machine, body = (record.get(k) for k in ("_HOSTNAME", "_MACHINE_ID", "MESSAGE"))
    if (not isinstance(app, str) or app not in SSHD_IMAGES or not isinstance(image,str) or image not in SSHD_IMAGES[app]
            or record.get("_TRANSPORT") not in ("syslog","journal") or record.get("SYSLOG_IDENTIFIER",app) != app
            or not isinstance(pid,str) or not re.fullmatch(r"[1-9][0-9]{0,9}",pid) or int(pid) >= 2**32
            or not isinstance(host,str) or not SYSLOG_HOST.fullmatch(host)
            or not isinstance(machine,str) or not JOURNAL_IDS.fullmatch(machine)
            or not isinstance(body,str) or len(body)>2048 or "\r" in body or "\n" in body):
        return None

    def clock(field):
        value = record.get(field)
        if not isinstance(value,str) or not re.fullmatch(r"[1-9][0-9]{11,15}",value):
            return ""
        return value[:-6]+"."+value[-6:]

    return ServiceMessage(host.lower(), app, pid, clock("_SOURCE_REALTIME_TIMESTAMP"),
                          clock("__REALTIME_TIMESTAMP"), body, machine.lower())


def ssh_outcome(body, host, app, pid):
    observed = OUTCOME.fullmatch(body)
    if not observed:
        return None
    status, method, invalid, account, peer, port = observed.groups()
    if int(port) > 65535 or invalid and status == "Accepted":
        return None
    try:
        address = ip_address(peer)
    except ValueError:
        return None
    return {
        "syslog_hostname": host.lower(), "syslog_app": app, "syslog_pid": pid,
        "ssh_account": account, "ssh_method": method, "ssh_peer": str(address),
        "ssh_peer_port": port, "ssh_result": status.lower(), "ssh_clock": "absolute",
        "ssh_invalid_user": "true" if invalid else "false",
    }


def ssh_identity(line):
    if not isinstance(line, str) or len(line) > 2048 or "sshd" not in line or (
        "Accepted " not in line and "Failed " not in line
    ):
        return None
    envelope = STRUCTURED.fullmatch(line) if line.startswith("<") and ">1 " in line[:8] else CLASSIC.fullmatch(line)
    if not envelope:
        return None
    fields = ssh_outcome(envelope["body"], envelope["host"], envelope["app"], (envelope["pid"] or "").strip("-"))
    if fields is None:
        return None
    wall = envelope.groupdict().get("wall")
    if wall:
        try:
            month, day = MONTHS.index(envelope["month"]) + 1, int(envelope["day"])
            date(2000, month, day)
        except ValueError:
            return None
        fields.update(ssh_clock="local", syslog_localtime=f"{month:02}-{day:02} {wall}")
        if envelope["iso"]:
            fields["collector_timestamp"] = envelope["iso"]
    elif not envelope["iso"]:
        return None
    return fields
