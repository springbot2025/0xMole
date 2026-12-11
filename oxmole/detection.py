"""Defensive detection and bounded evidence correlation for a single scene."""

from __future__ import annotations
from .powershell_retention import Retention, statement_view

import math
import re
from bisect import bisect_left
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Iterable

from .audit_context import audit_fact, refine_auditing
from .auth_events import auth_attempt, refine_authentication, refine_ssh_failures
from .ssh_flows import SSHFlows
from .connection_context import connection_fact, flow_identity, refine_connections
from .ecar_identity import entities
from .dns_transfer_context import dns_transfer_fact, refine_dns_transfers
from .native_linux_audit import NativeAuditCollector
from .linux_audit_fragments import AuditFragmentCollector
from .linux_sysmon import history_request
from .network_scan_context import network_scan_fact, refine_network_scans
from .network_service_probes import ServiceProbeCollector
from .network_echo_services import EchoServiceProbes
from .dns_host_inquiry import DnsHostInquiry
from .network_multiservice import RepeatedMultiportScans
from .network_tool_transfers import NetworkToolTransfers
from .network_transaction_context import TransactionCollector, transaction_review
from .browser_download_context import BrowserDownloads
from .linux_tracee import TraceeCollector
from .mail_attachment_context import MailAttachmentCollector
from .windows_remote_service import remote_service_fact, refine_remote_services
from .windows_certificate_context import certificate_fact, refine_certificates
from .windows_control_context import refine_windows_control, windows_control_fact
from .event import MAX_FIELD, Event, normalize, zeek_sensor
from .linux_auditbeat import auditbeat_ecar
from .linux_account_audit import AccountAuditCollector
from .linux_account_links import AccountLinkCollector
from .linux_account_origin import AccountOriginCollector
from .linux_account_key_origin import KeyProvisionCollector
from .linux_operation_context import linux_operation_fact, refine_linux_operations
from .linux_pam_context import pam_switch_fact, refine_pam_switches
from .linux_sudo_credentials import refine_sudo_credentials
from .linux_sudo_context import sudo_operation_fact, refine_sudo_operations
from .network_signals import (
    detect_network,
    dns_behavior_key,
    refine_dns_patterns,
    refine_linux_sessions,
    refine_tls_patterns,
    tls_fingerprint_key,
)
from .pipeline_context import pipeline_fact, refine_pipelines
from .powershell_module_audit import PowerShellModuleAudit
from .service_context import refine_services, service_fact
from .web_scan_context import refine_web_scans, scan_request
from .web_command_context import refine_web_commands, web_command_fact
from .windows_chain_context import refine_windows_chains, windows_chain_fact
from .windows_cold_context import refine_windows_cold, windows_cold_fact
from .windows_evidence_context import (
    memory_fact,
    refine_memory,
    refine_scheduled_tasks,
    scheduled_task_fact,
)
from .windows_execution_context import refine_windows_execution, windows_execution_fact
from .windows_identity_context import refine_windows_identity, windows_identity_fact
from .windows_payload_context import refine_windows_payloads, windows_payload_fact
from .windows_collection_context import WindowsCollectionCollector
from .windows_forward_context import forward_fact, refine_forwards
from .windows_staged_transfer import StagedTransfers
from .windows_rdp_context import RdpContext
from .network_port_bursts import PortBursts
from .security_process_review import SecurityProcessReview
from .review_observations import ReviewObservations
from .direct_review import invocation_facts, request_facts
from .ecar_review_fields import project as ecar_observation
from . import ecar_operations
from . import zeek_protocol_review
from .windows_script_launch import WindowsScriptLaunch
from .windows_download_autorun import DownloadAutorun
from .windows_browser_delivery import BrowserDelivery
from .ntfs_cloud_context import NtfsCloud
from .windows_object_access import SecurityObjectAccess
from .mailbox_evidence import MailboxEvidence
from .camflow_provenance import CamFlowCollector
from .windows_sigma import WindowsSigmaCollector
from .open_rules import OpenRulesCollector
from .windows_open_rules import WindowsOpenRules
from .windows_directory_replication import ReplicationCollector
from .windows_signals import detect_windows, native_powershell_runtime, winrm_control_change
from .windows_viewer_context import refine_windows_viewer, windows_viewer_fact

Signal = tuple[str, int, str]
Key = tuple[str, ...]
AUTH_ACCOUNT = re.compile(r"(?:session opened for user|new session \S+ of user|accepted \S+ for) ([\w.@-]+)")
WINDOWS_PROCESS = {"1", "4688", "5", "4689"}
WINDOWS_AUTH = {"4624", "4625", "4634", "4648", "4672"}
WINDOWS_FILE = {"7", "11", "15", "23", "26", "4663"}
LINK_WINDOWS = {"guid": 150, "pid": 90, "artifact": 420, "flow": 45,
                "session": 300, "account": 20, "zeek": 120}
LINK_STRENGTHS = {"guid": 82, "pid": 79, "artifact": 80, "flow": 86,
                  "session": 74, "account": 73, "zeek": 87}


@dataclass(slots=True)
class Observation:
    ident: str
    timestamp: float | None
    source: str
    host: str
    kind: str
    activity: tuple[str, str]
    keys: tuple[Key, ...]
    parents: tuple[Key, ...]
    signals: list[Signal]
    score: int = 0
    tactics: dict[str, int] = field(default_factory=dict)
    parent_image: str = ""
    operation: str = ""
    review_only: bool = False
    review_keys: tuple[Key, ...] = ()
    review_activity: tuple[str, str] | None = None
    corroborated_signals: list[Signal] = field(default_factory=list)
    review_signals: list[Signal] = field(default_factory=list)
    review_group: tuple[str, ...] = ()
    review_role: str = ""
    review_note: str = ""
    host_identity: str = ""
    native_actor: str = ""
    native_parent: str = ""
    witnesses: tuple[str, ...] = ()
    audit_event: tuple = ()
    windows_event: tuple = ()
    account_links: tuple[tuple[str, str], ...] = ()
    account_origin_ids: tuple[str, ...] = ()
    document_open: bool = False
    direct_facts: tuple[tuple[str, str], ...] = ()
    native_observation: tuple[str, tuple[str, str]] | None = None


OFFICE_INSTALL = re.compile(
    r"(?:[a-z]:|\\device\\harddiskvolume\d+)(?P<path>\\program files(?: \(x86\))?"
    r"\\microsoft office\\(?:root\\)?office\d{1,2}\\(?P<app>winword|excel|powerpnt)\.exe)"
)
DOCUMENT_OPEN = re.compile(
    r'(?:"(?P<exe>[^"\r\n]+)"|(?P<name>[a-z]+\.exe))\s+(?P<new>/n\s+)?'
    r'(?:"(?P<quoted>[a-z]:\\[^":*?<>|\r\n]+)"|(?P<plain>[a-z]:\\[^\s":*?<>|]+))(?P<end>\s+/o\s+"")?'
)
DOCUMENT_SUFFIX = {"winword": ".docx", "excel": ".xlsx", "powerpnt": ".pptx"}


def _document_open(event: Event) -> bool:
    """Identify a standard local document open. Its child's actions are separate evidence."""
    if (event.source not in {"windows", "ecar"} or len(event.command) >= MAX_FIELD
            or not event.image.endswith(("winword.exe", "excel.exe", "powerpnt.exe"))):
        return False
    installed = OFFICE_INSTALL.fullmatch(event.image)
    args = DOCUMENT_OPEN.fullmatch(event.command)
    if not installed or not args:
        return False
    app = installed["app"]
    if args["exe"]:
        # The image may be in NT device form and argv[0] in drive-letter form.
        argv_image = OFFICE_INSTALL.fullmatch(args["exe"])
        if (not argv_image or argv_image["path"] != installed["path"] or
                event.image[1:2] == ":" and event.image != args["exe"]):
            return False
    elif args["name"] != app + ".exe":
        return False
    document = args["quoted"] or args["plain"]
    return (document.endswith(DOCUMENT_SUFFIX[app]) and
            (app == "winword" or not (args["new"] or args["end"])))


def _kind(event: Event) -> str:
    if event.source == "zeek":
        return event.path.rsplit("/", 1)[-1].removesuffix(".json")
    if (event.object_type == "user_session" or
            event.source == "windows" and event.event_id in WINDOWS_AUTH):
        return "auth"
    if event.source == "syslog":
        return "auth" if AUTH_ACCOUNT.search(event.text) else "syslog"
    if event.source == "ecar" and event.object_type == "process" and event.action == "open":
        return "process_access"
    if (event.object_type == "process" or
            event.source == "windows" and event.event_id in WINDOWS_PROCESS):
        return "process_end" if event.action == "terminate" or event.event_id in {"5", "4689"} else "process"
    if event.object_type == "module" or event.source == "windows" and event.event_id == "7":
        return "module"
    if (event.source == "windows" and event.event_id == "29" and event.target and
            event.fields.get("provider") == "microsoft-windows-sysmon" and
            event.fields.get("channel") == "microsoft-windows-sysmon/operational"):
        return "file"
    if (event.object_type == "file" or
            event.source == "windows" and event.event_id in WINDOWS_FILE):
        return "file"
    if event.object_type == "flow" or event.source == "windows" and event.event_id == "3":
        return "flow"
    return event.object_type or event.event_id or event.source


def _leaf(value: str) -> str:
    return value.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def _rooted_path(value: str) -> str:
    return value.replace("\\", "/").removeprefix("//?/").removeprefix("/??/")


def _account(value: str) -> str:
    return value.rsplit("\\", 1)[-1].rstrip(".")


def _keys(event: Event, kind: str, use_account: bool) -> tuple[tuple[Key, ...], tuple[Key, ...]]:
    keys = []
    parents = []
    fields = event.fields
    if event.host:
        if event.process_guid.strip("{}0-"):
            keys.append(("guid", event.host, event.process_guid.strip("{}")))
        if event.pid:
            keys.append(("pid", event.host, event.pid))
        if kind == "process":
            if event.parent_guid.strip("{}0-"):
                parents.append(("guid", event.host, event.parent_guid.strip("{}")))
            if event.ppid:
                parents.append(("pid", event.host, event.ppid))
        if event.target and (kind in {"module", "file"} or kind == "process" and len(event.target) > 5):
            target = _rooted_path(event.target)
            if "/" in target:
                keys.append(("artifact", event.host, target))
        if kind == "process" and event.image:
            image = _rooted_path(event.image)
            if "/" in image:
                keys.append(("artifact", event.host, image))
        logon = fields.get("logon_id") or fields.get("logonid") or fields.get("targetlogonid")
        logon = logon or fields.get("subjectlogonid")
        if logon and logon not in {"0", "0x0", "0x3e4", "0x3e5", "0x3e7", "-"}:
            keys.append(("session", event.host, logon))
        account = event.user
        if kind == "auth" and event.source == "syslog":
            match = AUTH_ACCOUNT.search(event.text)
            account = match[1] if match else ""
        if use_account and account and kind == "auth":
            keys.append(("account", event.host, _account(account)))
        if kind in {"auth", "process", "process_end"} and fields.get("session_id") and (
                event.image.startswith("/") or fields.get("session_type") == "local"):
            keys.append(("linux-session", event.host, fields["session_id"]))
    if kind in {"flow", "conn", "ssl", "http"} and event.src_ip and event.dst_ip:
        if socket := flow_identity(event):
            keys.append(socket)
    if event.source == "zeek":
        scope = ("zeek", zeek_sensor(event))
        uid = fields.get("uid")
        fuid = fields.get("fuid") or (fields.get("id") if kind == "x509" else None)
        if uid:
            keys.append((*scope, "connection", uid))
        if fuid:
            keys.append((*scope, "file", fuid))
        for name, namespace in (("conn_uids", "connection"), ("cert_chain_fuids", "file")):
            keys.extend((*scope, namespace, token)
                        for token in fields.get(name, "").split())
        if fingerprint := tls_fingerprint_key(event, kind):
            keys.append(fingerprint)
        if kind == "dns" and (dns_key := dns_behavior_key(event)):
            keys.append(dns_key)
    return tuple(dict.fromkeys(keys)), tuple(parents)


def _keep(event: Event, kind: str, signals: list[Signal]) -> bool:
    if signals:
        return True
    if event.source in {"ecar", "windows", "linux-sysmon"}:
        return kind in {"auth", "process", "process_end", "process_access", "module", "file", "flow",
                        "registry", "12", "13", "14", "22"}
    if event.source == "zeek":
        return kind in {"conn", "ssl", "http", "files", "x509"}
    return kind == "auth"


POWERSHELL_ACTIVITY = {
    "credential-export": re.compile(r"\b(?:export-pfxcertificate|export-pfx|certutil\b[^\n]{0,80}-exportpfx)\b"),
    "remote-shell": re.compile(r"\b(?:invoke-command|new-pssession|enter-pssession)\b"),
    "collection-archive": re.compile(r"\b(?:compress-archive|7z(?:\.exe)?|rar(?:\.exe)?)\b"),
    "file-transfer": re.compile(r"\b(?:invoke-webrequest|invoke-restmethod|uploadfile|start-bitstransfer)\b"),
    "security-options": re.compile(r"\b(?:set-mppreference|wevtutil|set-auditpolicy)\b"),
}
SCRIPT_ARTIFACT = re.compile(
    r"""(?:"([a-z]:[\\/][^"\r\n]{1,230})"|'([a-z]:[\\/][^'\r\n]{1,230})'|"""
    r"""([a-z]:[\\/][^\s"'|;<>\r\n]{1,230}))"""
)
REVIEW_OPERATIONS = {
    "1": "process-create", "5": "process-exit", "7": "module-load", "10": "process-access",
    "11": "file-create",
    "12": "registry-key-change", "13": "registry-value-set", "23": "file-delete",
    "26": "file-delete", "29": "executable-file-detected", "106": "task-registered", "140": "task-updated",
    "4624": "login-success", "4625": "login-failure",
    "4688": "process-create", "4689": "process-exit", "4698": "task-created",
    "7045": "service-installed", "4103": "powershell-module", "4104": "powershell-script",
    "800": "powershell-pipeline",
}


def _script_review(event: Event) -> tuple[str, list[Signal], list[Key]] | None:
    if (event.source != "windows" or event.event_id not in {"4103", "4104", "800"} or
            "powershell" not in (event.fields.get("provider", "") + " " + event.fields.get("channel", ""))):
        return None
    command = (event.fields.get("scriptblocktext") or event.fields.get("payload") or
               event.fields.get("message", ""))[:3000]
    if not command or not event.host:
        return None
    cues = [("", 65, f"context-powershell-{family}") for family, pattern in POWERSHELL_ACTIVITY.items()
            if pattern.search(command)]
    keys = []
    recorded_pid = event.fields.get("executionprocessid", "").strip()
    if (1 <= len(recorded_pid) <= 10 and recorded_pid.isascii() and recorded_pid.isdecimal()
            and 4 < int(recorded_pid) < 2**32):
        keys.append(("pid", event.host, str(int(recorded_pid))))
    for match in SCRIPT_ARTIFACT.finditer(command):
        artifact = _rooted_path(next(value for value in match.groups() if value is not None))
        if artifact.endswith((".pfx", ".p12", ".zip", ".7z", ".ps1", ".dll", ".exe")):
            keys.append(("artifact", event.host, artifact))
        if len(keys) >= 6:
            break
    return command, cues, keys


def collect(records: Iterable[tuple[str, dict]], review_context: bool = False) -> list[Observation]:
    render_invocation = lru_cache(maxsize=256)(invocation_facts) if review_context else invocation_facts
    rows = []
    audit_rows = []
    auth_rows = []
    ssh_flows = SSHFlows()
    cold_windows_rows = []
    connection_rows = []
    execution_rows = []
    identity_rows = []
    payload_rows = []
    linux_rows = []
    sudo_rows = []
    native_audit = NativeAuditCollector(review_context)
    windows_collection = WindowsCollectionCollector()
    forward_rows = []
    staged_transfers = StagedTransfers()
    rdp_context = RdpContext()
    security_processes = SecurityProcessReview() if review_context else None
    uncategorized = ReviewObservations() if review_context else None
    script_launches = WindowsScriptLaunch()
    download_autorun = DownloadAutorun()
    browser_delivery = BrowserDelivery()
    ntfs_cloud = NtfsCloud()
    object_access = SecurityObjectAccess()
    mailbox = MailboxEvidence() if review_context else None
    windows_sigma = WindowsSigmaCollector()
    linux_rule_scan = OpenRulesCollector() if review_context else None
    windows_rule_scan = WindowsOpenRules() if review_context else None
    directory_replication = ReplicationCollector()
    mail_attachments = MailAttachmentCollector()
    shell_audit = PowerShellModuleAudit()
    fragments = AuditFragmentCollector(review_context=review_context)
    account_audit = AccountAuditCollector(review_context)
    account_links = AccountLinkCollector(review_context)
    account_origins = AccountOriginCollector()
    key_provisions = KeyProvisionCollector()
    pam_rows = []
    web_requests = []
    web_commands = []
    dns_transfers = []
    network_scans = []
    service_probes = ServiceProbeCollector(review_context)
    echo_services = EchoServiceProbes()
    dns_inquiry = DnsHostInquiry() if review_context else None
    multiport_scans = RepeatedMultiportScans()
    port_bursts = PortBursts()
    tool_transfers = NetworkToolTransfers()
    transactions = TransactionCollector()
    browser_downloads = BrowserDownloads()
    tracee = TraceeCollector()
    camflow = CamFlowCollector(review_context)
    remote_services = []
    certificate_rows = []
    control_rows = []
    memory_rows = []
    pipeline_rows = []
    service_rows = []
    task_rows = []
    viewer_rows = []
    windows_chain_rows = []
    script_pool = Retention() if review_context else None
    history_seen = set()
    for ident, record in records:
        if "protocolIdentifier" in record:
            ssh_flows.feed(record)
        if tracee.feed(ident, record):
            continue
        if camflow.feed(ident, record):
            continue
        converted = auditbeat_ecar(record) if "@timestamp" in record else None
        if converted is not None:
            record = converted
        windows_values = {} if windows_rule_scan is not None else None
        event = normalize(record, source_override="ecar" if converted is not None else "", windows_values=windows_values)
        windows_collection.feed(ident, event, record)
        staged_transfers.feed(ident, event)
        rdp_context.feed(ident, event)
        if security_processes is not None:
            security_processes.feed(ident, event)
        windows_sigma.feed(ident, event)
        if linux_rule_scan is not None:
            linux_rule_scan.feed(ident, event, record)
            windows_rule_scan.feed(ident, event, windows_values)
        directory_replication.feed(ident, event)
        mail_attachments.feed(ident, event, record)
        history = ""
        if review_context and event.source == "linux-sysmon":
            history = history_request(event)
            if history:
                signature = (event.fields["computer"], event.fields.get("eventrecordid"), event.timestamp,
                             event.process_guid, event.pid, event.image, event.user, event.command)
                if signature in history_seen:
                    continue
                history_seen.add(signature)
        if dns_inquiry is not None:
            dns_inquiry.feed(ident,event,record)
        native_audit.feed(ident, event, record)
        fragments.feed(ident, event, record)
        account_audit.feed(ident, event, record)
        auth_stamp = account_links.feed(ident, event, record)
        account_origins.feed(ident, event, record)
        shell_audit.feed(ident, event)
        script_launches.feed(ident, event, record)
        download_autorun.feed(ident, event)
        browser_delivery.feed(ident, event, record)
        ntfs_cloud.feed(ident, event, record)
        object_access.feed(ident, event)
        if mailbox is not None:
            mailbox.feed(ident,event,record)
        key_provisions.feed(ident, event, record)
        kind = _kind(event)
        signals = detect_windows(event) + detect_network(event)
        attempt = auth_attempt(event) if event.source in {"windows", "ecar", "syslog"} else None
        if event.source == "windows" and event.event_id == "4625" and attempt is None:
            continue
        service = service_fact(event)
        pipeline = pipeline_fact(event)
        memory = memory_fact(event)
        task = scheduled_task_fact(event)
        execution = windows_execution_fact(event)
        identity = windows_identity_fact(event)
        linux_op = linux_operation_fact(event, record, review_context)
        sudo_op = sudo_operation_fact(event, record, review_context)
        pam = pam_switch_fact(event, record, review_context, local_stamp=auth_stamp)
        web_request = scan_request(event)
        web_command = web_command_fact(event, review_context)
        dns_transfer = dns_transfer_fact(event, record)
        network_scan = network_scan_fact(event)
        remote_service = remote_service_fact(event, record)
        certificate = certificate_fact(event)
        control = windows_control_fact(event, review_context)
        payload = windows_payload_fact(event)
        forward = forward_fact(event, record)
        cold_windows = windows_cold_fact(event, review_context=review_context)
        viewer = windows_viewer_fact(event)
        windows_chain = windows_chain_fact(event)
        audit = audit_fact(event)
        connection = connection_fact(event) if review_context else None
        native_actor, native_parent = entities(event) if review_context else ("", "")
        if attempt is not None:
            kind = "auth"
        script = _script_review(event) if review_context else None
        kept = _keep(event, kind, signals)
        direct = request_facts(event,record,kind,render_invocation) if review_context and kind in {"process","shell","web","bash"} else ()
        original = ecar_observation(event, record) if review_context and event.source=="ecar" else None
        protocol_view,protocol_keys = (zeek_protocol_review.project(event,record,kind)
                                      if review_context and kind in {"smtp","pe","dce_rpc","files","conn"}
                                      else (None,()))
        extra_script = script is not None and not kept and certificate is None
        contextual = any(fact is not None for fact in (
            attempt, service, pipeline, memory, task, execution, cold_windows, connection, viewer,
            windows_chain, audit, identity, payload, linux_op, web_request, pam, web_command, dns_transfer,
            remote_service, certificate, control, network_scan, sudo_op, forward,
        ))
        if not kept and not extra_script and not contextual and not native_actor and not native_parent and not direct and not protocol_view and not original:
            if uncategorized is not None:
                uncategorized.feed(ident, event, record)
            continue
        keys, parents = _keys(event, kind, use_account=attempt is None or attempt.success)
        if cold_windows is not None and not kept and cold_windows.role in {
                "credential-manager-read", "vault-item-read"}:
            keys, parents = (), ()
        if service is not None and service[0] == "install":
            name = event.fields.get("servicename") or event.fields.get("service_name")
            if name:
                keys += (("service-name", event.host, name.strip()),)
        native_only = not ((kept or contextual) and (keys or signals or contextual))
        if native_only and script is None and not native_actor and not native_parent and not direct and not protocol_view and not original:
            if uncategorized is not None:
                uncategorized.feed(ident, event, record)
            continue
        primary = event.image or event.command[:150]
        secondary = event.target or event.parent or event.event_id or event.action
        if kind == "process":
            secondary = event.command[:240] or secondary
        elif kind == "dns":
            secondary = event.fields.get("query", "")
        activity = None
        review_keys = ()
        if script is not None:
            command, cues, script_keys = script
            activity = (command[:180], command[-230:] if len(command) > 180 else command)
            review_keys = tuple(script_keys)
            if extra_script:
                signals += cues
        elif review_context and audit is not None:
            activity = audit.executable or primary, audit.path or secondary
        elif review_context and web_command:
            activity = ("HTTP request to uploaded script", web_command[-1])
        elif review_context and web_request:
            scope, uri, _, _, _ = web_request
            activity = (f"{scope[2]} {event.fields['method']} {event.fields['status_code']}", uri)
        elif review_context and dns_transfer is not None:
            activity = (dns_transfer.suffix, f"data-bearing DNS {dns_transfer.role}")
        operation = ""
        if review_context:
            operation = event.action or REVIEW_OPERATIONS.get(event.event_id, "")
            if not operation and audit is not None:
                operation = f"audit-{audit.kind}"
        row = Observation(ident, event.timestamp, event.source, event.host, kind,
                          (primary, secondary), keys, parents, signals,
                          parent_image=event.parent[:200] if review_context and kind == "process" else "",
                          document_open=kind == "process" and _document_open(event),
                          operation=operation, review_only=extra_script or native_only,
                          review_keys=review_keys, review_activity=activity, direct_facts=direct, native_observation=original,
                          native_actor=native_actor, native_parent=native_parent,
                          host_identity=((event.fields.get("computer") or event.fields.get("hostname")
                                          or event.fields.get("host_name") or
                                          (event.path.split("/")[1] if event.source in {"ecar", "windows"}
                                           and event.path.startswith("data/")
                                           and event.path.count("/") >= 2 else event.host)).strip().rstrip(".")
                                         if event.host else ""))
        if review_context and event.source == "ecar":
            row.review_keys += ecar_operations.review_keys(event,record)
        if protocol_keys:
            row.review_keys += protocol_keys
        if protocol_view:
            row.review_activity = protocol_view
        if review_context and attempt is not None and attempt.scope == "ssh":
            row.review_activity = (f"sshd {event.fields['ssh_result']} {event.fields['ssh_method']}",
                                   f"account {attempt.account} from {attempt.source_ip} port {attempt.peer_port}")
        if review_context and event.source == "zeek":
            hint, transaction_keys = transaction_review(event, record, kind)
            if hint and row.review_activity is None:
                row.review_activity = hint
            row.review_keys += transaction_keys
        if native_powershell_runtime(event):
            row.review_role = "native-powershell-runtime"
        if winrm_control_change(event, record):
            # The command attempts a specific policy change. Adjacent WinRM
            # modules, files and processes are not thereby part of the action.
            row.corroborated_signals.append(("TA0112", 92, "remote-endpoint-policy-change-request"))
            row.review_activity = (event.image, "Requested a change to endpoint monitoring")
        if history:
            row.review_group = ("linux-history-request", event.fields["computer"], event.user, str(int(event.timestamp // 300)))
            row.review_role = "linux-history-request"
            row.review_activity = (event.image, history)
            row.review_signals.append(("", 66, "cross-account-shell-history-request"))
            row.review_note = (f"{event.user} launched a file viewer for another account's shell history. "
                               "The process event records its requested operand; access, content and authorization are unknown.")
            row.review_only = True
        if event.source in {"windows", "linux-sysmon"}:
            record_id = event.fields.get("eventrecordid", "")
            host, channel = event.fields.get("computer"), event.fields.get("channel")
            if host and channel and record_id.isascii() and record_id.isdecimal() and event.timestamp is not None:
                row.windows_event = (host, channel, record_id, event.timestamp)
        category = "general"
        if script is not None and not row.review_role and not row.corroborated_signals:
            statement = statement_view(event)
            if statement:
                category, row.review_activity, context = statement
                writer = event.fields.get("executionprocessid", "")
                if context and 1 <= len(writer) <= 10 and writer.isascii() and writer.isdecimal() and 4 < int(writer) < 2**32:
                    row.review_group = ("powershell-statement", row.host_identity, category)
                    row.review_role = "qualified-powershell-statement"
                    row.review_note = "Native script text contains a top-level command with its specified operands. Completion and authorization require separate evidence."
                    row.direct_facts = (("actor", "PowerShell"), ("operation", "script block recorded command syntax"),
                                        ("arguments", row.review_activity[1].split("; "+context)[0]), ("context", context))
        if extra_script and not contextual and row.review_only and not row.corroborated_signals:
            script_pool.offer(event,row,len(rows),category)
            continue
        rows.append(row)
        if attempt is not None:
            auth_rows.append((row, attempt))
        if service is not None:
            service_rows.append((row, service))
        if pipeline is not None:
            pipeline_rows.append((row, pipeline))
        if memory is not None:
            memory_rows.append((row, memory))
        if task is not None:
            task_rows.append((row, task))
        if execution is not None:
            execution_rows.append((row, execution))
        if cold_windows is not None:
            cold_windows_rows.append((row, cold_windows))
        if connection is not None:
            connection_rows.append((row, connection))
        if viewer is not None:
            viewer_rows.append((row, viewer))
        if windows_chain is not None:
            windows_chain_rows.append((row, windows_chain))
        if audit is not None:
            audit_rows.append((row, audit))
        if identity is not None:
            identity_rows.append((row, identity))
        if payload is not None:
            payload_rows.append((row, payload))
        if forward is not None:
            forward_rows.append((row, forward))
        if linux_op is not None:
            linux_rows.append((row, linux_op))
        if sudo_op is not None:
            sudo_rows.append((row, sudo_op))
        if pam is not None:
            pam_rows.append((row, pam))
        if web_request is not None:
            web_requests.append((row, web_request))
        if web_command is not None:
            web_commands.append((row, web_command))
        if dns_transfer is not None:
            dns_transfers.append((row, dns_transfer))
        if network_scan is not None:
            network_scans.append((row, network_scan))
            service_probes.feed(row, event, record, network_scan)
            multiport_scans.feed(row, event, record, network_scan)
        tool_transfers.feed(row, event, record)
        echo_services.feed(row, event, record)
        port_bursts.feed(row, event, record)
        transactions.feed(row, event, record)
        browser_downloads.feed(row, event, record)
        if remote_service is not None:
            remote_services.append((row, remote_service))
        if certificate is not None:
            certificate_rows.append((row, certificate))
        if control is not None:
            control_rows.append((row, control))
    if script_pool is not None:
        script_pool.restore(rows)
    refine_authentication(auth_rows)
    try:
        refine_ssh_failures(auth_rows, web_requests, ssh_flows)
    finally:
        ssh_flows.close()
    refine_services(service_rows)
    refine_linux_sessions(rows)
    refine_dns_patterns(rows)
    refine_tls_patterns(rows)
    refine_pipelines(pipeline_rows, rows=rows)
    refine_memory(memory_rows)
    refine_scheduled_tasks(task_rows)
    refine_windows_execution(execution_rows)
    refine_windows_identity(identity_rows)
    refine_windows_cold(cold_windows_rows, review_context=review_context)
    refine_windows_viewer(viewer_rows)
    refine_windows_chains(windows_chain_rows)
    refine_windows_payloads(payload_rows)
    refine_forwards(forward_rows)
    staged_transfers.apply(rows)
    rdp_context.apply(rows)
    script_launches.apply(rows)
    download_autorun.apply(rows)
    browser_delivery.apply(rows, Observation)
    ntfs_cloud.apply(rows, Observation, review_context)
    object_access.apply(rows, Observation, review_context)
    if mailbox is not None:
        mailbox.apply(rows,Observation)
    camflow.apply(rows)
    windows_collection.apply(rows, review_context)
    windows_sigma.apply(rows)
    directory_replication.apply(rows)
    mail_attachments.apply(rows)
    shell_audit.apply(rows, review_context)
    refine_linux_operations(linux_rows, review_context)
    refine_sudo_operations(sudo_rows, review_context)
    refine_pam_switches(pam_rows)
    if review_context:
        refine_sudo_credentials(pam_rows)
    refine_web_scans(web_requests)
    refine_web_commands(web_commands, review_context)
    refine_dns_transfers(dns_transfers)
    refine_network_scans(network_scans)
    echo_services.apply()
    if dns_inquiry is not None:
        dns_inquiry.apply(rows,Observation)
    refine_remote_services(remote_services)
    refine_certificates(certificate_rows)
    refine_windows_control(control_rows, review_context)
    refine_auditing(audit_rows, rows=rows, review_context=review_context)
    refine_connections(connection_rows)
    service_probes.apply(network_scans)
    tool_transfers.apply(multiport_scans.apply())
    transactions.apply()
    port_bursts.apply()
    browser_downloads.apply(transactions)
    native_audit.apply(rows)
    native_audit.boot_scripts.apply(rows, account_origins.scopes, native_audit.conflicts)
    tracee.apply(rows)
    executions = native_audit.service_execution.apply(rows, account_origins.scopes, native_audit.conflicts)
    native_audit.terminal_discovery.apply(rows, account_origins.scopes, native_audit.conflicts, executions)
    account_audit.apply(rows)
    account_links.apply(rows)
    account_links.first_login.apply(rows, account_links)
    account_origins.apply(rows, account_links, native_audit, review_context)
    key_provisions.apply(rows, account_origins, account_links, review_context)
    if review_context:
        native_audit.apply_fallback(rows)
    fragments.apply(rows)
    if security_processes is not None:
        security_processes.apply(rows)
    if uncategorized is not None:
        uncategorized.apply(rows)
    if linux_rule_scan is not None:
        linux_rule_scan.apply(rows)
        windows_rule_scan.apply(rows)
    return rows


class Timeline:
    """An index of bounded time windows on high-specificity event keys."""

    def __init__(self, rows: list[Observation]):
        self.rows = rows
        self.exact: dict[Key, list[int]] = defaultdict(list)
        self.timed: dict[Key, list[tuple[float, int]]] = defaultdict(list)
        self.children: dict[Key, list[tuple[float, int]]] = defaultdict(list)
        identities = defaultdict(set)
        for row in rows:
            if row.host_identity and row.host_identity != row.host:
                identities[row.host].add(row.host_identity)
        self.ambiguous = {name for name, values in identities.items() if len(values) > 1}
        for i, row in enumerate(rows):
            for key in row.keys:
                if key[0] not in LINK_WINDOWS:
                    continue
                key = self._scoped(row, key)
                if not key:
                    continue
                if key[0] == "zeek":
                    self.exact[key].append(i)
                elif row.timestamp is not None:
                    self.timed[key].append((row.timestamp, i))
            if row.timestamp is not None:
                for key in row.parents:
                    if scoped := self._scoped(row, key):
                        self.children[scoped].append((row.timestamp, i))
        for lists in (self.timed, self.children):
            for times in lists.values():
                times.sort()

    def _scoped(self, row: Observation, key: Key) -> Key:
        if row.host not in self.ambiguous or key[0] in {"zeek", "flow"}:
            return key
        if not row.host_identity or row.host_identity == row.host:
            return ()
        return (key[0], row.host_identity, *key[2:])

    def lifecycle(self, rows: list[Observation], row: Observation, key: Key) -> list[int]:
        """Follow a process only between consecutive creations of its ID."""
        if row.timestamp is None:
            return []
        times = self.timed.get(self._scoped(row, key), [])
        horizon = 24 * 3600
        lo = bisect_left(times, (row.timestamp - horizon, -1))
        hi = bisect_left(times, (row.timestamp + horizon, -1))
        if hi - lo > 800:
            return []
        image = _leaf(row.activity[0])
        exact_guid = key[0] == "guid"
        if not image and not exact_guid:
            return []
        origin = row.timestamp
        start, end = origin - horizon, origin + horizon
        matched_creation = False
        for timestamp, i in times[lo:hi]:
            other = rows[i]
            if other.kind != "process":
                continue
            if timestamp <= origin + 3:
                if timestamp >= start:
                    if not exact_guid and _leaf(other.activity[0]) != image:
                        start = timestamp + 0.001
                        matched_creation = False
                    elif timestamp - start > 3:
                        start = timestamp - 3
                        matched_creation = True
            else:
                end = timestamp - 0.001
                break
        if not exact_guid and not matched_creation:
            return []
        compatible = [
            i for timestamp, i in times[lo:hi]
            if start <= timestamp <= end and (
                exact_guid or _leaf(rows[i].activity[0]) == image and self._compatible_pid(row, i)
            )
        ]
        if key[0] == "pid" and len(compatible) > 70:
            compatible = [i for i in compatible if rows[i].kind in {"process", "process_end"}]
        return compatible if len(compatible) <= 120 else []

    def _compatible_pid(self, row, index, parent_key=False, child=False):
        other = self.rows[index]
        if row.source != "windows" or other.source != "windows":
            return True
        first = next((k[-1] for k in (row.parents if parent_key else row.keys) if k[0] == "guid"), "")
        second = next((k[-1] for k in (other.parents if child else other.keys) if k[0] == "guid"), "")
        return not (first and second and first != second)

    def near(self, row: Observation, key: Key, child: bool = False, parent_key: bool = False) -> list[int]:
        name = key[0]
        if name == "zeek":
            return self.exact.get(key, [])[:32]
        if row.timestamp is None:
            return []
        if name == "flow" and not child:
            # DNS/HTTP application logs may omit L4. An untyped observation can
            # bridge to a typed socket only if the time window resolves its protocol.
            base = key[:5]
            found = {}
            stamp = row.timestamp
            for protocol in ("", "tcp", "udp"):
                times = self.timed.get((*base, protocol) if protocol else base, ())
                lo = bisect_left(times, (stamp - LINK_WINDOWS[name], -1))
                hi = bisect_left(times, (stamp + LINK_WINDOWS[name], -1))
                if lo < hi:
                    mid = bisect_left(times, (stamp, -1), lo, hi)
                    found[protocol] = times[max(lo, mid-30):min(hi, mid+30)]
            current = key[5] if len(key) == 6 else ""
            if "tcp" in found and "udp" in found:
                permitted = (current,) if current else ()
            else:
                permitted = ("", current) if current else tuple(found)
            nearby = [p for proto in permitted for p in found.get(proto, ())]
            if len(nearby) > 30:
                nearby = sorted(nearby, key=lambda p: (abs(p[0] - stamp), p))[:30]
            return [i for _, i in sorted(nearby)]
        times = (self.children if child else self.timed).get(self._scoped(row, key), [])
        radius = 600 if child and name == "guid" else LINK_WINDOWS[name]
        lo = bisect_left(times, (row.timestamp - radius, -1))
        hi = bisect_left(times, (row.timestamp + radius, -1))
        if hi - lo > 30:
            point = bisect_left(times, (row.timestamp, -1), lo, hi)
            lo, hi = max(lo, point - 15), min(hi, point + 15)
        return [i for _, i in times[lo:hi] if name != "pid" or self._compatible_pid(row, i, parent_key, child)]


def _seed_scores(rows: list[Observation]) -> list[int]:
    behavior_occurrences: dict[tuple, set] = defaultdict(set)
    for row in rows:
        if not row.signals:
            continue
        process = next((key for key in row.keys if key[0] == "pid"), None)
        identity = row.ident
        if process and row.timestamp is not None:
            identity = (process, int(row.timestamp // 60))
        for family in {family for _, _, family in row.signals}:
            behavior_occurrences[family, row.host, row.activity].add(identity)
    seeds = []
    for i, row in enumerate(rows):
        row.score = 0
        row.tactics = {}
        for tactic, score, family in row.signals:
            occurrences = len(behavior_occurrences[family, row.host, row.activity])
            score -= min(22, int(math.log2(max(1, occurrences / 3))) * 5)
            row.score = max(row.score, score)
            if tactic:
                row.tactics[tactic] = max(row.tactics.get(tactic, 0), score)
        if row.score >= 73:
            seeds.append(i)
    return seeds


def _link_score(origin: Observation, other: Observation, name: str) -> int:
    if name in {"pid", "guid"} and (origin.kind == "auth" or other.kind == "auth"):
        return 0
    if name == "zeek" and origin.kind == other.kind == "dns":
        return 0
    if name == "session" and other.kind != "auth":
        return 0
    if name == "account" and (origin.kind != "auth" or other.kind != "auth" or
                              origin.source == other.source):
        return 0
    if name == "artifact":
        if origin.kind == other.kind == "process":
            # The same executable can be used by unrelated processes. Only
            # adjacent launches by the same observed parent can corroborate.
            origin_guids = {key for key in origin.parents if key[0] == "guid"}
            other_guids = {key for key in other.parents if key[0] == "guid"}
            same_parent = (origin_guids & other_guids if origin_guids and other_guids
                           else set(origin.parents) & set(other.parents))
            if not same_parent or origin.timestamp is None or other.timestamp is None:
                return 0
            radius = 360 if origin_guids and other_guids else 90
            if abs(origin.timestamp - other.timestamp) > radius:
                return 0
        elif "file" not in {origin.kind, other.kind}:
            return 0
        if origin.kind == other.kind == "file" and origin.source == other.source:
            return 0
    if name == "pid" and origin.timestamp is not None and other.timestamp is not None:
        distance = abs(origin.timestamp - other.timestamp)
        if distance > 45 and origin.kind != "process" and other.kind != "process":
            return 0
    strength = LINK_STRENGTHS[name]
    if origin.timestamp is not None and other.timestamp is not None and name not in {"zeek", "flow"}:
        if abs(origin.timestamp - other.timestamp) > 35:
            strength -= 6
    return min(origin.score + 1, strength)


def _propagate(rows: list[Observation], seed_ids: list[int]) -> None:
    if not seed_ids:
        return
    timeline = Timeline(rows)
    # Follow a selected process/file or Zeek relationship for at most two hops.
    frontier = sorted(seed_ids, key=lambda i: (-rows[i].score, rows[i].ident))[:250]
    expanded: set[int] = set()
    for hop in range(3):
        nearby: set[int] = set()
        for index in frontier:
            if index in expanded:
                continue
            expanded.add(index)
            origin = rows[index]
            candidates: dict[int, tuple[int, str]] = {}
            keys = [(key, False, False) for key in origin.keys]
            keys.extend((key, False, True) for key in origin.parents)
            if hop == 0 and origin.kind == "process":
                keys.extend((key, True, True) for key in origin.keys if key[0] in {"guid", "pid"})
            for key, child, lineage in keys:
                name = key[0]
                if name not in LINK_WINDOWS:
                    continue
                if (hop == 2 and name not in {"guid", "pid", "flow", "zeek", "account"} or
                        hop and lineage):
                    continue
                for i in timeline.near(origin, key, child=child, parent_key=lineage and not child):
                    if i == index:
                        continue
                    other = rows[i]
                    if other.review_role == "native-powershell-runtime":
                        continue
                    if lineage and not child and other.document_open:
                        # The parent recorded a document open. A child's separate
                        # action does not establish that the opening was malicious.
                        continue
                    if (lineage or name == "artifact") and any(
                            reason == "read-only-local-account-query" for _, _, reason in other.signals):
                        continue
                    link = _link_score(origin, other, name)
                    if lineage:
                        link -= 4
                    if (child and name == "guid" and other.kind == "process" and
                            origin.timestamp is not None and other.timestamp is not None and
                            other.timestamp >= origin.timestamp - 3):
                        link = max(link, min(origin.score - 1, 78))
                    if link > 0 and link > candidates.get(i, (0, ""))[0]:
                        candidates[i] = (link, name)
                if not lineage and name in {"guid", "pid"} and origin.score >= 77 and (
                        origin.kind in {"process", "module", "file", "flow"}):
                    for i in timeline.lifecycle(rows, origin, key):
                        if i == index:
                            continue
                        other = rows[i]
                        if other.review_role == "native-powershell-runtime":
                            continue
                        module_path = _rooted_path(other.activity[1])
                        if (other.kind == "module" and not other.signals and
                                any(directory in module_path for directory in
                                    ("/windows/system32/", "/windows/syswow64/", "/windows/winsxs/"))):
                            continue
                        if other.kind in {"process", "process_end", "module", "file"}:
                            support = 78 if other.kind in {"process", "process_end"} else 74
                            if support > candidates.get(i, (0, ""))[0]:
                                candidates[i] = (support, name)
            ranked = sorted(candidates, key=lambda i: (
                -candidates[i][0], -rows[i].score, rows[i].source == origin.source,
                abs((rows[i].timestamp or 0) - (origin.timestamp or 0)), rows[i].ident,
            ))
            selected_kinds: Counter[str] = Counter()
            for i in ranked:
                link, name = candidates[i]
                other = rows[i]
                subtype = f"{other.source}:{other.kind}"
                if selected_kinds[subtype] >= 5:
                    continue
                selected_kinds[subtype] += 1
                other.score = max(other.score, link)
                if name in {"guid", "pid", "flow", "zeek", "artifact"} and link >= 74:
                    for tactic, quality in origin.tactics.items():
                        if quality >= 72:
                            other.tactics[tactic] = max(other.tactics.get(tactic, 0), min(quality - 9, link))
                    if name in {"artifact", "flow", "zeek"} or (
                            other.kind in {"process", "process_end", "module", "flow"} and
                            origin.kind in {"module", "file", "flow", "process"}):
                        nearby.add(i)
                if other.kind == "auth" and other.score >= 70:
                    nearby.add(i)
        frontier = sorted(nearby - expanded, key=lambda i: (-rows[i].score, rows[i].ident))[:300]

    # Close lifecycles of already corroborated launches, including child processes
    # discovered at the last graph hop. PID-only matches still require a creation.
    for origin in rows:
        if origin.kind != "process" or origin.score < 76:
            continue
        for key in origin.keys:
            if key[0] not in {"guid", "pid"}:
                continue
            for i in timeline.lifecycle(rows, origin, key):
                other = rows[i]
                if other.kind == "process_end":
                    other.score = max(other.score, min(origin.score, 78))


def _tactic_examples(candidates: list[Observation], tactic: str) -> list[str]:
    """Prefer separately observed actions over rows that inherited a tactic through a link."""
    ranked = sorted(candidates, key=lambda row: (-row.tactics[tactic], -row.score, row.ident))
    direct, inferred = [], []
    for row in ranked:
        observed = row.tactics[tactic] >= 73 and any(
            tag == tactic and confidence >= 73
            for tag, confidence, _ in (*row.signals, *row.corroborated_signals)
        )
        (direct if observed else inferred).append(row)
    chosen, activities, origins = [], set(), set()
    unscoped_repeats = []
    for group in (direct, inferred):
        repeats = []
        for row in group:
            activity = (row.host_identity or row.host, row.kind, row.activity)
            actor = row.native_actor or next((key for key in row.keys if key[0] == "guid"), None)
            origin = row.audit_event or row.windows_event
            if not origin and actor and row.timestamp is not None:
                origin = (actor, row.timestamp, activity)
            if origin and origin in origins:
                continue
            if activity in activities:
                if origin:
                    repeats.append((row, origin))
                else:
                    unscoped_repeats.append(row.ident)
                continue
            activities.add(activity)
            if origin:
                origins.add(origin)
            chosen.append(row.ident)
            if len(chosen) == 3:
                return chosen
        for row, origin in repeats:
            if origin not in origins:
                chosen.append(row.ident)
                origins.add(origin)
                if len(chosen) == 3:
                    return chosen
    # The scoring contract accepts alternative physical citations for one action.
    # Use remaining slots even for sources without a native record key. These
    # alternatives are never witnesses for another action.
    chosen.extend(unscoped_repeats[:3-len(chosen)])
    if len(chosen) < 3:
        # A native exec can have separate, directly attributed EXECVE and SYSCALL
        # records. The scorer accepts either physical ID, even for the same action.
        for row in direct:
            if row.audit_event and row.ident not in chosen:
                chosen.append(row.ident)
                if len(chosen) == 3:
                    break
    return chosen


def predict(rows: list[Observation], threshold: int = 73, correlate: bool = True) -> dict:
    seeds = _seed_scores(rows)
    if correlate:
        _propagate(rows, seeds)
    # These refiners already matched the evidence in a bounded chain. Starting
    # graph expansion again from every matched record adds unrelated activity.
    for row in rows:
        for tactic, confidence, _ in row.corroborated_signals:
            row.score = max(row.score, confidence)
            if tactic:
                row.tactics[tactic] = max(row.tactics.get(tactic, 0), confidence)
    selected = sorted((row for row in rows if row.score >= threshold),
                      key=lambda row: (-row.score, row.ident))
    tactics: dict[str, list[Observation]] = defaultdict(list)
    for row in selected:
        for tactic, confidence in row.tactics.items():
            if confidence >= 65:
                tactics[tactic].append(row)
    evidence = {}
    for tactic, candidates in sorted(tactics.items()):
        if max(row.tactics[tactic] for row in candidates) < 73:
            continue
        evidence[tactic] = _tactic_examples(candidates, tactic)
    return {"ta_physical_ids": evidence, "physical_id_set": [row.ident for row in selected]}


def detect(records: Iterable[tuple[str, dict]]) -> dict:
    return predict(collect(records))
