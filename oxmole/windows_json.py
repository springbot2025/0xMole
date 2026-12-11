"""Read native Windows Event Log records exported by NXLog and Winlogbeat."""

from datetime import datetime
import re


HOST = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}")
PROVIDER = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._()/:-]{0,254}")
SID = re.compile(r"S-[0-9]+(?:-[0-9]+){1,16}", re.I)
UTC_DATA = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?")
PAYLOAD_FIELDS = frozenset("""
 image processid processguid commandline parentimage parentcommandline parentprocessid parentprocessguid
 sourcethreadid sourceimage sourceprocessid sourceprocessguid targetimage targetprocessid targetprocessguid
 targetfilename targetobject relativetargetname newprocessid newprocessname creatorprocessid parentprocessname processname
 originalfilename currentdirectory integritylevel user logonid logonguid hashes hash imphash eventtype
 sourceip sourceport destinationip destinationport destinationhostname protocol initiated queryname queryresults
 targetusername targetdomainname targetusersid targetlogonid targetlogonguid subjectusername subjectdomainname
 subjectusersid subjectlogonid status substatus logontype ipaddress ipport workstationname authenticationpackagename
 accountname objectname objecttype objectserver accessmask accesslist accessreason handleid sharelocalpath sharename
 properties operationtype privileges servicename servicefilename servicetype servicestarttype serviceaccount imagepath
 targetdomainname ticketencryptiontype ticketoptions taskname taskcontent taskcontentnew computeraccountname
 creationutctime previouscreationutctime details destinationportname sourcethreadid grantedaccess calltrace
 scriptblocktext scriptblockid messagenumber messagetotal path payload contextinfo hostname imageLoaded signature
 signaturestatus signed product company description sourcethreadid targetfilename querytype pipename pipeoperation
 rawaccesstargetdevice filedirectory executableinfo device startaddress startfunction startmodule destinationisIpv6
 sourceisIpv6 servicestartname objectguid objectvalue oldvalue newvalue ticketoptions
 """.lower().split()) - {"hostname"}


def number(value, maximum):
    if type(value) is int:
        n = value
    elif isinstance(value,str) and 0 < len(value) <= 20 and value.isascii() and value.isdecimal():
        n = int(value)
    else:
        return ""
    return str(n) if 0 < n <= maximum else ""


def instant(value, native_utc=False):
    if not isinstance(value, str) or len(value) > 48:
        return ""
    try:
        clock = datetime.fromisoformat(value.upper().replace("Z", "+00:00"))
        if clock.tzinfo is not None:
            if native_utc and clock.utcoffset().total_seconds() != 0:
                return ""
            return value
        if native_utc and UTC_DATA.fullmatch(value):
            return value + "+00:00"
    except ValueError:
        pass
    return ""


def section(parent, key):
    child = parent.get(key)
    return child if isinstance(child, dict) else {}


def place(data, key, value):
    if not isinstance(value,(str,int,float,bool)):
        return True
    actual = str(value)
    if not actual or len(actual)>65536:
        return True
    if key in data and data[key] != actual:
        return False
    data[key] = actual
    return True


def sysmon_operands(eid, record):
    proc = section(record, "process")
    if eid in {"8", "10"}:
        yield "sourceimage", proc.get("executable")
        yield "sourceprocessid", proc.get("pid")
        yield "sourceprocessguid", proc.get("entity_id")
    elif eid in {"1","2","3","5","7","9","11","12","13","14","15","17","18","22","23","25","26","27","28","29"}:
        yield "image", proc.get("executable")
        yield "processid", proc.get("pid")
        yield "processguid", proc.get("entity_id")
    if eid == "1":
        parent = section(proc, "parent")
        yield "commandline", proc.get("command_line")
        yield "currentdirectory", proc.get("working_directory")
        yield "parentimage", parent.get("executable")
        yield "parentcommandline", parent.get("command_line")
        yield "parentprocessid", parent.get("pid")
        yield "parentprocessguid", parent.get("entity_id")
    elif eid == "3":
        for prefix in ("source","destination"):
            endpoint = section(record,prefix)
            yield prefix+"ip", endpoint.get("ip")
            yield prefix+"port", endpoint.get("port")
        yield "protocol", section(record,"network").get("transport")
    elif eid in {"6","7"}:
        yield "imageloaded", section(record,"file").get("path")
    elif eid in {"2","11","15","23","26","27","28","29"}:
        yield "targetfilename", section(record,"file").get("path")
    elif eid == "22":
        yield "queryname", section(section(record,"dns"),"question").get("name")


def windows_record(record, *, source_values=None):
    if "winlog" in record and "SourceModuleType" in record:
        return None
    nxlog = record.get("SourceModuleType") == "im_msvistalog"
    if nxlog:
        host, provider, channel = (record.get(k) for k in ("Hostname","SourceName","Channel"))
        eid, seq = record.get("EventID"), record.get("RecordNumber")
        pid, sid, activity = record.get("ExecutionProcessID"), record.get("UserID"), record.get("ActivityID")
        data = record
        stamp = instant(record.get("EventTime"))
    else:
        w = section(record,"winlog")
        if not w or section(record,"agent").get("type") != "winlogbeat":
            return None
        host, provider, channel = (w.get(k) for k in ("computer_name","provider_name","channel"))
        eid, seq = w.get("event_id"), w.get("record_id")
        pid, sid, activity = section(w,"process").get("pid"), section(w,"user").get("identifier"), w.get("activity_id")
        stamp = instant(w.get("time_created")) or instant(record.get("@timestamp"))
        data = section(w,"event_data")
    eid, seq = number(eid,65535), number(seq,2**64-1)
    if (not eid or not seq or not isinstance(host,str) or not HOST.fullmatch(host)
            or not isinstance(provider,str) or not PROVIDER.fullmatch(provider)
            or not isinstance(channel,str) or not PROVIDER.fullmatch(channel)):
        return None
    values = {}
    sysmon = (provider.casefold()=="microsoft-windows-sysmon"
              and channel.casefold()=="microsoft-windows-sysmon/operational")
    for k,v in data.items():
        if (isinstance(k,str) and (k.casefold() in PAYLOAD_FIELDS or (sysmon and k.casefold()=="utctime"))
                and not place(values,k.casefold(),v)):
            return None
    if sysmon and "utctime" in values:
        observed_utc = instant(values["utctime"], native_utc=True)
        if observed_utc:
            stamp = stamp or observed_utc
        else:
            del values["utctime"]
    if not nxlog and sysmon:
        for key,value in sysmon_operands(eid, record):
            if not place(values,key,value):
                return None
    if not nxlog and provider.casefold()=="microsoft-windows-powershell" and eid=="4104":
        ps = section(record,"powershell")
        document = section(ps,"file")
        for key,source,name in (("scriptblocktext",document,"script_block_text"),("scriptblockid",document,"script_block_id"),
                                ("messagenumber",ps,"sequence"),("messagetotal",ps,"total")):
            if not place(values,key,source.get(name)):
                return None
    original = values.get("commandline","")
    fields = {name:value[:8192].casefold() for name,value in values.items()}
    fields.update(provider=provider.casefold(),channel=channel.casefold(),computer=host.casefold(),eventid=eid,eventrecordid=seq)
    if stamp:
        fields["systemtime"]=stamp
    if execution := number(pid,2**32-1):
        fields["executionprocessid"]=execution
    if isinstance(sid,str) and SID.fullmatch(sid):
        fields["systemuserid"]=sid.casefold()
    if isinstance(activity,str) and re.fullmatch(r"\{?[a-fA-F0-9-]{36}\}?",activity):
        fields["systemactivityid"]=activity.casefold()
    if source_values is not None:
        # The verified native payload may contain more publisher-specific columns
        # than the core detector uses. Keep original case for upstream SQL.
        for name, value in data.items():
            if isinstance(name, str) and len(name) <= 64 and type(value) in (int, str, bool):
                folded = name.casefold()
                value = str(value)
                if 0 < len(value) <= 8192:
                    if folded in source_values and source_values[folded] != value:
                        source_values[folded] = None
                    else:
                        source_values[folded] = value
        source_values.update({name: value for name, value in values.items() if len(value) <= 8192})
        source_values.update(provider_name=provider, channel=channel, eventid=eid, computer=host)
    return fields, original
