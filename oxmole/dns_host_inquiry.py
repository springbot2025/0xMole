"""Review source-verified host-information inquiries in passive Zeek data."""
from __future__ import annotations

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass
from hashlib import blake2s
from ipaddress import IPv6Address, ip_address
from math import isfinite
import re

from .connection_context import _network_address, _safe_uid
from .event import zeek_sensor
from .network_scan_context import WINDOW
from .network_echo_services import FOLLOWUP_SECONDS, _periodic

MAX_KEYS = 262144
LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',re.ASCII)


def _name(value):
    if not isinstance(value,str) or not value or len(value)>254:
        return ''
    name=value.removesuffix('.').lower()
    labels=name.split('.')
    return name if len(labels)>=2 and all(LABEL.fullmatch(x) for x in labels) else ''


def _reverse(name):
    parts=name.split('.')
    try:
        if parts[-2:]==['in-addr','arpa'] and len(parts)==6:
            return _network_address(str(ip_address('.'.join(reversed(parts[:4])))))
        if parts[-2:]==['ip6','arpa'] and len(parts)==34 and all(re.fullmatch('[0-9a-f]',v) for v in parts[:32]):
            return _network_address(str(IPv6Address(int(''.join(reversed(parts[:32])),16))))
    except ValueError:
        pass
    return ''


@dataclass(frozen=True,slots=True)
class Entry:
    ident: str
    uid: str
    at: float
    route: tuple
    action: str
    object: str = ''
    answer: str = ''
    value_count: int = 0
    duration: float = 0.0
    native_meta: tuple = ()


def _base(event, raw):
    uid=raw.get('uid')
    if type(uid) is not str or not 1<=len(uid)<=90 or not uid.isascii() or not _safe_uid(uid) or uid in {'-','null'}:
        return None
    if (raw.get('proto')!='udp' or str(raw.get('ip_proto',17))!='17'
            or event.timestamp is None or not isfinite(event.timestamp)):
        return None
    at=raw.get('ts')
    if type(at) not in (int,float) or at!=event.timestamp:
        return None
    a=_network_address(raw.get('id.orig_h',''))
    b=_network_address(raw.get('id.resp_h',''))
    x,y=raw.get('id.orig_p'),raw.get('id.resp_p')
    if (not a or not b or a==b or (':' in a)!=(':' in b) or a=='255.255.255.255' or b=='255.255.255.255'
            or type(x)!=int or type(y)!=int or not 1<=x<=65535 or not 1<=y<=65535):
        return None
    return uid,at,(zeek_sensor(event),a,x,b,y)


def _dns(ident,base,r):
    uid,at,route=base
    kind=(r.get('qtype'),r.get('qtype_name'))
    query=_name(r.get('query'))
    if (not query or type(r.get('qclass'))!=int or r.get('qclass')!=1 or r.get('qclass_name')!='C_INTERNET'
            or type(r.get('rcode'))!=int or r.get('rcode')!=0 or r.get('rcode_name')!='NOERROR' or r.get('TC') is not False
            or r.get('rejected') is not False or type(r.get('trans_id'))!=int or not 0<=r['trans_id']<=65535):
        return None
    answers=r.get('answers',[])
    if (not isinstance(answers,list) or len(answers)>32 or
            any(type(a)!=str or len(a)>512 for a in answers)):
        return None
    if kind==(12,'PTR'):
        target=_reverse(query)
        if not target or r.get('AA') is not True or len(answers)!=1 or not (answered:=_name(answers[0])):
            return None
        return Entry(ident,uid,at,route,'ptr',target,answered,1,native_meta=(r['trans_id'],))
    if kind==(13,'HINFO'):
        # The generic answers vector does not identify the RR type of each value.
        fingerprint=blake2s(repr(answers).encode('utf8','replace'),digest_size=8).digest()
        return Entry(ident,uid,at,route,'hinfo',query,value_count=len(answers),native_meta=(r['trans_id'],fingerprint))
    return None


def _connection(ident,base,r):
    uid,at,route=base
    if (r.get('local_orig') is not False or r.get('local_resp') is not True
            or any(type(r.get(k))!=int for k in ('missed_bytes','orig_pkts','resp_pkts'))
            or r.get('missed_bytes')!=0 or r.get('orig_pkts')!=1 or route[2]==route[4]):
        return None
    received=r.get('resp_pkts')
    service=r.get('service')
    if received==1:
        if (r.get('conn_state')!='SF' or r.get('history')!='Dd' or type(r.get('orig_bytes'))!=int
                or type(r.get('resp_bytes'))!=int or min(r['orig_bytes'],r['resp_bytes'])<1):
            return None
        duration=r.get('duration')
        if type(duration) not in (int,float) or not isfinite(duration) or duration<0:
            return None
        action='dns-flow' if service=='dns' else 'answered'
    elif received==0 and r.get('conn_state')=='S0' and r.get('history')=='D' and r.get('resp_bytes') in (None,0):
        duration=0
        action='unanswered'
    else:
        return None
    if action!='dns-flow' and service not in (None,'','-'):
        return None
    return Entry(ident,uid,at,route,action,duration=duration,native_meta=(r.get('orig_bytes'),r.get('resp_bytes')))


def _store(entries,key,entry):
    if key not in entries:
        entries[key]=entry
        return
    prev=entries[key]
    if prev is None or entry is None:
        entries[key]=None
        return
    # A second physical copy of one native record is interchangeable; contradictory metadata is not.
    if (prev.at,prev.route,prev.action,prev.object,prev.answer,prev.value_count,prev.duration,prev.native_meta)!=(
            entry.at,entry.route,entry.action,entry.object,entry.answer,entry.value_count,entry.duration,entry.native_meta):
        entries[key]=None
    elif entry.ident<prev.ident:
        entries[key]=entry


class DnsHostInquiry:
    def __init__(self):
        self.questions={}
        self.flows={}
        self.disabled=False

    def feed(self,ident,event,raw):
        if self.disabled or event.source!='zeek' or not event.path.endswith(('/dns.json','/conn.json')):
            return
        dns=event.path.endswith('/dns.json')
        if not dns and (raw.get('proto')!='udp' or raw.get('local_orig') is not False or raw.get('local_resp') is not True):
            return
        base=_base(event,raw)
        if base is None:
            return
        key=(base[2][0],base[0])
        if dns:
            # Keep an exclusion marker even for another question type before/after the question of interest.
            _store(self.questions,key,_dns(ident,base,raw))
        else:
            entry=_connection(ident,base,raw)
            _store(self.flows,key,entry)
        if len(self.questions)+len(self.flows)>MAX_KEYS:
            self.disabled=True
            self.questions.clear()
            self.flows.clear()

    def sequences(self):
        ptr=defaultdict(list)
        hinfo=defaultdict(list)
        later=defaultdict(lambda:defaultdict(list))
        for (sensor,uid),flow in self.flows.items():
            if not flow:
                continue
            _,client,_,server,port=flow.route
            if flow.action!='dns-flow':
                later[(sensor,client,server)][port].append(flow)
                continue
            q=self.questions.get((sensor,uid))
            if q is None or q.route!=flow.route or not flow.at<=q.at<=flow.at+flow.duration+0.000001:
                continue
            if q.action=='ptr':
                ptr[(sensor,client,server,q.answer)].append((q,flow))
            else:
                hinfo[(sensor,client,server,q.object)].append((q,flow))
        sequences=[]
        for key,hs in hinfo.items():
            reverse=ptr.get(key,[])
            if len(reverse)!=1 or len(hs)!=1:
                continue
            p,pc=reverse[0]
            h,hc=hs[0]
            if not pc.at+pc.duration<=h.at<=p.at+WINDOW or h.uid==p.uid:
                continue
            ports=later.get((key[0],key[1],p.object),{})
            candidates=[]
            for port,observed in ports.items():
                if port==pc.route[4]:
                    continue
                observed.sort(key=lambda x:(x.at,x.uid))
                first=observed[0]
                if (not hc.at+hc.duration<first.at<=h.at+FOLLOWUP_SECONDS
                        or _periodic([o.at for o in observed])):
                    continue
                candidates.append(first)
            yes=sorted((c for c in candidates if c.action=='answered'),key=lambda x:(x.at,x.uid))
            no=sorted((c for c in candidates if c.action=='unanswered'),key=lambda x:(x.at,x.uid))
            silent_times=[c.at for c in no]
            for y in yes:
                idx=bisect_left(silent_times,y.at-WINDOW)
                if idx<len(no) and no[idx].at<=y.at+WINDOW:
                    if len({p.uid,h.uid,y.uid,no[idx].uid})==4:
                        sequences.append((p,pc,h,hc,y,no[idx]))
                        break
        return sequences

    def apply(self,rows,observation):
        sequences=self.sequences()
        if not sequences:
            return
        existing={row.ident:row for row in rows}
        for p,pc,h,hc,reply,silent in sequences:
            scope=blake2s(repr((p.route[0],p.uid,h.uid)).encode(),digest_size=8).hexdigest()
            group=('dns-host-information-inquiry',scope)
            descriptions=[
                (p,'dns','A PTR response supplied the exact name in the later HINFO question.'),
                (pc,'conn','One UDP DNS exchange; exact sensor, UID, endpoints and capture time match the PTR question.'),
                (h,'dns','The client queried HINFO for the name in the prior PTR answer. '+(
                  'No answer values were logged.' if h.value_count==0 else 'The response logged values without individual RR type attribution.')),
                (hc,'conn','One UDP DNS exchange; exact sensor, UID, endpoints and capture time match the HINFO question.'),
                (reply,'conn','A later independent UDP flow to the reverse-resolved address recorded one request and a reply.'),
                (silent,'conn','A later independent UDP flow to the reverse-resolved address on another port recorded one request and no reply.'),
            ]
            for item,kind,note in descriptions:
                row=existing.get(item.ident)
                if row is None:
                    row=observation(item.ident,item.at,'zeek','',kind,('DNS investigation',item.action),(),(),[],review_only=True)
                    rows.append(row)
                    existing[item.ident]=row
                if row.review_role or row.corroborated_signals:
                    continue
                alias=blake2s(repr((item.route[0],item.uid)).encode(),digest_size=8).hexdigest()
                row.review_keys+= (('dns-inquiry-native-uid',scope,alias),)
                row.review_group=group
                row.review_activity=('Passive DNS host-information inquiry',note)
                row.review_note=('Connection and DNS records sharing a UID are one transaction. '
                                 'This sequence can also occur in authorized inventory. No execution or compromise is logged.')
                if item in (p,h):
                    row.review_role='dns-host-information-question'
                    row.review_signals.append(('',72,'source-verified-dns-host-information-inquiry'))
                    other=h if item is p else p
                    row.witnesses=tuple(dict.fromkeys((*row.witnesses,other.ident,reply.ident,silent.ident)))
                elif item in (pc,hc):
                    row.review_role='dns-host-information-flow'
                    other=h if item is pc else p
                    row.witnesses=tuple(dict.fromkeys((*row.witnesses,other.ident,reply.ident,silent.ident)))
                else:
                    row.review_role='dns-host-information-service-context'


def same_question(row,peer):
    if not row.review_group or row.review_group[:1]!=('dns-host-information-inquiry',) or row.review_group!=peer.review_group:
        return False
    return bool({k for k in row.review_keys if k[:1]==('dns-inquiry-native-uid',)}
                .intersection(k for k in peer.review_keys if k[:1]==('dns-inquiry-native-uid',)))


def allowed_finding(row, tactic, citations):
    if row.review_role=='dns-host-information-service-context':
        return False
    if row.review_role not in {'dns-host-information-question','dns-host-information-flow'}:
        return True
    if tactic not in {'TA0043',''}:
        return False
    cited_roles={peer.review_role for peer in citations
                 if peer.ident in row.witnesses and peer.review_group==row.review_group and not same_question(row,peer)}
    return {'dns-host-information-question','dns-host-information-service-context'}<=cited_roles
