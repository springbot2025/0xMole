"""Read structured mailbox records and correlate RFC message/reply identifiers in captured logs."""
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from email.utils import getaddresses, parsedate_to_datetime
from ipaddress import ip_address
import re


ADDRESS = re.compile(r"[A-Za-z0-9._%+'=-]{1,64}@[A-Za-z0-9.-]{1,190}")
MESSAGE_ID = re.compile(r"<([^<>@\s]{1,125})@([A-Za-z0-9.-]{1,125})>")
MIME = re.compile(r"[a-z0-9.+-]{1,64}/[a-z0-9.+-]{1,64}")
CTYPE = {"application/zip":"ZIP archive","application/x-zip-compressed":"ZIP archive",
         "image/png":"PNG image","image/jpeg":"JPEG image","application/pdf":"PDF document",
         "application/vnd.openxmlformats-officedocument.wordprocessingml.document":"word-processing document",
         "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":"spreadsheet",
         "application/octet-stream":"binary attachment"}
REMOVE = re.compile(r"\b(?:please |make sure (?:you )?|ensure (?:you )?|do not forget to |don.t forget to )?"
                    r"(?:delete|erase|destroy|purge)\s+(?:this|these|our|the|all)\s+"
                    r"(?:e-?mails?|messages?|correspondence|conversation|records?|evidence|traces?)\b")
REMOVE_THIS = re.compile(r"\b(?:you |please )?(?:delete|erase|destroy) this[.!?](?:\s|$)")
SECRET_REQUEST = re.compile(r"\b(?:send|provide|email|share|forward|reply with)\s+"
                            r"(?:(?:me|us)\s+)?(?:your|the)\s+(?:login password|password|one[- ]time (?:code|password)|"
                            r"verification code|recovery phrase|bank account (?:details|number))\b")
BANK_CHANGE = re.compile(r"\b(?:send|wire|transfer|redirect)\s+(?:the |your )?(?:payment|funds|balance)\s+"
                         r"to (?:a |the |our )?(?:new|different|updated) (?:bank )?account\b")
DISCLOSE = re.compile(r"\b(?:leak|publish|release|expose|disclose|go public|make .{1,30} public)\b")
PAY = re.compile(r"\b(?:pay(?:ment)?|wire|transfer (?:the )?(?:funds|money)|deposit|ransom|price|paid|up ?front)\b")
DEMAND = re.compile(r"\b(?:unless|or else|if you (?:do not|don.t|fail)|otherwise|in return|in exchange|if i go public)\b")
RESTRICTED = re.compile(r"\b(?:confidential|proprietary|classified|trade secrets?|competitor|internal[- ]only)\b")
OFFER = re.compile(r"\b(?:you (?:can )?name (?:your |the |a )?price|in (?:return|exchange)|"
                   r"(?:i|we)(?:['’]ll| (?:will|can)) (?:give|send|sell|provide|share) you)\b")
ORDINARY_OFFER = re.compile(r"\b(?:nda|non-disclosure agreement|nondisclosure agreement|job (?:postings?|openings?|offers?)|"
                            r"salary (?:range|negotiation)|publicly available|public (?:pricing|price list|information)|"
                            r"security (?:awareness|training)|contract negotiation)\b")
QUOTE = re.compile(r"^\s*(?:>|-----\s*(?:original|forwarded) message|on .{1,180} wrote:)",re.I)
FOOTER = re.compile(r"(?i)confidentiality notice|intended recipient|received (?:this|it) in error|"
                    r"if you are not the|privileged and confidential|unsubscribe|^--\s*$")
NOT_REQUEST = re.compile(r"\b(?:not|never|cannot|can.t|shouldn.t|don.t|won.t|mustn.t)\b[^.!?]{0,45}$|"
                         r"\b(?:example|manual|guideline|tutorial|policy|quote[sd]?)\b[^.!?]{0,65}$")


def plain(value,limit):
    return value if isinstance(value,str) and 0<len(value)<=limit and not any(c in value for c in '\r\n\0') else ''


def addr(value):
    text=plain(value,550)
    if not text:
        return ''
    parsed=getaddresses([text])
    if len(parsed)!=1 or not ADDRESS.fullmatch(parsed[0][1]):
        return ''
    local,domain=parsed[0][1].rsplit('@',1)
    return local+'@'+domain.casefold()


def msgid(value):
    match=MESSAGE_ID.fullmatch(plain(value,257))
    return match[1]+'@'+match[2].casefold() if match else ''


def clock(value):
    text=plain(value,100)
    try:
        parsed=datetime.fromisoformat(text) if re.match(r'^\d{4}-\d\d-\d\dT',text) else parsedate_to_datetime(text)
        if parsed and parsed.tzinfo is not None:return parsed.timestamp()
    except (ValueError,TypeError,OverflowError,OSError):
        pass
    return None


def instructions(lines,attachment):
    if not isinstance(lines,list) or len(lines)>400:return (),(),()
    parts=[]
    for line in lines[:80]:
        if not isinstance(line,str) or len(line)>4096:return (),(),()
        if QUOTE.match(line) or FOOTER.search(line):break
        parts.append(line)
    # A projection may have dropped blank lines. Only join visibly flowed continuations;
    # a hard line ending cannot tie an unrelated offer to a request on another line.
    segments=[]
    current=''
    for line in parts:
        if not line.strip():
            if current:segments.append(current)
            current=''
            continue
        current+=line
        if not line.endswith(' '):
            segments.append(current)
            current=''
    if current:segments.append(current)
    cues=[]
    literals=[]
    context=()
    for segment in segments:
        if len(segment)>12000:continue
        descriptions,phrases,terms=segment_requests(segment,attachment)
        for description in descriptions:
            if description not in cues:cues.append(description)
        # Keep the material request and the business terms from the very same segment.
        if terms and not context:
            literals=list(phrases);context=terms
        elif not context:literals.extend(phrases)
    return tuple(cues),tuple(literals[:2]),context


def segment_requests(original,attachment):
    text=original.lower()
    if len(text)!=len(original):return (),(),()
    cues=[]
    requests=[(m,'sender asks for removal of correspondence or the attached material') for m in REMOVE.finditer(text)]
    if attachment:
        requests.extend((m,'sender asks for removal of correspondence or the attached material') for m in REMOVE_THIS.finditer(text))
    requests.extend((m,'sender asks recipient to disclose a credential or financial detail') for m in SECRET_REQUEST.finditer(text))
    requests.extend((m,'sender asks recipient to redirect a payment to a different account') for m in BANK_CHANGE.finditer(text))
    literals=[]
    ordinary=ORDINARY_OFFER.search(text)
    for m,description in sorted(requests,key=lambda pair:pair[0].start()):
        if NOT_REQUEST.search(text[max(0,m.start()-90):m.start()]):continue
        if ordinary and description=='sender asks for removal of correspondence or the attached material':continue
        if description not in cues:cues.append(description)
        if len(literals)<2:
            literals.append(original[m.start():m.end()].strip().rstrip('.!?'))
    pay,restricted=PAY.search(text),RESTRICTED.search(text)
    if pay and DISCLOSE.search(text) and DEMAND.search(text) and not ordinary:
        cues.append('sender conditions disclosure on a payment')
    context=()
    if pay and restricted and OFFER.search(text) and not ordinary:
        cues.append('message discusses payment together with restricted or competitor information')
        if literals:
            context=tuple(original[m.start():m.end()] for m in sorted((pay,restricted),key=lambda m:m.start()))
    return tuple(cues),tuple(literals),context


def file_types(items,graph):
    if not isinstance(items,list) or len(items)>32:return ()
    result=[]
    for item in items:
        if not isinstance(item,dict):continue
        if graph and (item.get('@odata.type')!='#microsoft.graph.fileAttachment' or item.get('isInline') is True):continue
        name=plain(item.get('name' if graph else 'filename'),250)
        mime=plain(item.get('contentType' if graph else 'content_type'),130).casefold()
        size=item.get('size' if graph else 'bytes')
        if not name or '/' in name or '\\' in name or not MIME.fullmatch(mime) or type(size) is not int or not 0<size<=2**34:
            continue
        result.append(mime if mime in CTYPE else '')
    return tuple(result[:4])


@dataclass(frozen=True,slots=True)
class Message:
    ident:str
    scope:tuple
    stamp:float
    mid:str
    sender:str
    recipient:str
    role:str
    parent:str
    files:tuple
    cues:tuple
    request_literals:tuple
    context_terms:tuple
    server:str

    @property
    def owner(self):
        if self.role=='inbox':return self.recipient
        if self.role in {'sent','sent items'}:return self.sender
        return ''


def graph_address(item):
    info=item.get('emailAddress') if isinstance(item,dict) else None
    return addr(info.get('address')) if isinstance(info,dict) else ''


def parent_id(h):
    direct=plain(h.get('in-reply-to'),2048)
    refs=plain(h.get('references'),2048)
    parent=msgid(direct)
    if direct and not parent:return ''
    if refs:
        ids=[msgid(part) for part in refs.split()]
        if not ids or len(ids)>30 or not all(ids) or parent and parent!=ids[-1]:return ''
        return ids[-1]
    return parent


def server_address(value):
    try:
        return str(ip_address(plain(value,64)))
    except ValueError:
        return ''


def parse_mail(ident,event,r):
    if 'Message-ID' in r:
        mid=msgid(r['Message-ID'])
        sent,received=addr(r.get('From')),addr(r.get('To'))
        stamp=clock(r.get('Date'))
        folder=plain(r.get('mailbox'),80).casefold()
        path=plain(r.get('mailbox_path'),512).replace('\\','/').casefold()
        if path and (not path.endswith('/'+folder) or '..' in path.split('/')):return None
        parts=event.path.split('/')
        partition='/'.join(parts[:2]) if len(parts)>=3 and parts[0]=='data' else event.path
        scope=(partition if path else event.path, path.rpartition('/')[0])
        role=folder if folder in {'sent','sent items','inbox'} else 'recorded'
        h={'in-reply-to':r.get('In-Reply-To'),'references':r.get('References')}
        files=file_types(r.get('attachment_metadata'),False)
        text=r.get('text_lines')
    elif 'internetMessageId' in r:
        mid=msgid(r['internetMessageId'])
        sent=graph_address(r.get('from'))
        tos=r.get('toRecipients')
        received=graph_address(tos[0]) if isinstance(tos,list) and len(tos)==1 else ''
        if r.get('isDraft') is True:return None
        stamp=clock(r.get('sentDateTime') or r.get('receivedDateTime'))
        folder=plain(r.get('parentFolderId'),240).casefold()
        role='sent' if folder=='sentitems' else 'inbox' if folder=='inbox' else 'recorded'
        scope=event.path,'graph'
        hs=r.get('internetMessageHeaders',[])
        if not isinstance(hs,list) or len(hs)>160:return None
        h={}
        for item in hs:
            if not isinstance(item,dict):continue
            key=plain(item.get('name'),80).casefold()
            if key in {'in-reply-to','references'}:
                if key in h:return None
                h[key]=item.get('value')
        files=file_types(r.get('attachments'),True)
        body=r.get('uniqueBody') or r.get('body')
        text=None
        if (isinstance(body,dict) and str(body.get('contentType','')).casefold()=='text' and
                isinstance(body.get('content'),str) and len(body['content'])<=32000):
            text=body['content'].splitlines()
    else:
        return None
    if not (scope[0] and mid and sent and received and sent!=received and stamp is not None):return None
    cues,literals,context=instructions(text,files)
    return Message(ident,scope,stamp,mid,sent,received,role,parent_id(h),files,cues,literals,context,
                   server_address(r.get('smtp_server_ip')))


class MailboxEvidence:
    def __init__(self):
        self.messages={}
        self.envelopes=defaultdict(list)
        self.transactions=set()
        self.duplicates=set()
        self.count=0

    def feed(self,ident,event,record):
        if self.count>=32769:return
        if event.source=='zeek' and record.get('msg_id') and event.fields.get('zeek_type',event.path.split('/')[-1].split('.')[0])=='smtp':
            original=record.get('msg_id')
            mid=msgid(original)
            rcpt=record.get('rcptto')
            recipient=addr(rcpt[0]) if isinstance(rcpt,list) and len(rcpt)==1 else ''
            sender=addr(record.get('mailfrom'))
            server=server_address(record.get('id.resp_h'))
            reply=plain(record.get('last_reply'),512)
            uid=plain(record.get('uid'),80)
            depth=record.get('trans_depth')
            if (mid and recipient and sender and server and uid and type(depth) is int and depth>0 and
                    event.timestamp is not None and re.match(r'^250\b',reply)):
                key=mid,sender,recipient,server
                txn=event.path,server,uid,depth
                if txn in self.transactions:self.duplicates.add(txn)
                self.transactions.add(txn)
                self.envelopes[key].append((ident,event.timestamp,event.host,txn))
                self.count+=1
        elif event.source=='json' and (m:=parse_mail(ident,event,record)):
            key=m.scope,m.mid
            self.messages[key]=m if key not in self.messages else None
            self.count+=1

    def apply(self,rows,observation):
        if self.count>32768 or not self.messages:return
        valid=[m for m in self.messages.values() if m]
        # Scene-local ordinal aliases cannot be tested against an address dictionary.
        parties_seen=sorted({a for m in valid for a in (m.sender,m.recipient)})
        party_labels={address:'mailbox-party-'+str(i) for i,address in enumerate(parties_seen,1)}
        scope_labels={s:'mailbox-'+str(i) for i,s in enumerate(sorted({m.scope for m in valid}),1)}
        by_pair=defaultdict(list)
        linked=defaultdict(set)
        for m in valid:
            pair=m.scope,m.owner,tuple(sorted((m.sender,m.recipient)))
            by_pair[pair].append(m)
            parent=self.messages.get((m.scope,m.parent))
            if (parent and m.owner==parent.owner and (m.sender,m.recipient)==(parent.recipient,parent.sender)
                    and 0<=m.stamp-parent.stamp<=30*86400):
                linked[m.ident].add(parent.ident)
                linked[parent.ident].add(m.ident)
        by_id={r.ident:r for r in rows}
        def add(ident,stamp,host,kind,op,detail,group,rank,notes,witnesses=(),facts=()):
            if ident in by_id:return
            row=observation(ident,stamp,'zeek' if kind=='smtp' else 'json',host,kind,(op,detail),(),(),[],
                review_only=True,operation=op,review_signals=[('',rank,notes)],review_group=group,
                review_role='mail-evidence',review_note=notes,witnesses=tuple(sorted(witnesses)))
            if facts:
                row.direct_facts=facts
            by_id[ident]=row
            rows.append(row)
        for (scope,owner,parties),group in by_pair.items():
            anchors=[m for m in group if m.cues]
            if not anchors or len(group)>512:continue
            active={m.ident for m in anchors}
            direct_reply={other for m in anchors for other in linked[m.ident]}
            same_peer_attachments={m.ident for m in group if m.files and
                                   any(abs(m.stamp-a.stamp)<=7*86400 for a in anchors)}
            selected=active|direct_reply|same_peer_attachments
            for m in group:
                if m.ident not in selected:continue
                actor=party_labels[m.sender]
                peer=party_labels[m.recipient]
                object_name=', '.join(CTYPE.get(mime,'MIME attachment') for mime in m.files)
                op='mailbox sent item' if m.role in {'sent','sent items'} else 'mailbox received item' if m.role=='inbox' else 'mailbox message'
                facts=()
                if m.role in {'sent','sent items','inbox'} and m.request_literals:
                    facts=(('actor',actor),('operation',m.role),('arguments',m.request_literals[0]))
                    if m.context_terms:facts+=(('context',' | '.join(m.context_terms)),)
                obs='; '.join((*m.cues,*(('attachment: '+object_name,) if object_name else ()))) or 'header explicitly links this reply to its parent'
                witnesses=linked[m.ident]&selected
                envelope=[x for x in self.envelopes.get((m.mid,m.sender,m.recipient,m.server),())
                          if abs(x[1]-m.stamp)<=600 and x[3] not in self.duplicates] if m.server else []
                thread=('mail',scope_labels[scope],party_labels.get(owner,''),*(party_labels[a] for a in parties))
                if len(envelope)==1:
                    eid,et,eh,_=envelope[0]
                    add(eid,et,eh,'smtp','SMTP accepted transaction',actor+' to '+peer,thread,63,
                        'Message-ID, SMTP server and both envelope parties match the mailbox record.',(m.ident,))
                    witnesses=witnesses|{eid}
                detail=actor+' to '+peer+'; '+obs
                note='Headers and MIME describe a message, not opening, deletion, payment or recipient execution.'
                add(m.ident,m.stamp,scope_labels[scope],'mail',op,detail,thread,73 if m.cues else 65,note,
                    witnesses,facts)
