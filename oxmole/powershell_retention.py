"""Prototype: preserve a bounded set of weak script rows across native hosts, streams and operations."""
from collections import defaultdict
from hashlib import blake2b
from heapq import heapify, heappop, heappush, heapreplace
import re

TOKEN=re.compile(r'''(?P<space>[ \t\r]+)|(?P<newline>\n)|(?P<block><\#[\s\S]*?\#>)|(?P<comment>\#[^\n]*)|(?P<single>'(?:''|[^'])*')|(?P<double>"(?:`[\s\S]|""|[^"`])*")|(?P<word>[^\s'"\#`{}();=|<>&]+)|(?P<other>[\s\S])''')
PARAM=re.compile(r'-[A-Za-z][A-Za-z0-9]*\Z')
WANTED={'compress-archive':('local archive statement',{'source':{'path','literalpath'},'destination':{'destinationpath'}}),
        'invoke-command':('remote PowerShell statement',{'remote':{'computername','session'},'body':{'scriptblock','filepath'}})}
VARIABLE=re.compile(r'\$[a-z_][a-z0-9_]*\Z')
DOCUMENT_GLOB=re.compile(r'\*\.(docx?|xlsx?|pptx?|pdf|txt|csv)\b')

def statement_view(event):
    f=event.fields
    if event.event_id!='4104' or f.get('provider')!='microsoft-windows-powershell' or f.get('channel')!='microsoft-windows-powershell/operational' or (f.get('messagenumber'),f.get('messagetotal'))!=('1','1'):return None
    text=f.get('scriptblocktext','')
    if not text or len(text)>=8192 or not any(k in text for k in WANTED):return None
    # Decline here strings and unsupported quoting rather than interpreting any of their text.
    if re.search(r'''@["']\s*\r?\n''',text):return None
    cmds=[];statement=[];depth=0;bindings={};remote_body=False
    def finish():
        if not statement or statement[0][0]!='word':return
        # Link a variable in the same logged block, never an unrelated text occurrence or a later assignment.
        if len(statement)>2 and VARIABLE.fullmatch(statement[0][1]) and statement[1][1]=='=':
            variable=statement[0][1];bindings.pop(variable,None)
            flags={v for k,v in statement[2:] if k=='word' and PARAM.fullmatch(v)}
            if {'-path','-include','-recurse'}<=flags and statement[2] in {('word','get-childitem'),('word','childitem')}:
                # Count public file type selectors only within Include's own argument list.
                pos=next(i for i,t in enumerate(statement) if t==('word','-include'));types=set()
                for k,v in statement[pos+1:]:
                    if k=='word' and PARAM.fullmatch(v):break
                    for item in v.strip('"\'').split(','):
                        if token:=DOCUMENT_GLOB.fullmatch(item.strip()):types.add(token[1])
                if len(types)>=2:bindings[variable]='same earlier variable binding uses -Recurse and -Include with multiple document type selectors'
            return
        cmd=statement[0][1]
        if cmd not in WANTED:return
        if any(k=='word' and t in {'-?','-help','-whatif'} for k,t in statement[1:]):return
        _,required=WANTED[cmd];used={}
        for (kind,flag),(vkind,value) in zip(statement[1:],statement[2:]):
            if kind!='word' or not PARAM.fullmatch(flag):continue
            if flag[1:] in used:return
            if vkind=='double' and ('$(' in value or '`' in value):continue
            if vkind in {'single','double'} or vkind=='word' and not value.startswith('-') or flag=='-scriptblock' and value=='{':used[flag[1:]]=value
        if all(set(used).intersection(names) for names in required.values()):
            args=sorted(set(used).intersection(set.union(*required.values())))
            context=bindings.get(used.get('literalpath',used.get('path','')),'') if cmd=='compress-archive' else ''
            cmds.append([cmd,' '.join('-'+a for a in args),context])
    for match in TOKEN.finditer(text):
        kind,t=match.lastgroup,match[0]
        if kind=='block' and '<#' in t[2:-2]:return None
        if kind in {'space','comment','block'}:continue
        if kind=='other' and t in {'<','>','`','"',"'"}:return None
        if t=='{':
            if not depth:
                begins_remote=bool(statement and statement[0]==('word','invoke-command') and statement[-1]==('word','-scriptblock'))
                old=len(cmds);statement.append((kind,t));finish();remote_body=begins_remote and len(cmds)>old;statement=[]
            depth+=1;continue
        if t=='}':
            if not depth:return None
            depth-=1
            if not depth:statement=[('blocked','}')]
            continue
        if depth:
            if remote_body and kind!='newline':
                if depth==1 and kind=='word' and t in {'get-process','get-service'}:cmds[-1][2]='remote script block begins with '+t
                remote_body=False
            continue
        if kind=='newline' or t in {';','|'}:finish();statement=[];continue
        statement.append((kind,t))
    if depth:return None
    finish()
    if not cmds:return None
    # No original operands, executable command text, identity or addresses enter the review view.
    cmd,flags,context=next((c for c in cmds if c[2]),cmds[0]);category=WANTED[cmd][0]
    detail='Script block contains '+cmd+'; parameter names '+flags
    return category,(category,detail+('; '+context if context else '')),context


def review_packet(reviewer,lanes):
    """At most one extra lane and one row per command family. Existing screened anchors consume no extra slot."""
    prior={i for lane in lanes for i in lane.anchors};families={}
    for i,row in enumerate(reviewer.rows):
        if row.review_role!='qualified-powershell-statement' or i in prior or row.ident in reviewer.selected:continue
        family=row.review_group[-1];rank=(row.timestamp or 0,row.windows_event or (),row.host_identity)
        if family not in families or rank<families[family][0]:families[family]=(rank,i)
    return [item[1] for _,item in sorted(families.items())]

def number(value):return int.from_bytes(blake2b(value.encode('utf8','replace'),digest_size=16).digest(),'big')

class Retention:
    def __init__(self,limit=6000):
        self.limit=limit;self.groups={};self.sizes=[];self.used=0;self.seq=0

    def _refresh(self,group):
        bucket=self.groups.get(group)
        if bucket:heappush(self.sizes,(-len(bucket),*group))
        if len(self.sizes)>2*self.limit+16:
            self.sizes=[(-len(b),*g) for g,b in self.groups.items()];heapify(self.sizes)

    def offer(self,event,row,position,category):
        f=event.fields;scope=(event.path,f.get('computer',''),event.event_id,category)
        group=(number('\0'.join(scope)),*scope)
        # A native record number, provider, timestamp and content stay stable under physical ID remapping.
        key='\0'.join((*scope,f.get('eventrecordid',''),str(event.timestamp),f.get('scriptblockid',''),row.activity[0],row.activity[1]))
        priority=number(key);self.seq+=1
        item=(-priority,row.ident,self.seq,position,row);bucket=self.groups.get(group,[])
        if self.used>=self.limit:
            while self.sizes:
                n,*g=self.sizes[0];g=tuple(g)
                if g in self.groups and -n==len(self.groups[g]):break
                heappop(self.sizes)
            # Seats are allocated round-robin among strata; ties favor a stable source-derived priority.
            # For equal counts the group with the lower stable hash loses the tied seat.
            worst_n=-self.sizes[0][0];worst=tuple(self.sizes[0][1:])
            if (len(bucket)+1, -group[0]) >= (worst_n,-worst[0]):
                if bucket and priority < -bucket[0][0]:heapreplace(bucket,item)
                return
            heappop(self.groups[worst]);self.used-=1
            if not self.groups[worst]:del self.groups[worst]
            self._refresh(worst)
        if not bucket:self.groups[group]=bucket
        heappush(bucket,item);self.used+=1;self._refresh(group)

    def restore(self,rows):
        # Existing collector references and stream order are preserved, including when total rows fit.
        chosen=sorted((item[3],item[2],item[-1]) for bucket in self.groups.values() for item in bucket)
        if not chosen:return
        merged=[];prev=0
        for pos,_,r in chosen:
            merged.extend(rows[prev:pos]);merged.append(r);prev=pos
        merged.extend(rows[prev:]);rows[:]=merged
