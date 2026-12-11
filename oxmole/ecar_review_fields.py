"""Source-native eCAR observations for review of sparse records. These are not verdicts."""
from hashlib import sha256
from ipaddress import ip_address
import ntpath
import re

from .ecar_identity import _uuid
from .review_text import redact


NAME = re.compile(r"[A-Za-z0-9._() -]{1,100}")
DEVICE_ROOT = re.compile(r"^\\Device\\HarddiskVolume[0-9]+\\",re.I)
OPAQUE = re.compile(r"[A-Za-z0-9_-]{28,}|\b(?:gh[pousr]_|sk-|AKIA|ASIA)[A-Za-z0-9_-]{8,}",re.I)
SECRET_NAME = re.compile(r"(?:^|[^a-z0-9])(?:passw(?:or)?d|bearer|authorization|api[-_]?key|token|"
                         r"client[-_]secret|access[-_]key)[_. -]+[a-z0-9_-]{4,}",re.I)
OPERATIONS = {('PROCESS','OPEN'), ('FILE','READ'), ('FILE','RENAME'), ('FLOW','START')}


def _name(value,*,image=False):
    """A recorded image may be just an executable basename. File operands require a native path."""
    if not isinstance(value,str) or not 1<=len(value)<=1024 or not value.isprintable():return ''
    path=value.removeprefix('\\\\?\\')
    bare_image=image and ntpath.basename(path)==path and path.lower().endswith('.exe')
    if not (bare_image or ntpath.isabs(path) or DEVICE_ROOT.match(path)) or any(c in path for c in '@?#%=&;<>"|') or '://' in path or '..' in re.split(r'[\\/]',path):return ''
    base=ntpath.basename(path)
    if not NAME.fullmatch(base) or base in {'.','..'} or base!=base.strip(' ') or OPAQUE.search(base) or SECRET_NAME.search(base) or redact(base)!=base:return ''
    return base


def _endpoint(address,port):
    if not isinstance(address,str) or len(address)>45 or '%' in address:return ''
    if type(port) not in {str,int} or not re.fullmatch(r'[0-9]{1,5}',str(port)) or not 1<=int(port)<=65535:return ''
    try:ip=ip_address(address)
    except ValueError:return ''
    if ip.is_unspecified:return ''
    return f'[{ip}]:{port}' if ip.version==6 else f'{ip}:{port}'


def project(event,record):
    """Return (native operation, (recorded image, bounded detail)) for the review packet only."""
    if event.source!='ecar' or event.timestamp is None or not event.host or not event.path:return None
    hostname=record.get('hostname')
    if not isinstance(hostname,str) or not hostname.strip() or len(hostname)>253:return None
    obj,action=record.get('object'),record.get('action')
    if not isinstance(obj,str) or not isinstance(action,str):return None
    role=obj.upper(),action.upper()
    if role not in OPERATIONS or (obj.lower(),action.lower())!=(event.object_type,event.action):return None
    data=record.get('properties')
    if not isinstance(data,dict):return None
    # Normalization flattens properties. Nested metadata must never override a native event role or an identity.
    if any(k.lower() in {'id','object','action','objectid','actorid','hostname','timestamp','timestamp_ms'} for k in data if isinstance(k,str)):return None
    image=_name(data.get('image_path'),image=True)
    if not image:return None
    operation='ecar/'+obj.lower()+'/'+action.lower()
    if role==('PROCESS','OPEN'):
        native=record.get('objectID')
        target=_uuid(native.lower()) if isinstance(native,str) and len(native)==36 else ''
        ident='object-'+sha256((event.path+'\0'+event.host+'\0'+target).encode()).hexdigest()[:16] if target else 'unknown'
        detail=f'PROCESS OPEN; target object={ident}; target image and access rights unspecified'
    elif obj.upper()=='FILE':
        old=_name(data.get('file_path'))
        if not old:return None
        if action.upper()=='RENAME':
            new=_name(data.get('new_path'))
            if not new:return None
            detail=f'FILE RENAME; source basename="{old}"; destination basename="{new}"'
        else:
            size=data.get('size')
            count=f'; size={size}' if type(size) in {int,str} and re.fullmatch(r'[0-9]{1,16}',str(size)) else ''
            detail=f'FILE READ; file basename="{old}"{count}'
    else:
        src=_endpoint(data.get('src_ip'),data.get('src_port'))
        dst=_endpoint(data.get('dest_ip'),data.get('dest_port'))
        proto=data.get('l4protocol');direction=data.get('direction')
        protocol={'6':'TCP','17':'UDP','tcp':'TCP','udp':'UDP'}.get(str(proto).lower()) if type(proto) in {int,str} else ''
        if not src or not dst or not protocol or not isinstance(direction,str) or direction.lower() not in {'inbound','outbound'}:return None
        detail=f'FLOW START; {direction.lower()} {protocol}; src={src}; dst={dst}'
    return operation,(image,detail)
