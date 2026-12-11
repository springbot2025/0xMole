"""Bounded read-only triage of original records outside existing investigation packets."""

from collections import Counter, defaultdict
from itertools import chain


MATERIAL_KINDS = {"process", "file", "flow", "registry", "12", "13", "14", "auth", "audit",
                  "http", "files", "dns", "ssl", "conn", "service", "bash", "web", "syslog", "shell",
                  "process_access", "unclassified","pe","smtp","dce_rpc"}
NATIVE_RELATIONS = {"process-effect", "write-execute", "parent-child", "socket-connection",
                    "connection-protocol", "http-response-file", "verified-action-context",
                    "process-permitted-socket", "same-native-performer", "created-file-read",
                    "analyzed-portable-executable","mail-attachment-record","rpc-on-observed-connection"}


def _transport(row):
    return row.activity[0].rpartition("state=")[2] if row.kind == "conn" else ""

def sparse_operation_packets(reviewer, lanes):
    """Show the remaining explicit native actions in a small scene, without implying relationships."""
    if len(reviewer.rows)>128:
        return []
    visible={i for lane in lanes for i,_ in reviewer.frame(lane,"screen")[1].values()}
    groups=defaultdict(list)
    for i,row in enumerate(reviewer.rows):
        if (i not in visible and row.ident not in reviewer.selected and
                (row.direct_facts or row.native_observation)):
            groups[row.source,row.host_identity or row.host,row.kind,row.operation].append(i)
    if not groups:
        return []
    chronology=lambda i:(reviewer.rows[i].timestamp is None,reviewer.rows[i].timestamp or 0,i)
    families=sorted((sorted(v,key=chronology) for v in groups.values()),key=lambda v:(len(v),chronology(v[0])))
    chosen=[]
    for pos in range(24):
        chosen.extend(v[pos] for v in families if pos<len(v))
        if len(chosen)>=24 or all(len(v)<=pos+1 for v in families):
            break
    chosen=sorted(chosen[:24],key=chronology)
    return [chosen[start:start+8] for start in range(0,len(chosen),8)]


def synthesis_packets(reviewer, lanes, limit):
    """Give a second investigator complementary material records from the same native scope."""
    if len(lanes)<2 or limit <= 0:
        return []
    visible = [set(lane.indices) for lane in lanes]
    old = set().union(*visible)
    pools = defaultdict(list)
    candidates = range(len(reviewer.rows)) if len(reviewer.rows)<=128 else sorted(old)
    for i in candidates:
        r = reviewer.rows[i]
        if not (r.direct_facts or r.native_observation or r.corroborated_signals or r.review_signals or r.ident in reviewer.selected):
            continue
        scope = r.host_identity or r.host
        if not scope:
            scope = next((k[1] for k in r.keys if k[0]=="zeek"),"")
        if scope:
            pools[r.source,scope].append(i)

    packets=[]
    for indices in sorted(pools.values(), key=lambda v:(-sum(bool(reviewer.rows[i].direct_facts) for i in v),-len(v))):
        indices_set=set(indices)
        lane_slices={frozenset(indices_set & group) for group in visible if indices_set & group}
        if len(lane_slices)<2 or any(indices_set<=group for group in visible):
            continue
        types=defaultdict(list)
        for i in indices:
            r=reviewer.rows[i]
            types[r.kind,r.operation,r.review_role, r.ident in reviewer.selected].append(i)
        for group in types.values():
            group.sort(key=lambda i:(-reviewer.rows[i].score,reviewer.rows[i].timestamp or 0,reviewer.rows[i].ident))
        chosen=[]
        groups=sorted(types.values(),key=lambda g:(not bool(reviewer.rows[g[0]].direct_facts),len(g)))
        for pos in range(12):
            chosen.extend(g[pos] for g in groups if pos<len(g))
            if len(chosen)>=12:
                break
        chosen=chosen[:12]
        if any(set(chosen)<=group for group in visible):
            continue
        packets.append(sorted(chosen,key=lambda i:(reviewer.rows[i].timestamp is None,reviewer.rows[i].timestamp or 0,i)))
        if len(packets)==limit:
            break
    return packets


def _large_candidates(rows, covered, selected):
    """Sample diverse original operations before graph lookups on high-volume inputs."""
    buckets = {}
    for i, row in enumerate(rows):
        if i in covered or row.ident in selected:
            continue
        if not any(row.activity) or row.review_role and row.review_role != "source-observation" and not row.direct_facts:
            continue
        observation = row.review_role == "source-observation"
        if not observation and not row.direct_facts and not row.native_observation and row.kind != "conn" and (
                row.kind not in MATERIAL_KINDS or not (row.keys or row.native_actor or row.native_parent)
                or row.timestamp is None):
            continue
        # Generic collector actions are already capped per schema. For native
        # rows the parser-controlled kind bounds the number of graph lookups.
        key = (row.source, row.kind, row.operation if observation else "", _transport(row))
        when = (row.timestamp or 0, row.activity, row.ident)
        outbound = inbound = 0
        if row.kind == "conn":
            words = row.activity[1].split(None, 3)
            if len(words) >= 3 and words[1].startswith("out=") and words[2].startswith("in="):
                sent, received = words[1][4:], words[2][3:]
                if sent.isdecimal() and received.isdecimal() and len(sent) <= 19 and len(received) <= 19:
                    outbound, inbound = int(sent), int(received)
        ranks = (when, when, (outbound - inbound, when), (inbound - outbound, when))
        if key not in buckets:
            buckets[key] = [(rank, i) for rank in ranks]
            continue
        values = buckets[key]
        for slot, rank in enumerate(ranks):
            previous = values[slot][0]
            if (slot == 0 and rank < previous) or (slot != 0 and rank > previous):
                values[slot] = rank, i
    candidates = dict.fromkeys(i for _, i in chain.from_iterable(buckets.values()))
    wanted = {rows[i].ident for i in candidates}
    counts = Counter(row.ident for row in rows if row.ident in wanted)
    return [i for i in candidates if counts[rows[i].ident] == 1]


def survey_packets(reviewer, used, limit):
    """Cover multiple original operations per source, with exact links retained inside each screen."""
    if limit <= 0:
        return []
    large = len(reviewer.rows) > 512
    # Existing investigators can already trace these connected components.
    # Reserve extra screens for actions they cannot reach from their seeds.
    covered = set(used)
    frontier = [] if large else list(covered)
    while frontier:
        i = frontier.pop()
        for j, rel in reviewer.neighbors(i).items():
            if j not in covered and rel in NATIVE_RELATIONS and reviewer.supports(i,j,rel):
                covered.add(j)
                frontier.append(j)
    scopes = defaultdict(list)
    candidates = (_large_candidates(reviewer.rows, covered, reviewer.selected) if large
                  else range(len(reviewer.rows)))
    for i in candidates:
        r = reviewer.rows[i]
        fallback = r.kind == "conn" or r.review_role == "source-observation" or bool(r.direct_facts or r.native_observation)
        if (i in covered or r.ident in reviewer.selected or r.kind not in MATERIAL_KINDS and not r.direct_facts
                or r.review_role and not fallback or r.timestamp is None and not fallback or not any(r.activity)):
            continue
        endpoints = {j for j, rel in reviewer.neighbors(i).items()
                     if j not in covered and rel in NATIVE_RELATIONS and reviewer.supports(i, j, rel)}
        if not endpoints and not fallback:
            continue
        # Preserve two material observations together. Prefer a different kind
        # of action in the same screen to more mirrors of the same event.
        j = min(endpoints, key=lambda j: (j in used, reviewer.rows[j].kind == r.kind,
                              abs((reviewer.rows[j].timestamp or 0)-(r.timestamp or 0)),
                              reviewer.rows[j].ident)) if endpoints else i
        scope = (r.host_identity or r.host, r.source, r.kind, r.operation, _transport(r))
        scopes[scope].append((r.timestamp or 0, r.ident, i, j))
    if not scopes:
        return []
    groups = [[] for _ in range(limit)]
    for values in scopes.values():
        values.sort()
    seen = set()
    fingerprints = set()
    order = sorted(scopes, key=lambda key: (not any(i != j for _, _, i, j in scopes[key]),
                                            len(scopes[key]), key))
    for round_no in range(12):
        for scope in order:
            choices = scopes[scope]
            if round_no >= len(choices):
                continue
            _, _, i, j = choices[round_no]
            r = reviewer.rows[i]
            shape = (scope, r.activity, reviewer.rows[j].kind)
            if (i in seen and j in seen) or shape in fingerprints:
                continue
            group = min(groups, key=len)
            if len(group) >= 12:
                return [g for g in groups if g]
            additions = [x for x in dict.fromkeys((i, j)) if x not in group]
            if len(group) + len(additions) > 12:
                continue
            group.extend(additions)
            seen.update((i,j))
            fingerprints.add(shape)
    return [g for g in groups if g]
