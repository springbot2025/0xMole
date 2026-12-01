"""Lifecycle corroboration for eCAR Linux process evidence."""

from collections import defaultdict

from ..correlation import host, image, process_identity, same_account, timestamp


def local_launch_peers(launches):
    """Find distinct rare executables from one directory launched by the same shell."""
    groups = defaultdict(list)
    for event in launches:
        when = timestamp(event)
        machine = host(event)
        if machine and event.parent_process_key and when is not None:
            directory, _, program = image(event.raw.get("Image")).rpartition("/")
            groups[machine, event.parent_process_key, directory].append((when, program, event))
    peers = {}
    for group in groups.values():
        group.sort(key=lambda row: row[0])
        for i, (when, program, event) in enumerate(group):
            for j in range(i + 1, len(group)):
                later, other_program, other = group[j]
                if later - when > 3600:
                    break
                if program != other_program and same_account(event, other):
                    peers.setdefault(event.physical_id, other)
                    peers.setdefault(other.physical_id, event)
    return peers


def linux_process_exit(seed, index):
    """Return the first matching exit of an already corroborated process."""
    program = image(seed.raw.get("Image"))
    if (seed.event_type != "process" or seed.raw.get("SourceType") != "ecar"
            or not program.startswith("/")):
        return None
    identity, started = process_identity(seed), timestamp(seed)
    if identity is None or started is None:
        return None
    boundary = min(
        ((when, event.physical_id, event) for event in index.process[identity]
         if event.event_type in ("process", "process_exit")
         and (when := timestamp(event)) is not None and when > started),
        default=None,
        key=lambda item: item[:2],
    )
    if boundary is None:
        return None
    event = boundary[2]
    if (event.event_type == "process_exit" and event.raw.get("SourceType") == "ecar"
            and image(event.raw.get("Image")) == program
            and (not seed.raw.get("User") or not event.raw.get("User") or same_account(seed, event))):
        return event
    return None


def linux_tls_anchor(owner, index, eligible_ids):
    """Connect an independently corroborated endpoint to an exact Linux process lineage."""
    if (owner.event_type != "process" or owner.raw.get("SourceType") != "ecar"
            or not image(owner.raw.get("Image")).startswith("/")):
        return None
    child = owner
    for depth in range(4):
        if child.physical_id in eligible_ids:
            return child
        if depth == 3 or not child.parent_process_key:
            break
        machine = host(child)
        _, _, parent_guid = child.parent_process_key.rpartition(":")
        started = timestamp(child)
        if not machine or not parent_guid or started is None:
            break
        parents = [
            parent for parent in index.process[machine, parent_guid.lower()]
            if parent.event_type == "process" and parent.raw.get("SourceType") == "ecar"
            and image(parent.raw.get("Image")).startswith("/")
            and (parent_started := timestamp(parent)) is not None and parent_started <= started
        ]
        if len(parents) != 1 or not same_account(child, parents[0]):
            break
        parent = parents[0]
        if (exit_event := linux_process_exit(parent, index)) and timestamp(exit_event) < started:
            break
        child = parent
    return None
