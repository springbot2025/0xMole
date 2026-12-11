"""Attribute outbound requests in captured Linux audit events to observed transport activity."""

from hashlib import blake2s
from ipaddress import ip_address
from pathlib import PurePosixPath
import re
from urllib.parse import urlsplit


CLIENTS = {"scp", "wget", "curl", "rclone", "dig"}
CONNECTORS = {"ssh", "wget", "curl", "rclone", "dig"}
TRANSFERS = {"outbound-file-request", "cloud-copy-request", "numbered-dns-query"}
SAFE_PATH = re.compile(r"[A-Za-z0-9_./+@=-]{1,512}")
DNS_CHUNK = re.compile(r"([0-9]{2,8})[-_]((?:[a-fA-F0-9]{2}){12,28})\.([a-zA-Z0-9.-]{1,190})")


def socket_peer(raw):
    """Only complete native little-endian sockaddr_in and sockaddr_in6 have these layouts."""
    if not isinstance(raw, str) or len(raw) not in {32, 56} or not re.fullmatch(r"[0-9a-fA-F]+", raw):
        return ""
    data = bytes.fromhex(raw)
    if data[:2] == b"\x02\x00" and len(data) == 16:
        address = ip_address(data[4:8])
    elif data[:2] == b"\x0a\x00" and len(data) == 28:
        address = ip_address(data[8:24])
    else:
        return ""
    port = int.from_bytes(data[2:4], "big")
    if not port or address.is_multicast or address.is_unspecified or address.is_loopback:
        return ""
    return f"[{address}]:{port}"


def _peer(name, port, *, public):
    try:
        address = ip_address(name)
    except ValueError:
        return ""
    if (not 0 < port <= 65535 or address.is_loopback or address.is_multicast or address.is_unspecified
            or address.is_link_local or public and not address.is_global):
        return ""
    return f"[{address}]:{port}"


def _personal_file(source, cwd):
    if not SAFE_PATH.fullmatch(source) or source.startswith("-") or ".." in source.split("/"):
        return ""
    path = PurePosixPath(source)
    if not path.is_absolute():
        if not cwd:
            return ""
        path = PurePosixPath(cwd) / path
    return str(path) if str(path).startswith(("/home/", "/root/", "/etc/")) else ""


def transfer_request(tool, argv, cwd):
    args = list(argv[1:])
    target = source = ""
    if tool == "dig":
        if len(args) < 3 or not args[0].startswith("@") or args[2].upper() not in {"A", "AAAA", "TXT"}:
            return None
        # Fingerprint label variation without decoding the contents.
        chunk = DNS_CHUNK.fullmatch(args[1])
        peer = _peer(args[0][1:], 53, public=False)
        if (not chunk or not peer or any(not a.startswith("+") for a in args[3:]) or
                any(not re.fullmatch(r"[A-Za-z0-9-]{1,63}", label) for label in chunk[3].split("."))):
            return None
        fingerprint = blake2s(chunk[2].lower().encode("ascii"), digest_size=8).hexdigest()
        return "numbered-dns-query", peer, (chunk[3].lower(), int(chunk[1]), fingerprint)
    if tool == "scp":
        if args[:1] in (["-r"], ["-p"]):
            args = args[1:]
        if len(args) != 2 or not (dest := re.fullmatch(r"(?:[\w.-]+@)?(\[[0-9A-Fa-f:]+\]|[0-9.]+):/[^\s]*", args[1])):
            return None
        source, target = args[0], _peer(dest[1].strip("[]"), 22, public=True)
    elif tool == "rclone":
        if len(args) != 3 or args[0] not in {"copy", "copyto"} or not re.fullmatch(r"[\w.-]+:[\w./-]+", args[2]):
            return None
        path = _personal_file(args[1], cwd)
        return ("cloud-copy-request", args[2].split(":", 1)[0], (path,)) if path else None
    elif tool in {"wget", "curl"}:
        urls, files = [], []
        args = iter(args)
        for arg in args:
            if arg.startswith(("https://", "http://")):
                urls.append(arg)
            elif tool == "wget" and arg.startswith("--post-file="):
                files.append(arg.partition("=")[2])
            elif tool == "curl" and arg in {"--upload-file", "-T", "--data-binary"}:
                value = next(args, "")
                if arg == "--data-binary":
                    if not value.startswith("@"):
                        return None
                    value = value[1:]
                files.append(value)
            elif (arg not in {"--delete-after", "--no-check-certificate", "--silent", "-s", "-S", "--show-error"}
                  and not re.fullmatch(r"--timeout=[1-9]\d{0,2}", arg)):
                return None
        if len(urls) != 1 or len(files) != 1:
            return None
        try:
            uri = urlsplit(urls[0])
            if not uri.hostname or uri.username is not None:
                return None
            port = uri.port
            target = _peer(uri.hostname, port if port is not None else (443 if uri.scheme == "https" else 80), public=True)
        except ValueError:
            return None
        source = files[0]
    path = _personal_file(source, cwd)
    return ("outbound-file-request", target, (path,)) if path and target else None


def dns_query_episodes(actions, actors, follows):
    groups = {}
    for action in actions:
        if action.operation == "numbered-dns-query":
            key = (*action.actor[:-1], action.parent, action.tty, action.euid, action.target, action.transfer[0])
            groups.setdefault(key, []).append(action)
    verdicts = {}
    for group in groups.values():
        run, fingerprints, processes = [], set(), set()
        reported = False
        for peer in sorted(group, key=lambda s: (s.stamp, int(s.key[-1]))):
            sockets = [s for s in actors[peer.actor] if s.operation == "observed-connect" and
                       s.parent == peer.parent and s.image == peer.image and s.tty == peer.tty and
                       s.euid == peer.euid and s.target == peer.target and follows(peer, s, 2)]
            if (len(sockets) != 1 or run and (peer.transfer[1] != run[-1][0].transfer[1]+1 or
                    peer.stamp - run[-1][0].stamp > 2 or peer.actor in processes)):
                run, fingerprints, processes = [], set(), set()
                reported = False
            if len(sockets) != 1:
                continue
            run.append((peer, sockets[0]))
            fingerprints.add(peer.transfer[2])
            processes.add(peer.actor)
            if not reported and len(fingerprints) >= 5 and peer.stamp - run[0][0].stamp <= 15:
                edges = [run[0][1], run[1][0], peer, sockets[0]]
                note = ("Consecutive numbered query operands contain distinct encoded chunks. Each process "
                        "connected to the same DNS resolver. Delivery beyond that resolver is unverified.")
                verdicts[run[0][0].key] = "TA0010", True, note, edges
                reported = True
    return verdicts


def transfer_verdict(action, actors, children, follows, credential_store):
    own = actors[action.actor]
    via_ssh = action.image.rsplit("/", 1)[-1] == "scp"
    peers = children[action.actor] if via_ssh else own
    connections = []
    for peer in peers:
        if (peer.operation != "observed-connect" or peer.tty != action.tty or peer.euid != action.euid
                or not follows(action, peer, 10)):
            continue
        if via_ssh:
            if peer.image not in {"/bin/ssh", "/usr/bin/ssh"}:
                continue
        elif peer.image != action.image or peer.parent != action.parent:
            continue
        if action.operation == "cloud-copy-request":
            # The cloud remote is a configuration alias. Only establish that the same client connected out.
            if not peer.target.endswith("]:443") or not ip_address(peer.target[1:].partition("]")[0]).is_global:
                continue
        elif peer.target != action.target:
            continue
        if any(later.key != action.key and later.operation in TRANSFERS and
               follows(action, later, 10) and follows(later, peer, 10) for later in own):
            continue
        connections.append(peer)
    if not connections or len({(p.actor, p.target) for p in connections}) != 1:
        return None
    matched = min(connections, key=lambda p: (p.stamp, int(p.key[-1])))
    strong = action.operation == "outbound-file-request" and credential_store(action.transfer[0])
    if not strong and not re.fullmatch(r"(?:pts/?\d+|tty\d+)", action.tty):
        return None
    note = ("An outbound file request has a matching connected transport. "
            if action.operation == "outbound-file-request" else
            "A named cloud copy request and a public TLS connection were observed from the same client. ")
    return "TA0010", strong, note + "Transferred bytes, receipt and authorization are unknown.", [matched]
