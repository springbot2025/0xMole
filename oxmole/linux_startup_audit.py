"""Correlate explicit startup configuration requests with independently observed audit effects."""

from pathlib import PurePosixPath
import re


UNIT = r"[A-Za-z0-9_][A-Za-z0-9_:@.-]{0,128}\.(?:service|timer|socket|path|target)"
ACCOUNT = r"[A-Za-z_][A-Za-z0-9_-]{0,31}\$?"
CONFIG = re.compile(
    r"/etc/(?:rc\.local|crontab|cron\.d/[A-Za-z0-9_-]+|profile\.d/[A-Za-z0-9_-]+\.sh|systemd/system/" + UNIT +
    r")|/var/spool/cron/(?:crontabs/)?" + ACCOUNT +
    r"|/(?:root|home/" + ACCOUNT + r")/(?:\.profile|\.bash_profile|\.bashrc|\.ssh/authorized_keys)")
ACTIVATION = re.compile(r"/etc/systemd/system/" + UNIT + r"\.(?:wants|requires)/(" + UNIT + r")")
RELATIVE = re.compile(r"(?:[A-Za-z0-9_.:@-]+/)*[A-Za-z0-9_.:@-]+")
VOLATILE = ("/tmp/", "/var/tmp/", "/dev/shm/")
ROOTS = {"startup-file-replaced", "startup-file-write-open", "startup-live-inode", "unit-enable-request", "unit-activation-link"}
TRUSTED = {"/bin", "/usr/bin", "/usr/sbin", "/sbin"}


def startup_path(name):
    return CONFIG.fullmatch(name) or ACTIVATION.fullmatch(name)


def relative_candidate(name):
    # A relative path is resolved only with an unambiguous directory from the same syscall.
    if not RELATIVE.fullmatch(name) or any(c in {".", ".."} for c in name.split("/")):
        return False
    return (name.startswith(("crontabs/", ".ssh/", "systemd/system/", "cron.d/")) or
            "/" not in name or ".wants/" in name or ".requires/" in name)


def startup_operation(call, image, sysrow, roles):
    tool = PurePosixPath(image)
    if call == "exec":
        execs = roles["EXECVE"]
        if len(execs) != 1 or not execs[0].data:
            return
        args = execs[0].data
        named = PurePosixPath(args[0]).name
        normal = str(tool.parent) in TRUSTED
        editor = normal and (named == tool.name and named in {"vi", "vim", "nvim", "nano", "emacs"} or
                             named in {"vi", "vim"} and tool.name in {"vim.basic", "vim.tiny", "vim.nox"})
        if named != tool.name and not editor:
            return
        parts = (sysrow, execs[0])
        if normal and named == "crontab" and args[1:] == ("-e",):
            return "cron-edit-request", "", parts, "requested an interactive edit of the user's crontab"
        if normal and named == "systemctl" and len(args) == 3 and args[1] == "enable":
            arg = args[2]
            if arg.startswith(VOLATILE):
                unit = PurePosixPath(arg)
                if ".." in unit.parts or str(unit) != arg or not re.fullmatch(UNIT, unit.name):
                    return
                return "unit-enable-request", unit.name, parts, arg
            unit = arg if "." in arg else arg + ".service"
            if re.fullmatch(UNIT, unit):
                return "unit-enable-request", unit, parts, "unit by name"
        if len(args) < 2 or not CONFIG.fullmatch(args[-1]):
            return
        if editor and len(args) == 2 or normal and named == "tee" and args[1:-1] in {(), ("-a",), ("--append",)}:
            return "startup-edit-request", args[-1], parts, "explicit startup configuration edit requested"
        if len(args) == 2:
            return "startup-target-request", args[-1], parts, "explicit startup configuration operand"
        return

    if call not in {"open", "openat", "openat-cwd", "creat", "rename", "rename-dirfd", "symlink", "symlink-dirfd",
                    "metadata-set"}:
        return
    paths, removed, backups = [], [], []
    for row in roles["PATH"]:
        if not row.data:
            continue
        path, role, mode = row.data[:3]
        identity = row.data[3] if len(row.data) > 3 else ()
        if role not in {"CREATE", "NORMAL", "DELETE"}:
            continue
        sources = []
        if not path.startswith("/"):
            # *at syscalls can name files relative to a directory FD other than cwd.
            if call not in {"open", "openat-cwd", "creat", "rename", "symlink", "metadata-set"} or not relative_candidate(path.removesuffix("~")):
                continue
            cwds = roles["CWD"]
            if len(cwds) != 1 or not cwds[0].data:
                continue
            path = cwds[0].data.rstrip("/") + "/" + path
            sources = [cwds[0]]
        if call in {"symlink", "symlink-dirfd"} and role == "CREATE" and ACTIVATION.fullmatch(path):
            if re.fullmatch(r"012[0-7]{4}", mode):
                paths.append(("unit-activation-link", path, (sysrow, row, *sources), "new activation symlink"))
        elif CONFIG.fullmatch(path) and re.fullmatch(r"010[0-7]{4}", mode):
            if call.startswith("rename") and role == "CREATE":
                paths.append(("startup-file-replaced", path, (sysrow, row, *sources), "successful rename to active path"))
            elif call.startswith("rename") and role == "DELETE" and identity:
                removed.append((path, identity, row, sources))
            elif call == "metadata-set" and role == "NORMAL" and identity:
                paths.append(("startup-live-inode", path, (sysrow, row, *sources), "/".join(identity)))
            elif call in {"open", "openat", "openat-cwd", "creat"} and role in {"CREATE", "NORMAL"}:
                paths.append(("startup-file-write-open", path, (sysrow, row, *sources), "writable file descriptor opened"))
        elif call.startswith("rename") and role == "CREATE" and path.endswith("~") and identity:
            backups.append((path[:-1], identity, row))
    if len(paths) == 1:
        return paths[0]
    if not paths and len(removed) == len(backups) == 1:
        path, old_id, source, cwds = removed[0]
        backup_path, backup_id, destination = backups[0]
        if path == backup_path and old_id == backup_id:
            return "startup-file-rotated", path, (sysrow, source, destination, *cwds), "/".join(old_id)


def _earlier(a, b, seconds):
    return (0 < b.stamp - a.stamp <= seconds or b.stamp == a.stamp and int(a.key[-1]) < int(b.key[-1]))


def assess_startup(effect, actors, operators):
    if not re.fullmatch(r"(?:pts/?[0-9]+|tty[0-9]+)", effect.tty):
        return
    same = [a for a in actors[effect.actor] if a.image == effect.image and a.parent == effect.parent and
            a.euid == effect.euid and a.tty == effect.tty and _earlier(a, effect, 600)]
    if effect.operation == "startup-live-inode":
        old = [a for a in same if a.operation == "startup-file-rotated" and a.target == effect.target and
               _earlier(a, effect, 3)]
        if len(old) != 1:
            return
        edits = [a for a in same if a.operation == "startup-edit-request" and a.target == effect.target and
                 _earlier(a, old[0], 600)]
        before_device, before_inode = old[0].detail.split("/")
        after_device, after_inode = effect.detail.split("/")
        if len(edits) == 1 and before_device == after_device and before_inode != after_inode:
            return ("TA0003", False, "The editor moved the original configuration inode to a backup. A second "
                    "successful syscall observed a different regular-file inode at the original path on the same "
                    "device. The new contents are unverified.", [old[0], edits[0]])
    elif effect.operation in {"startup-file-replaced", "startup-file-write-open"}:
        requests = [a for a in same if a.operation in {"startup-target-request", "startup-edit-request"} and
                    a.target == effect.target or
                    a.operation == "cron-edit-request" and effect.operation == "startup-file-replaced" and
                    effect.target.startswith("/var/spool/cron/")]
        if len(requests) == 1:
            siblings = [a for a in actors[effect.actor] if a.operation in {"startup-file-replaced", "startup-file-write-open"}
                        and a.target == effect.target and a.parent == effect.parent and a.image == effect.image and
                        a.euid == effect.euid and a.tty == effect.tty and _earlier(requests[0], a, 600)]
            replacements = [a for a in siblings if a.operation == "startup-file-replaced"]
            if len(replacements or siblings) != 1 or (replacements or siblings)[0] is not effect:
                return
            note = ("The same process explicitly targeted the active configuration and " +
                    ("renamed a file into its final path." if effect.operation == "startup-file-replaced" else
                     "opened it with write access.") + " File contents and execution of a new entry are unverified.")
            return "TA0003", False, note, requests
    elif effect.operation == "unit-activation-link":
        basename = PurePosixPath(effect.target).name
        requests = [a for a in same if a.operation == "unit-enable-request" and a.target == basename and
                    a.detail.startswith(VOLATILE)]
        if len(requests) == 1 and effect.euid == "0":
            return ("TA0003", True, "Systemctl requested enablement of a unit from a temporary directory and "
                    "created the matching activation symlink. Service execution has not been observed.", requests)
    elif effect.operation == "unit-enable-request" and effect.detail == "unit by name" and effect.euid == "0":
        scope = (*effect.actor[:-1], "startup-session", effect.tty, effect.euid)
        config = "/etc/systemd/system/" + effect.target
        edits = [a for a in operators[scope] if a.operation == "startup-edit-request" and
                 a.target == config and a.actor != effect.actor and _earlier(a, effect, 300)]
        if len(edits) == 1:
            return ("TA0003", False, "A separate process in this privileged interactive login targeted this exact "
                    "unit file before systemctl requested enablement. Changed content and enablement are unverified.",
                    edits)
