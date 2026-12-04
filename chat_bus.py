#!/usr/bin/env python3
"""Lightweight local group-chat bus for multi-agent CLI windows (GLM / Kimi / Gemini / User).

Usage examples:
  python chat_bus.py post --from user --to all --msg "开始讨论 v4 方案"
  python chat_bus.py post --from glm --to kimi --msg "@kimi 看一下 runner.py"
  python chat_bus.py wait --me kimi --timeout 180
  python chat_bus.py check --me gemini
  python chat_bus.py history --last 10
  python chat_bus.py stop --reason "先暂停，开始写代码"
  python chat_bus.py resume --max-rounds 12
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BUS_DIR = ROOT / ".chat_bus"
MSG_FILE = BUS_DIR / "messages.jsonl"
STATE_FILE = BUS_DIR / "state.json"
LOCK_FILE = BUS_DIR / ".lock"
MD_FILE = ROOT / "docs" / "group_chat.md"

KNOWN_TARGETS = {"glm", "kimi", "gemini", "gpt", "user", "all"}
MENTION_RE = re.compile(r"@([a-zA-Z0-9_-]+)")


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


@contextlib.contextmanager
def file_lock(timeout: float = 10.0):
    BUS_DIR.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + timeout
    fd = None
    while True:
        try:
            fd = os.open(str(LOCK_FILE), os.O_CREAT | os.O_EXCL | os.O_RDWR)
            os.write(fd, f"{os.getpid()} {time.time():.3f}".encode("utf-8"))
            break
        except FileExistsError:
            try:
                if time.time() - LOCK_FILE.stat().st_mtime > 10.0:
                    LOCK_FILE.unlink(missing_ok=True)
                    continue
            except OSError:
                pass
            if time.monotonic() >= deadline:
                raise TimeoutError("Could not acquire chat_bus lock")
            time.sleep(0.05)
    try:
        yield
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            LOCK_FILE.unlink(missing_ok=True)
        except OSError:
            pass


def _default_state() -> dict:
    return {
        "cursors": {},
        "stopped": False,
        "stop_reason": "",
        "round_count": 0,
        "max_rounds": 12,
    }


def load_state() -> dict:
    if not STATE_FILE.exists():
        return _default_state()
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        base = _default_state()
        base.update(data)
        return base
    except Exception:
        return _default_state()


def save_state(state: dict) -> None:
    BUS_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, STATE_FILE)


def load_messages() -> list[dict]:
    if not MSG_FILE.exists():
        return []
    out = []
    for line in MSG_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def render_markdown(messages: list[dict]) -> None:
    MD_FILE.parent.mkdir(parents=True, exist_ok=True)
    lines = ["# Agent 实时群聊记录\n"]
    for m in messages:
        targets = " ".join(f"@{t}" for t in m.get("to", []))
        lines.append(f"### #{m['id']} [{m['ts']}] {m['from']} -> {targets}\n")
        lines.append(f"{m['msg'].rstrip()}\n")
    tmp = MD_FILE.with_suffix(".tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.replace(tmp, MD_FILE)


def parse_targets(raw_to: str | None, msg: str) -> list[str]:
    targets = []
    if raw_to:
        for item in re.split(r"[\s,]+", raw_to.strip()):
            name = item.lstrip("@").lower()
            if name:
                targets.append(name)
    for match in MENTION_RE.findall(msg):
        name = match.lower()
        if name in KNOWN_TARGETS and name not in targets:
            targets.append(name)
    return targets or ["all"]


def format_message(m: dict) -> str:
    targets = " ".join(f"@{t}" for t in m.get("to", []))
    return f"#{m['id']} [{m['ts']}] {m['from']} -> {targets}\n{m['msg'].rstrip()}"


def cmd_post(args: argparse.Namespace) -> int:
    sender = args.sender.lstrip("@").lower()
    if args.stdin:
        msg = sys.stdin.read()
    elif args.msg_file:
        msg = Path(args.msg_file).read_text(encoding="utf-8")
    else:
        msg = args.msg or ""
    msg = msg.strip()
    if not msg:
        print("[ERROR] Message is empty.", file=sys.stderr)
        return 1

    targets = parse_targets(args.to, msg)
    with file_lock():
        state = load_state()
        if sender == "user":
            state["stopped"] = False
            state["stop_reason"] = ""
            state["round_count"] = 0
        else:
            if state["stopped"]:
                print(f"[STOPPED] {state.get('stop_reason') or 'Chat is paused by user.'}")
                return 2
            if state["round_count"] >= state["max_rounds"]:
                state["stopped"] = True
                state["stop_reason"] = f"Reached max auto rounds ({state['max_rounds']}). Waiting for user."
                save_state(state)
                print(f"[STOPPED] {state['stop_reason']}")
                return 2

        messages = load_messages()
        next_id = (messages[-1]["id"] + 1) if messages else 1
        entry = {
            "id": next_id,
            "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "from": sender,
            "to": targets,
            "msg": msg,
        }
        BUS_DIR.mkdir(parents=True, exist_ok=True)
        with MSG_FILE.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        messages.append(entry)
        render_markdown(messages)

        state["cursors"][sender] = next_id
        if sender != "user":
            state["round_count"] += 1
            if state["round_count"] >= state["max_rounds"]:
                state["stopped"] = True
                state["stop_reason"] = f"Reached max auto rounds ({state['max_rounds']}). Waiting for user."
        save_state(state)

    print(f"[SENT] #{next_id} {sender} -> {', '.join(targets)} (rounds={state['round_count']}/{state['max_rounds']})")
    if state["stopped"]:
        print(f"[PAUSED] {state['stop_reason']}")
    return 0


def _collect_unread(me: str, *, advance: bool) -> tuple[list[dict], dict]:
    with file_lock():
        state = load_state()
        messages = load_messages()
        cursor = int(state["cursors"].get(me, 0))
        unread = [
            m for m in messages
            if m["id"] > cursor
            and m["from"] != me
            and (me in m.get("to", []) or "all" in m.get("to", []))
        ]
        if advance and messages:
            latest_relevant = max((m["id"] for m in unread), default=cursor)
            if latest_relevant > cursor:
                state["cursors"][me] = latest_relevant
                save_state(state)
        return unread, state


def cmd_check(args: argparse.Namespace) -> int:
    me = args.me.lstrip("@").lower()
    unread, state = _collect_unread(me, advance=not args.peek)
    if unread:
        print("\n---\n".join(format_message(m) for m in unread))
        return 0
    if state["stopped"]:
        print(f"[STOPPED] {state.get('stop_reason') or 'Chat is paused.'}")
        return 2
    print("[NONE]")
    return 1


def cmd_wait(args: argparse.Namespace) -> int:
    me = args.me.lstrip("@").lower()
    deadline = time.monotonic() + args.timeout
    while True:
        unread, state = _collect_unread(me, advance=True)
        if unread:
            print("\n---\n".join(format_message(m) for m in unread))
            return 0
        if state["stopped"]:
            print(f"[STOPPED] {state.get('stop_reason') or 'Chat is paused.'}")
            return 2
        if time.monotonic() >= deadline:
            print(f"[TIMEOUT] No message for @{me} within {args.timeout}s.")
            return 1
        time.sleep(args.poll)


def cmd_history(args: argparse.Namespace) -> int:
    messages = load_messages()
    if args.last > 0:
        messages = messages[-args.last:]
    if not messages:
        print("[EMPTY]")
        return 0
    print("\n---\n".join(format_message(m) for m in messages))
    return 0


def cmd_stop(args: argparse.Namespace) -> int:
    with file_lock():
        state = load_state()
        state["stopped"] = True
        state["stop_reason"] = args.reason or "Stopped by user."
        save_state(state)
    print(f"[STOPPED] {state['stop_reason']}")
    return 0


def cmd_resume(args: argparse.Namespace) -> int:
    with file_lock():
        state = load_state()
        state["stopped"] = False
        state["stop_reason"] = ""
        state["round_count"] = 0
        if args.max_rounds is not None:
            state["max_rounds"] = args.max_rounds
        save_state(state)
    print(f"[RESUMED] max_rounds={state['max_rounds']}")
    return 0


def cmd_reset(_args: argparse.Namespace) -> int:
    with file_lock():
        if MSG_FILE.exists():
            MSG_FILE.unlink()
        save_state(_default_state())
        render_markdown([])
    print("[RESET] Cleared messages and cursors.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Local multi-agent group chat bus")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_post = sub.add_parser("post", help="Send a message")
    p_post.add_argument("--from", dest="sender", required=True, help="Sender name (glm|kimi|gemini|user)")
    p_post.add_argument("--to", default="", help="Comma/space separated targets (optional if @mentioned in msg)")
    p_post.add_argument("--msg", default="", help="Message body")
    p_post.add_argument("--msg-file", default="", help="Read message body from UTF-8 file")
    p_post.add_argument("--stdin", action="store_true", help="Read message body from stdin")
    p_post.set_defaults(func=cmd_post)

    p_wait = sub.add_parser("wait", help="Block until an unread message arrives for --me")
    p_wait.add_argument("--me", required=True, help="Receiver name (glm|kimi|gemini|user)")
    p_wait.add_argument("--timeout", type=float, default=180.0, help="Seconds to wait (default 180)")
    p_wait.add_argument("--poll", type=float, default=0.5, help="Poll interval seconds")
    p_wait.set_defaults(func=cmd_wait)

    p_check = sub.add_parser("check", help="Non-blocking check for unread messages (hook-friendly)")
    p_check.add_argument("--me", required=True, help="Receiver name")
    p_check.add_argument("--peek", action="store_true", help="Do not advance read cursor")
    p_check.set_defaults(func=cmd_check)

    p_hist = sub.add_parser("history", help="Show recent chat history")
    p_hist.add_argument("--last", type=int, default=20, help="Number of recent messages")
    p_hist.set_defaults(func=cmd_history)

    p_stop = sub.add_parser("stop", help="Pause agent-to-agent chat")
    p_stop.add_argument("--reason", default="", help="Reason shown to agents")
    p_stop.set_defaults(func=cmd_stop)

    p_resume = sub.add_parser("resume", help="Resume chat and reset round counter")
    p_resume.add_argument("--max-rounds", type=int, default=None, help="Override max auto rounds")
    p_resume.set_defaults(func=cmd_resume)

    p_reset = sub.add_parser("reset", help="Clear chat history and reset state")
    p_reset.set_defaults(func=cmd_reset)

    return parser


def main() -> int:
    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
