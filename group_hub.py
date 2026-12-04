#!/usr/bin/env python3
"""Event-driven local multi-agent group chat hub (GLM/pi, GPT/pi, Kimi, Gemini/agy).

No polling or manual `wait` required:
- Every message is appended to `.chat_bus/messages.jsonl` and rendered to `docs/group_chat.md`.
- Mentioning `@glm`, `@kimi`, `@gemini`, `@gpt`, or `@all` dispatches those agents in parallel.
- Every agent automatically receives ALL unread messages since its last turn (even messages
  sent to other agents or `@user`), keeping full shared context.
- Optional `/broadcast on` pushes every message to ALL other agents (non-mentioned agents
  reply `SKIP` if they have nothing critical to add).
- Automatic `@` forwarding between agents stops after `max_rounds` hops to prevent runaway loops.

Usage:
  python group_hub.py                  # Start interactive group chat REPL
  python group_hub.py --broadcast      # Start with full broadcast enabled
  python group_hub.py --send "@all ..." # Run a single turn and exit
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BUS_DIR = ROOT / ".chat_bus"
MSG_FILE = BUS_DIR / "messages.jsonl"
HUB_STATE_FILE = BUS_DIR / "hub_state.json"
HUB_CONFIG_FILE = BUS_DIR / "hub_config.json"
MD_FILE = ROOT / "docs" / "group_chat.md"

AGENTS = ("glm", "kimi", "gemini", "gpt")
MENTION_RE = re.compile(r"@([a-zA-Z0-9_-]+)")


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _find_pi_cmd() -> list[str]:
    launcher = Path.home() / ".pi" / "agent" / "bin" / "pi-launcher.js"
    node = shutil.which("node")
    if launcher.exists() and node:
        return [node, str(launcher)]
    for candidate in ("pi.cmd", "pi.exe", "pi"):
        found = shutil.which(candidate)
        if found:
            return [found]
    return ["pi"]


def _find_exe(name: str) -> str:
    return shutil.which(name) or name


DEFAULT_CONFIG = {
    "max_rounds": 6,
    "timeout_sec": 240,
    "broadcast": False,
    "agents": {
        "glm": {
            "cli": "pi",
            "model": "cloudrouter/glm-5.4",
            "role": "策略与架构讨论（只读，不改代码）",
            "readonly": True,
        },
        "kimi": {
            "cli": "kimi",
            "model": "",
            "role": "代码审阅与边界核查（只读，不改代码）",
            "readonly": True,
        },
        "gemini": {
            "cli": "agy",
            "model": "",
            "role": "第三方审阅与端到端链路核查（只读，不改代码）",
            "readonly": True,
        },
        "gpt": {
            "cli": "pi",
            "model": "openai-codex/gpt-6.1-sol",
            "role": "唯一执行者（负责改代码、跑测试和汇报）",
            "readonly": False,
        },
    },
}


def load_config() -> dict:
    BUS_DIR.mkdir(parents=True, exist_ok=True)
    if not HUB_CONFIG_FILE.exists():
        HUB_CONFIG_FILE.write_text(
            json.dumps(DEFAULT_CONFIG, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        return json.loads(json.dumps(DEFAULT_CONFIG))
    data = json.loads(HUB_CONFIG_FILE.read_text(encoding="utf-8"))
    merged = json.loads(json.dumps(DEFAULT_CONFIG))
    merged.update({k: v for k, v in data.items() if k != "agents"})
    if isinstance(data.get("agents"), dict):
        for name, cfg in data["agents"].items():
            if name in merged["agents"] and isinstance(cfg, dict):
                merged["agents"][name].update(cfg)
            else:
                merged["agents"][name] = cfg
    return merged


def load_state() -> dict:
    if not HUB_STATE_FILE.exists():
        return {"cursors": {}, "sessions": {}}
    try:
        data = json.loads(HUB_STATE_FILE.read_text(encoding="utf-8"))
        data.setdefault("cursors", {})
        data.setdefault("sessions", {})
        return data
    except Exception:
        return {"cursors": {}, "sessions": {}}


def save_state(state: dict) -> None:
    BUS_DIR.mkdir(parents=True, exist_ok=True)
    tmp = HUB_STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, HUB_STATE_FILE)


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


def parse_mentions(text: str) -> list[str]:
    found = []
    for m in MENTION_RE.findall(text):
        name = m.lower()
        if name in (*AGENTS, "all", "user") and name not in found:
            found.append(name)
    return found


def append_message(sender: str, targets: list[str], msg: str) -> dict:
    BUS_DIR.mkdir(parents=True, exist_ok=True)
    messages = load_messages()
    next_id = (messages[-1]["id"] + 1) if messages else 1
    entry = {
        "id": next_id,
        "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "from": sender,
        "to": targets or ["user"],
        "msg": msg.strip(),
    }
    with MSG_FILE.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    messages.append(entry)
    render_markdown(messages)
    return entry


def format_message(m: dict) -> str:
    targets = " ".join(f"@{t}" for t in m.get("to", []))
    return f"#{m['id']} [{m['ts']}] {m['from']} -> {targets}\n{m['msg'].rstrip()}"


def build_prompt(agent_name: str, agent_cfg: dict, unread: list[dict], directly_mentioned: bool) -> str:
    role = agent_cfg.get("role", "")
    readonly_note = (
        "你当前处于只读讨论角色：只能查代码/读文档/提意见，禁止修改任何代码文件或执行写操作。"
        if agent_cfg.get("readonly", True)
        else "你是本群唯一执行者，可根据用户授权修改代码并运行测试。"
    )
    mention_note = (
        "最新消息中直接 @ 了你（或 @all），请给出简洁、有依据的回复。"
        "若需要特定成员接续，请在回复中明确 @glm / @kimi / @gemini / @gpt；"
        "若只需向群主汇报或结束本轮，请写 @user 或不 @ 其他 Agent。"
        if directly_mentioned
        else "最新消息未直接 @ 你（全员同步模式）。如果你有关键纠错或补充请简短发言；如果无需发言，请只输出一个词：SKIP"
    )
    body = "\n---\n".join(format_message(m) for m in unread)
    return (
        f"[群聊上下文同步 | 你的身份: @{agent_name} | 职责: {role}]\n"
        f"{readonly_note}\n"
        f"{mention_note}\n\n"
        f"=== 未读群聊消息 ===\n{body}\n=== 结束 ===\n"
    )


def invoke_agent(
    agent_name: str,
    agent_cfg: dict,
    prompt: str,
    sessions: dict,
    timeout_sec: int,
) -> tuple[str, str | None]:
    """Invoke CLI for one turn. Returns (reply_text, updated_session_id)."""
    cli_type = agent_cfg["cli"]
    model = agent_cfg.get("model") or ""
    readonly = agent_cfg.get("readonly", True)
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"

    prompt_file = BUS_DIR / f"prompt_{agent_name}.txt"
    BUS_DIR.mkdir(parents=True, exist_ok=True)
    prompt_file.write_text(prompt, encoding="utf-8")

    if cli_type == "pi":
        sid = sessions.get(agent_name) or f"hub-{agent_name}"
        cmd = [*_find_pi_cmd(), "-p", "--session-id", sid]
        if model:
            cmd += ["--model", model]
        if readonly:
            cmd += ["--tools", "read,grep,find,ls"]
        cmd += [f"@{prompt_file.relative_to(ROOT).as_posix()}", "请按文件中的群聊指令回复。"]
        proc = subprocess.run(
            cmd, cwd=str(ROOT), stdin=subprocess.DEVNULL, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout_sec, env=env,
        )
        out = (proc.stdout or "").strip()
        if proc.returncode != 0 and not out:
            raise RuntimeError((proc.stderr or f"pi exited {proc.returncode}").strip())
        return out, sid

    if cli_type == "kimi":
        has_prev = bool(sessions.get(agent_name))
        short_prompt = (
            f"请先读取文件 {prompt_file.relative_to(ROOT).as_posix()} 并严格按照其中的群聊上下文与要求直接回复。"
            if len(prompt) > 3500
            else prompt
        )
        cmd = [_find_exe("kimi")]
        if model:
            cmd += ["-m", model]
        if has_prev:
            cmd.append("-c")
        if not readonly:
            cmd.append("--yolo")
        cmd += ["-p", short_prompt]
        proc = subprocess.run(
            cmd, cwd=str(ROOT), stdin=subprocess.DEVNULL, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout_sec, env=env,
        )
        out = (proc.stdout or "").strip()
        if proc.returncode != 0 and not out:
            raise RuntimeError((proc.stderr or f"kimi exited {proc.returncode}").strip())
        return out, "continue"

    if cli_type == "agy":
        sid = sessions.get(agent_name)
        short_prompt = (
            f"请先读取文件 {prompt_file.relative_to(ROOT).as_posix()} 并严格按照其中的群聊上下文与要求直接回复。"
            if len(prompt) > 6000
            else prompt
        )
        cmd = [_find_exe("agy"), "--output-format", "json", "--disable-slash-commands"]
        if model:
            cmd += ["--model", model]
        if sid:
            cmd += ["-r", sid]
        if readonly:
            cmd += ["--mode", "plan"]
        cmd += ["-p", short_prompt]
        proc = subprocess.run(
            cmd, cwd=str(ROOT), stdin=subprocess.DEVNULL, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout_sec, env=env,
        )
        raw = (proc.stdout or "").strip()
        if proc.returncode != 0 and not raw:
            raise RuntimeError((proc.stderr or f"agy exited {proc.returncode}").strip())
        new_sid = sid
        text = raw
        try:
            payload = json.loads(raw)
            if isinstance(payload, dict):
                new_sid = payload.get("conversation_id") or payload.get("session_id") or sid
                extracted = (
                    payload.get("result")
                    or payload.get("response")
                    or payload.get("text")
                    or ""
                )
                if not extracted and payload.get("denied_actions"):
                    raise RuntimeError(f"agy denied_actions: {payload['denied_actions']}")
                text = extracted
        except json.JSONDecodeError:
            pass
        return str(text).strip(), new_sid

    raise ValueError(f"Unsupported CLI type: {cli_type}")


def resolve_recipients(sender: str, targets: list[str], broadcast: bool) -> list[tuple[str, bool]]:
    """Return [(agent_name, directly_mentioned)] to dispatch."""
    mentioned = set()
    if "all" in targets:
        mentioned.update(AGENTS)
    else:
        for t in targets:
            if t in AGENTS:
                mentioned.add(t)
    mentioned.discard(sender)

    if broadcast:
        return [(a, a in mentioned) for a in AGENTS if a != sender]
    return [(a, True) for a in AGENTS if a in mentioned]


def dispatch_wave(
    config: dict,
    state: dict,
    recipients: list[tuple[str, bool]],
) -> list[dict]:
    """Dispatch all recipients in parallel and record their replies."""
    messages = load_messages()
    if not messages or not recipients:
        return []
    latest_id = messages[-1]["id"]
    timeout_sec = int(config.get("timeout_sec", 240))

    jobs: list[tuple[str, bool, str]] = []
    for agent_name, direct in recipients:
        cursor = int(state["cursors"].get(agent_name, 0))
        unread = [m for m in messages if m["id"] > cursor and m["from"] != agent_name]
        if cursor == 0 and len(unread) > 6:
            unread = unread[-6:]
        if not unread:
            continue
        prompt = build_prompt(agent_name, config["agents"][agent_name], unread, direct)
        jobs.append((agent_name, direct, prompt))

    if not jobs:
        return []

    names_str = ", ".join(f"@{a}" + ("" if d else "(fyi)") for a, d, _ in jobs)
    print(f"\n[hub] 正在并行推送给: {names_str} ...", flush=True)

    new_entries: list[dict] = []
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        fut_map = {
            pool.submit(
                invoke_agent,
                agent_name,
                config["agents"][agent_name],
                prompt,
                state["sessions"],
                timeout_sec,
            ): (agent_name, direct)
            for agent_name, direct, prompt in jobs
        }
        for fut in as_completed(fut_map):
            agent_name, direct = fut_map[fut]
            try:
                reply, new_sid = fut.result()
                if new_sid:
                    state["sessions"][agent_name] = new_sid
                state["cursors"][agent_name] = latest_id
                if not reply or (not direct and reply.strip().upper() == "SKIP"):
                    print(f"[hub] @{agent_name} 已同步上下文 (SKIP)", flush=True)
                    continue
                mentions = parse_mentions(reply)
                entry = append_message(agent_name, mentions or ["user"], reply)
                state["cursors"][agent_name] = entry["id"]
                new_entries.append(entry)
                print(f"\n{format_message(entry)}\n", flush=True)
            except Exception as exc:
                print(f"[hub] @{agent_name} 调用失败: {exc}", file=sys.stderr, flush=True)

    save_state(state)
    return new_entries


def run_turn(config: dict, state: dict, user_text: str) -> None:
    targets = parse_mentions(user_text) or ["all"]
    entry = append_message("user", targets, user_text)
    print(f"\n{format_message(entry)}", flush=True)

    broadcast = bool(config.get("broadcast", False))
    max_rounds = int(config.get("max_rounds", 6))

    pending_recipients = resolve_recipients("user", targets, broadcast)
    rounds = 0
    while pending_recipients and rounds < max_rounds:
        rounds += 1
        replies = dispatch_wave(config, state, pending_recipients)
        if not replies:
            break
        next_map: dict[str, bool] = {}
        for r in replies:
            for agent_name, direct in resolve_recipients(r["from"], r["to"], broadcast):
                next_map[agent_name] = next_map.get(agent_name, False) or direct
        pending_recipients = [(a, next_map[a]) for a in AGENTS if a in next_map]

    if pending_recipients and rounds >= max_rounds:
        print(f"\n[hub] 已达到自动接龙上限 ({max_rounds} 轮)，暂停等待你的指示。", flush=True)


def main() -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(description="Event-driven local multi-agent group chat hub")
    parser.add_argument("--broadcast", action="store_true", help="Push every message to all other AIs")
    parser.add_argument("--rounds", type=int, default=None, help="Max auto-forwarding rounds per user message")
    parser.add_argument("--send", default="", help="Send one message, run auto-rounds, and exit")
    args = parser.parse_args()

    config = load_config()
    if args.broadcast:
        config["broadcast"] = True
    if args.rounds is not None:
        config["max_rounds"] = args.rounds
    state = load_state()

    if args.send:
        run_turn(config, state, args.send)
        return 0

    print("=== 0xMole 多 AI 实时事件群聊 (group_hub.py) ===")
    print(f"配置文件: {HUB_CONFIG_FILE}")
    print(f"聊天记录: {MD_FILE}")
    print(f"模式: broadcast={'ON' if config['broadcast'] else 'OFF'}, max_rounds={config['max_rounds']}")
    print("命令: /broadcast on|off | /rounds N | /models | /reset | /quit")
    print("直接输入消息（用 @glm @kimi @gemini @gpt @all 指定对象，不写默认 @all）：\n")

    while True:
        try:
            line = input("user> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n[hub] 已退出。")
            break
        if not line:
            continue
        if line == "/quit":
            break
        if line == "/models":
            for name, cfg in config["agents"].items():
                print(f"  @{name}: cli={cfg['cli']} model={cfg.get('model') or '(default)'} readonly={cfg.get('readonly')}")
            continue
        if line.startswith("/broadcast"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].lower() in ("on", "off"):
                config["broadcast"] = parts[1].lower() == "on"
                print(f"[hub] broadcast = {'ON' if config['broadcast'] else 'OFF'}")
            else:
                print(f"[hub] broadcast = {'ON' if config['broadcast'] else 'OFF'} (用法: /broadcast on|off)")
            continue
        if line.startswith("/rounds"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                config["max_rounds"] = int(parts[1])
                print(f"[hub] max_rounds = {config['max_rounds']}")
            else:
                print(f"[hub] max_rounds = {config['max_rounds']} (用法: /rounds 6)")
            continue
        if line == "/reset":
            if MSG_FILE.exists():
                MSG_FILE.unlink()
            state = {"cursors": {}, "sessions": {}}
            save_state(state)
            render_markdown([])
            print("[hub] 已清空历史与会话状态。")
            continue

        run_turn(config, state, line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
