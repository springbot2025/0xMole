#!/usr/bin/env python3
"""Follow the local chat bus without changing its state or sending messages."""
from __future__ import annotations

import argparse
import base64
import json
import math
import os
from pathlib import Path
import subprocess
import time

from chat_bus import BUS_DIR, KNOWN_TARGETS, _configure_stdio

# Static script, data-only JSON on stdin. A summary-only toast keeps message contents off the lock screen.
TOAST_SCRIPT = r'''
$ErrorActionPreference = 'Stop'
$data = [Console]::In.ReadToEnd() | ConvertFrom-Json
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime] | Out-Null
[Windows.UI.Notifications.ToastNotification, Windows.UI.Notifications, ContentType=WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType=WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text/><text/></binding></visual></toast>')
$nodes = $xml.GetElementsByTagName('text')
$nodes.Item(0).InnerText = $data.title
$nodes.Item(1).InnerText = $data.body
$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show(
    [Windows.UI.Notifications.ToastNotification]::new($xml))
'''


class MessageTail:
    """Track complete JSONL records; leave unfinished writes for the next poll."""

    def __init__(self, path: Path, *, from_start: bool = False):
        self.path = path
        self.identity = None
        self.offset = 0
        self.anchor = b''
        if not from_start:
            try:
                with path.open('rb') as file:
                    stat = os.fstat(file.fileno())
                    self.identity = (stat.st_dev, stat.st_ino)
                    end = file.seek(0, os.SEEK_END)
                    # If a writer is mid-record, start at that record rather than its middle.
                    while end:
                        start = max(0, end - 4096)
                        file.seek(start)
                        pos = file.read(end - start).rfind(b'\n')
                        if pos >= 0:
                            end = start + pos + 1
                            break
                        end = start
                    file.seek(end)
                    self._checkpoint(file)
            except FileNotFoundError:
                pass

    def _checkpoint(self, file):
        self.offset = file.tell()
        file.seek(max(0, self.offset - 128))
        self.anchor = file.read(min(128, self.offset))

    def poll(self):
        try:
            file = self.path.open('rb')
        except FileNotFoundError:
            self.identity, self.offset, self.anchor = None, 0, b''
            return []
        with file:
            stat = os.fstat(file.fileno())
            identity = (stat.st_dev, stat.st_ino)
            file.seek(max(0, self.offset - len(self.anchor)))
            if (identity != self.identity or stat.st_size < self.offset
                    or file.read(len(self.anchor)) != self.anchor):
                self.offset = 0
                self.identity = identity
            file.seek(self.offset)
            messages = []
            while True:
                start = file.tell()
                line = file.readline()
                if not line.endswith(b'\n'):
                    file.seek(start)
                    break
                try:
                    message = json.loads(line)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue
                if (isinstance(message, dict) and type(message.get('id')) is int
                        and all(isinstance(message.get(key), str) for key in ('ts', 'from', 'msg'))
                        and isinstance(message.get('to'), list) and all(isinstance(t, str) for t in message['to'])):
                    messages.append(message)
            self._checkpoint(file)
            return messages


def pause_reason(path: Path):
    """Return None on a transient read error, otherwise the current status and reason."""
    try:
        status = json.loads(path.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return False, ''
    except (OSError, ValueError):
        return None
    if not isinstance(status, dict):
        return None
    return bool(status.get('stopped')), str(status.get('stop_reason') or '')


def matches(message, recipient):
    return recipient == 'all' or recipient in message['to'] or 'all' in message['to']


def safe_text(text):
    # Do not allow embedded ANSI/OSC sequences or carriage returns to control the terminal.
    return ''.join(c for c in text if c in ('\n', '\t') or c.isprintable())


def notify_windows(title: str, body: str):
    encoded = base64.b64encode(TOAST_SCRIPT.encode('utf-16-le')).decode('ascii')
    subprocess.run(
        ['powershell.exe', '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
        input=json.dumps({'title': title, 'body': body}), text=True, encoding='ascii',
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        check=True, timeout=8, creationflags=subprocess.CREATE_NO_WINDOW,
    )


def main(argv=None):
    _configure_stdio()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--me', choices=sorted(KNOWN_TARGETS), default='all',
                        help='Follow all messages (default) or messages to a specific recipient plus broadcasts')
    parser.add_argument('--toast', action='store_true', help='Show summary-only Windows desktop notifications')
    parser.add_argument('--history', action='store_true', help='Also print existing messages on startup')
    parser.add_argument('--poll', type=float, default=0.5, help='Polling interval in seconds (default: 0.5)')
    args = parser.parse_args(argv)
    if not math.isfinite(args.poll) or args.poll <= 0:
        parser.error('--poll must be a positive finite number')
    if args.toast and os.name != 'nt':
        parser.error('--toast is only available on Windows')

    print(f'[WATCH] {BUS_DIR / "messages.jsonl"} (Ctrl+C to stop)', flush=True)
    reader = MessageTail(BUS_DIR / 'messages.jsonl', from_start=args.history)
    prior_pause = (False, '')
    toast = args.toast
    initial_history = args.history
    try:
        while True:
            messages = [m for m in reader.poll() if matches(m, args.me)]
            for m in messages:
                targets = ' '.join(f'@{target}' for target in m['to'])
                print(safe_text(f"#{m['id']} [{m['ts']}] {m['from']} -> {targets}\n{m['msg'].rstrip()}"), flush=True)
            pause = pause_reason(BUS_DIR / 'state.json')
            notice = None
            if pause is not None and pause != prior_pause:
                if pause[0]:
                    print(safe_text(f'[STOPPED] {pause[1]}'), flush=True)
                    notice = '群聊已暂停'
                elif prior_pause[0]:
                    print('[RESUMED] 群聊已恢复', flush=True)
                    notice = '群聊已恢复'
                prior_pause = pause
            if messages and not initial_history:
                latest = safe_text(messages[-1]['from']).replace('\n', ' ')[:80]
                message_notice = f'{len(messages)} 条新消息，最新来自 {latest}（#{messages[-1]["id"]}）'
                notice = f'{notice}；{message_notice}' if notice else message_notice
            if toast and notice:
                try:
                    notify_windows('0xMole 本地群聊', notice)
                except (OSError, subprocess.SubprocessError):
                    print('[WARN] Windows 桌面通知失败，继续在终端显示。', flush=True)
                    toast = False
            initial_history = False
            time.sleep(args.poll)
    except KeyboardInterrupt:
        print('\n[EXIT] 已停止监听。', flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
