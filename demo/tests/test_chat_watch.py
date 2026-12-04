import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chat_watch import MessageTail, matches, pause_reason, safe_text


def record(number, body='群聊消息', targets=('all',)):
    return (json.dumps({'id': number, 'ts': '2026-12-04 12:00:00', 'from': 'glm',
                        'to': list(targets), 'msg': body}, ensure_ascii=False) + '\n').encode('utf-8')


class ChatWatchTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.log = Path(tmp.name) / 'messages.jsonl'

    def append(self, data):
        with self.log.open('ab') as file:
            file.write(data)

    def test_skips_history_by_default_and_delivers_each_new_record_once(self):
        self.log.write_bytes(record(1))
        tail = MessageTail(self.log)
        self.assertEqual(tail.poll(), [])
        self.append(record(2))
        self.assertEqual([m['id'] for m in tail.poll()], [2])
        self.assertEqual(tail.poll(), [])
        self.assertEqual([m['id'] for m in MessageTail(self.log, from_start=True).poll()], [1, 2])

    def test_finishes_utf8_record_started_before_the_watcher(self):
        message = record(2)
        split = message.index('群'.encode()) + 1
        self.log.write_bytes(record(1) + message[:split])
        tail = MessageTail(self.log)
        self.assertEqual(tail.poll(), [])
        self.append(message[split:])
        self.assertEqual([m['msg'] for m in tail.poll()], ['群聊消息'])
        self.assertEqual(tail.poll(), [])

    def test_reset_and_replace_reuse_message_ids(self):
        self.log.write_bytes(record(1, 'before'))
        tail = MessageTail(self.log)
        self.log.write_bytes(record(1, 'after reset' * 100))
        self.assertEqual([m['id'] for m in tail.poll()], [1])
        self.log.unlink()
        self.assertEqual(tail.poll(), [])
        self.log.write_bytes(record(1, 'new file'))
        self.assertEqual([m['id'] for m in tail.poll()], [1])

    def test_filter_malformed_records_and_pause_state_without_modifying_bus(self):
        tail = MessageTail(self.log)
        self.log.write_bytes(b'invalid\n[]\n' + record(1, targets=('kimi',)) + record(2))
        self.assertEqual([m['id'] for m in tail.poll() if matches(m, 'gpt')], [2])
        self.assertEqual(safe_text('A\r\x1b[2J\x07\nB'), 'A[2J\nB')
        state = self.log.with_name('state.json')
        self.assertEqual(pause_reason(state), (False, ''))
        raw = '{"stopped": true, "stop_reason": "manual stop"}'
        state.write_text(raw, encoding='utf-8')
        self.assertEqual(pause_reason(state), (True, 'manual stop'))
        self.assertEqual(state.read_text(encoding='utf-8'), raw)
        state.write_text('{', encoding='utf-8')
        self.assertIsNone(pause_reason(state))
