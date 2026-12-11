"""Replay the released Zircolite Windows SigmaHQ SQL on indexed native events."""
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
import gzip
import hashlib
import json
from pathlib import Path

from .open_rules import create_database, scan_batch


ASSET = Path(__file__).with_name("windows_open_data") / "sigmahq-windows.json.gz"
RELEASE_SHA256 = "eff965c2ed9ab2d16605b2d4c4836fd5782ce46b6d4ba592fa30ce05970ed423"
SEVERITY = {"critical": 72, "high": 70, "medium": 66, "low": 63, "informational": 61}
BATCH = 768
MAX_LEADS = 128


@lru_cache(maxsize=1)
def catalog():
    payload = gzip.decompress(ASSET.read_bytes())
    if hashlib.sha256(payload).hexdigest() != RELEASE_SHA256:
        raise ValueError("Windows rules differ from the pinned upstream release")
    routes = defaultdict(list)
    fields = set()
    for rule in json.loads(payload):
        if rule["schema_version"] != 2 or rule["source_table"] != "logs" or rule["result_type"] != "event":
            raise ValueError("Unsupported Windows ruleset schema")
        fields.update(rule["required_fields"])
        for channel in rule["channel"]:
            for eid in rule["eventid"] or [""]:
                routes[channel.casefold(), str(eid)].append(rule)
    return routes, tuple(sorted(fields))


@dataclass(slots=True)
class Lead:
    ident: str
    stamp: float | None
    host: str
    computer: str
    event_id: str
    channel: str
    record_id: str
    image: str
    target: str


class WindowsOpenRules:
    """Scan every applicable row. Limit representatives only after actual SQL matches."""
    def __init__(self):
        self.batches = defaultdict(list)
        self.db = None
        self.representatives = {}
        self.scanned = 0
        self.matched = 0

    def feed(self, ident, event, values):
        if event.source != "windows" or not values:
            return
        channel = values.get("channel", "").casefold()
        computer = values.get("computer", "").casefold()
        seq = event.fields.get("eventrecordid", "")
        if (not computer or not 1 <= len(seq) <= 20 or not seq.isascii() or not seq.isdecimal() or int(seq) == 0
                or not values.get("provider_name") or not event.event_id):
            return
        key = channel, event.event_id
        routes, fields = catalog()
        if key not in routes and (channel, "") not in routes:
            return
        if self.db is None:
            self.db = create_database(fields)
        lead = Lead(ident, event.timestamp, event.host, computer, event.event_id,
                    channel, seq, event.image[:256], (event.target or event.command or "")[:512])
        batch = self.batches[key]
        batch.append((lead, values))
        self.scanned += 1
        if len(batch) >= BATCH:
            self._flush(key)

    def _flush(self, key):
        batch = self.batches.pop(key)
        routes, _ = catalog()
        rules = [*routes.get(key, ()), *routes.get((key[0], ""), ())]
        hits = set()
        for position, rule in scan_batch(self.db, rules, [values for _, values in batch]):
            hits.add(position)
            lead = batch[position][0]
            # A rule variant has one stable representative per channel regardless of row order.
            signature = rule["id"], key[0]
            prior = self.representatives.get(signature)
            if prior is None or lead.ident < prior[0].ident:
                self.representatives[signature] = lead, rule
        self.matched += len(hits)

    def apply(self, rows):
        if self.db is None:
            return
        try:
            for key in list(self.batches):
                self._flush(key)
        finally:
            self.db.close()
            self.db = None
        from .detection import Observation
        by_id = {row.ident: row for row in rows}
        kept = set()
        for lead, rule in sorted(self.representatives.values(), key=lambda pair: (
                -SEVERITY[pair[1]["level"]], pair[1]["id"], pair[0].ident)):
            if lead.ident not in kept and len(kept) >= MAX_LEADS:
                continue
            kept.add(lead.ident)
            row = by_id.get(lead.ident)
            if row is None:
                row = Observation(lead.ident, lead.stamp, "windows", lead.host, "windows-rule",
                                  (lead.image, lead.target or lead.event_id), (), (), [], review_only=True,
                                  host_identity=lead.computer, operation=lead.event_id)
                rows.append(row)
                by_id[lead.ident] = row
            if not (row.review_role or row.review_group or row.signals or row.corroborated_signals or row.review_signals):
                row.review_role = "open-rule-match"
                row.review_group = ("open-rules", lead.computer, rule["id"], lead.ident)
                row.review_note = f"{lead.channel} event {lead.event_id}, native record {lead.record_id}. A rule match is a review lead."
            if sum(reason.startswith("Zircolite/") for _, _, reason in row.review_signals) < 3:
                reason = f"Zircolite/SigmaHQ {rule['title']} [{rule['id']}] by {rule['author']}"
                row.review_signals.append(("", SEVERITY[rule["level"]], reason))
