"""Diagnose where original anchor IDs disappear inside the frozen v15 image."""
import json
from collections import Counter
from pathlib import Path
from oxmole.detection import collect
from oxmole.event import normalize
from oxmole.native_linux_audit import NativeAuditCollector, _native_audit_header
from oxmole.runner import load_indexed_records

root = Path("/fixture")
anchors = json.loads(Path("/anchors.json").read_bytes())
report = {}
for index in sorted((root / "blind").glob("*/Label_Index.json")):
    name = index.parent.name
    truth = set(anchors[name]["ids"] if name in anchors else
                json.loads((root / "truth" / (name + ".json")).read_bytes())["positive_ids"])
    records = list(load_indexed_records(index, index.parent / "data"))
    counter = Counter(loaded=len(records), anchors=len(truth))
    audit = NativeAuditCollector(True)
    for ident, record in records:
        event = normalize(record)
        head = _native_audit_header(event, record)
        hit = ident in truth
        counter["anchor_loaded"] += hit
        if head:
            counter["header"] += 1
            counter["anchor_header"] += hit
            if audit._part(*head[1:]):
                counter["valid_part"] += 1
                counter["anchor_valid_part"] += hit
        audit.feed(ident, event, record)
    native_rows = []
    audit.apply(native_rows)
    evidence = {part.ident for key, action in audit.actions.items() if key not in audit.conflicts for part in action.parts}
    observations = collect(records, review_context=True)
    counter.update(native_actions=len(audit.actions), anchor_action_ids=len(truth & evidence),
                   native_materialized=len(native_rows),
                   anchor_materialized=sum(row.ident in truth for row in native_rows),
                   all_observations=len(observations), anchor_observations=sum(row.ident in truth for row in observations),
                   tagged=sum(bool(row.review_signals) for row in observations))
    report[name] = dict(counter)
print(json.dumps(report))
