"""DataCon container entry for the offline detector."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
import sys

from .data_pipeline import load_scenario
from .detection import analyze
from .adapters.zircolite import run_zircolite
from .submission.answers import _discover_scenarios, _write_prediction, validate_prediction


def main():
    data = Path(os.environ['DATA_PATH'])
    answer = Path(os.environ['ANSWER_PATH'])
    scenarios = _discover_scenarios(data)
    if not scenarios:
        raise ValueError(f'No indexed scenarios in {data}')
    answer.mkdir(parents=True, exist_ok=True)
    done = answer / 'done.txt'
    done.unlink(missing_ok=True)
    workspace = Path('/tmp/0xmole')
    workspace.mkdir(parents=True, exist_ok=True)
    deadline = monotonic() + 55 * 60
    failures = 0
    for position, (name, index, _) in enumerate(scenarios, start=1):
        started = monotonic()
        try:
            with TemporaryDirectory(prefix='scene-', dir=workspace) as temporary:
                work = Path(temporary)
                events = load_scenario(index.parent)
                remaining = int(deadline - monotonic()) - 30 * (len(scenarios) - position)
                if remaining > 0:
                    hits, engine = run_zircolite(events, work, timeout=min(180, remaining))
                else:
                    hits, engine = [], {'status': 'skipped', 'reason': 'Time reserved for output and remaining scenarios'}
                if engine['status'] != 'used':
                    print(f"[runner] {name}: {engine['reason']}", file=sys.stderr)
                prediction = analyze(events, hits)['prediction']
                validate_prediction(prediction)
                _write_prediction(answer / name / 'predict.json', prediction)
                print(f"[runner] {name}: {len(events)} records, {len(hits)} rule hits, {monotonic()-started:.2f}s, engine={engine['status']}", file=sys.stderr)
                del events
        except Exception as error:
            failures += 1
            print(f'[runner] {name}: {type(error).__name__}: {error}', file=sys.stderr)
            _write_prediction(answer / name / 'predict.json', {'ta_physical_ids': {}, 'physical_id_set': []})
    done.touch()
    return bool(failures)


if __name__ == '__main__':
    raise SystemExit(main())
