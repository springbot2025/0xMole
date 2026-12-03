"""DataCon container entry for local detection and bounded evidence review."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
import sys

from .data_pipeline import load_scenario
from .detection import analyze
from .adapters.zircolite import run_zircolite
from .agent.review import apply_reviews, attach_rarity_seeds, review_candidates, scenario_context
from .agent.reviewer import ReviewSession
from .submission.answers import _discover_scenarios, _write_prediction, validate_prediction


def main():
    reviewer = ReviewSession(Path('/opt/contest/bin/mole-review'))
    if reviewer.disabled_reason:
        print(f'[review] {reviewer.disabled_reason}，沿用本地结果', file=sys.stderr)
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
    deadline = reviewer.started + 55 * 60
    failures = 0
    for position, (name, index, _) in enumerate(scenarios, start=1):
        started = monotonic()
        try:
            with TemporaryDirectory(prefix='scene-', dir=workspace) as temporary:
                work = Path(temporary)
                events = load_scenario(index.parent)
                loaded = monotonic()
                reserve = 45 * (len(scenarios) - position)
                remaining = int(deadline - loaded) - reserve
                if remaining > 0:
                    hits, engine = run_zircolite(events, work, timeout=min(180, remaining))
                else:
                    hits, engine = [], {'status': 'skipped', 'reason': 'Time reserved for output and remaining scenarios'}
                if engine['status'] != 'used':
                    print(f"[runner] {name}: {engine['reason']}", file=sys.stderr)
                matched = monotonic()
                analysis = analyze(events, hits)
                if os.environ.get('MOLE_RARITY', '1') == '1':
                    attach_rarity_seeds(events, analysis)
                detected = monotonic()
                if not reviewer.disabled_reason and min(reviewer.started + 50 * 60, deadline - reserve) - detected >= 20:
                    reviews, info = [], {'status': 'no_candidates'}
                    context = scenario_context(events, analysis)
                    for batch in review_candidates(events, analysis):
                        if min(reviewer.started + 50 * 60, deadline - reserve) - monotonic() < 20:
                            break
                        part, info = reviewer.review(batch, 'live', context)
                        reviews.extend(part)
                        if info['status'] in ('disabled', 'budget_exhausted'):
                            break
                    if reviews:
                        analysis = apply_reviews(analysis, reviews)
                    print(f"[review] {name}: {info['status']}, accounted_yuan={info['accounted_yuan']:.6f}, "
                          f"elapsed={monotonic()-detected:.2f}s", file=sys.stderr)
                prediction = analysis['prediction']
                validate_prediction(prediction)
                _write_prediction(answer / name / 'predict.json', prediction)
                print(
                    f"[runner] {name}: {len(events)} records, {len(hits)} rule hits, "
                    f"load={loaded-started:.2f}s, engine={engine['status']}:{matched-loaded:.2f}s, "
                    f"detect={detected-matched:.2f}s, total={monotonic()-started:.2f}s",
                    file=sys.stderr,
                )
                del events
        except Exception as error:
            failures += 1
            print(f'[runner] {name}: {type(error).__name__}: {error}', file=sys.stderr)
            _write_prediction(answer / name / 'predict.json', {'ta_physical_ids': {}, 'physical_id_set': []})
    print(f"[runner] scenes={len(scenarios)}, failed={failures}, review_attempts={reviewer.live_attempts}, "
          f"usage_reports={reviewer.usage_reports}, reported_input_tokens={reviewer.input_tokens}, "
          f"reported_output_tokens={reviewer.output_tokens}, "
          f"accounted_yuan={reviewer.accounted_yuan:.6f}, elapsed={monotonic()-reviewer.started:.2f}s",
          file=sys.stderr)
    done.touch()
    return bool(failures)


if __name__ == '__main__':
    raise SystemExit(main())
