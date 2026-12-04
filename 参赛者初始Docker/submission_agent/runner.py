"""DataCon container entry for local detection and bounded evidence review."""
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory, gettempdir
from time import monotonic

from .data_pipeline import load_scenario
from .detection import analyze
from .adapters.zircolite import run_zircolite
from .agent.review import apply_reviews, attach_votes, confidence, review_candidates, scenario_context, make_seed_hook
from .agent.reviewer import GLOBAL_REVIEW_SECONDS, ReviewSession
from .submission.answers import _discover_scenarios, _write_prediction, validate_prediction


LOCAL_RESERVE_SECONDS = 95
SCENE_REVIEW_SECONDS = 70
MIN_BATCH_WINDOW = 30
MAX_IN_FLIGHT = 5


def detect_scene(events, hits):
    if os.environ.get('MOLE_RARITY', '1') != '1':
        return analyze(events, hits)
    base = analyze(events, hits, correlate=False)
    attach_votes(events, base, hits)
    analysis = analyze(events, hits, seed_hook=make_seed_hook(base))
    for candidate in analysis['candidates']:
        candidate.setdefault('confidence', confidence(candidate))
    return analysis


def _review_batch(reviewer, scene, batch, context, deadline):
    remaining = deadline - monotonic()
    if remaining < MIN_BATCH_WINDOW:
        return [], 'deadline', monotonic()
    try:
        reviews, info = reviewer.review(batch, 'live', context, scene=scene, timeout=min(75, remaining - 5))
        status = info['status']
    except Exception:
        # A reviewer failure should never discard the local prediction or log gateway secrets.
        reviews, status = [], 'failed'
    reviewer.record_batch_result(scene, status)
    return reviews, status, monotonic()


def _review_scene(reviewer, scene, batches, context, deadline, batch_limit):
    results = {}
    statuses = set()
    pending = {}
    batches = iter(enumerate(batches[:batch_limit]))
    stop = False
    executor = ThreadPoolExecutor(max_workers=MAX_IN_FLIGHT)
    try:
        while True:
            while (not stop and len(pending) < MAX_IN_FLIGHT and reviewer.can_review(scene)
                   and deadline - monotonic() >= MIN_BATCH_WINDOW):
                item = next(batches, None)
                if item is None:
                    stop = True
                    break
                index, batch = item
                future = executor.submit(_review_batch, reviewer, scene, batch, context, deadline)
                pending[future] = index
            remaining = deadline - monotonic()
            if remaining <= 0:
                statuses.add('deadline')
                break
            if not pending:
                break
            completed, _ = wait(pending, timeout=remaining, return_when=FIRST_COMPLETED)
            if not completed:
                statuses.add('deadline')
                break
            for future in completed:
                index = pending.pop(future)
                part, status, finished = future.result()
                if finished <= deadline:
                    results[index] = part
                    statuses.add(status)
                else:
                    statuses.add('deadline')
                if status in ('disabled', 'budget_exhausted', 'unavailable', 'deadline', 'limit_exceeded'):
                    stop = True
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    return [review for index in sorted(results) for review in results[index]], ','.join(sorted(statuses)) or 'no_candidates'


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
    workspace = Path(gettempdir()) / '0xmole'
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
                scenes_left = len(scenarios) - position
                reserve = LOCAL_RESERVE_SECONDS * scenes_left
                remaining = int(deadline - loaded) - reserve
                if remaining > 0:
                    hits, engine = run_zircolite(events, work, timeout=min(180, remaining))
                else:
                    hits, engine = [], {'status': 'skipped', 'reason': 'Time reserved for output and remaining scenarios'}
                if engine['status'] != 'used':
                    print(f"[runner] {name}: {engine['reason']}", file=sys.stderr)
                matched = monotonic()
                analysis = detect_scene(events, hits)
                detected = monotonic()
                review_deadline = min(detected + SCENE_REVIEW_SECONDS, reviewer.started + GLOBAL_REVIEW_SECONDS - reserve)
                if reviewer.can_review(name) and review_deadline - detected >= MIN_BATCH_WINDOW:
                    before = reviewer.stats()
                    batch_limit = 8 if reviewer.remaining_yuan() / (scenes_left + 1) < 0.30 else 15
                    context = scenario_context(events, analysis)
                    batches = review_candidates(events, analysis)
                    reviews, status = _review_scene(reviewer, name, batches, context, review_deadline, batch_limit)
                    review_elapsed = monotonic() - detected
                    if reviews:
                        analysis = apply_reviews(analysis, reviews)
                    after = reviewer.stats()
                    delta = {key: after[key] - before[key] for key in after}
                    print(f"[review] {name}: {status}, attempts={delta['live_attempts']}, failures={delta['global_failures']}, "
                          f"input_tokens={delta['input_tokens']}, output_tokens={delta['output_tokens']}, "
                          f"accounted_yuan={delta['accounted_yuan']:.6f}, elapsed={review_elapsed:.2f}s", file=sys.stderr)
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
    stats = reviewer.stats()
    print(f"[runner] scenes={len(scenarios)}, failed={failures}, review_attempts={stats['live_attempts']}, "
          f"review_failures={stats['global_failures']}, usage_reports={stats['usage_reports']}, "
          f"reported_input_tokens={stats['input_tokens']}, reported_output_tokens={stats['output_tokens']}, "
          f"accounted_yuan={stats['accounted_yuan']:.6f}, elapsed={monotonic()-reviewer.started:.2f}s",
          file=sys.stderr)
    done.touch()
    return bool(failures)


if __name__ == '__main__':
    raise SystemExit(main())
