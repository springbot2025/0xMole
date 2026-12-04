"""DataCon container entry for local detection and bounded evidence review."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
import sys

from .data_pipeline import load_scenario
from .detection import analyze
from .adapters.zircolite import run_zircolite
from .agent.review import apply_reviews, review_scene
from .agent.context import scene_context
from .agent.reviewer import CAMPAIGN_REVIEW_SECONDS, ReviewSession
from .agent.tactics import apply_tactic_labels, label_tactics
from .submission.answers import _discover_scenarios, _write_prediction, validate_prediction


def _verification(info):
    check = info.get("verification")
    if not check:
        return "-"
    return f"{check.get('model', '-')}:{check['status']}:{check.get('agreed', 0)}/{check.get('checked', 0)}"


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
    glm_scenes = 0
    glm_effective_scenes = 0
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
                local_prediction = analysis['prediction']
                detected = monotonic()
                review_deadline = min(reviewer.started + CAMPAIGN_REVIEW_SECONDS, deadline - reserve)
                scene = None if reviewer.disabled_reason else scene_context(events, analysis)
                reviews, batches = review_scene(events, analysis, reviewer, 'live',
                                                rule_hits=len(hits), deadline=review_deadline,
                                                remaining_scenes=len(scenarios) - position, scene=scene)
                if reviews:
                    analysis = apply_reviews(analysis, reviews)
                tactic_reviews, tactic_info = label_tactics(events, analysis, reviewer, 'live', scene=scene,
                                                            deadline=review_deadline,
                                                            remaining_scenes=len(scenarios) - position)
                added_tactics = 0
                if tactic_reviews:
                    analysis, added_tactics = apply_tactic_labels(analysis, tactic_reviews)
                glm_reviewed = any(info['status'] == 'ok' and info.get('model', '').startswith('glm-')
                                   for info in batches)
                glm_scenes += glm_reviewed
                glm_effective_scenes += glm_reviewed and analysis['prediction'] != local_prediction
                for batch_number, info in enumerate(batches, 1):
                    attempts = ",".join(info.get("attempted_models", ())) or "-"
                    finish = info.get("finish_reason") or "-"
                    print(f"[review] {name}: batch={batch_number}, candidates={info['candidate_count']}, "
                          f"exploration={info['exploration_count']}, outcomes={info['exploration_outcomes']}, "
                          f"{info['status']}, models={attempts}, decisions={info['decision_counts']}, "
                          f"verification={_verification(info)}, "
                          f"finish_reason={finish}, accounted_yuan={info['accounted_yuan']:.6f}, "
                          f"elapsed={monotonic()-detected:.2f}s", file=sys.stderr)
                if tactic_info:
                    print(f"[tactics] {name}: candidates={tactic_info['candidate_count']}, {tactic_info['status']}, "
                          f"models={','.join(tactic_info.get('attempted_models', ())) or '-'}, "
                          f"verification={_verification(tactic_info)}, added={added_tactics}, "
                          f"accounted_yuan={reviewer.accounted_yuan:.6f}", file=sys.stderr)
                prediction = analysis['prediction']
                validate_prediction(prediction)
                _write_prediction(answer / name / 'predict.json', prediction)
                print(
                    f"[runner] {name}: {len(events)} records, {len(hits)} rule hits, "
                    f"candidates={len(analysis['candidates'])}, "
                    f"predicted_ids={len(prediction['physical_id_set'])}, tactics={len(prediction['ta_physical_ids'])}, "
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
          f"glm_reviewed_scenes={glm_scenes}, glm_scenes_with_changed_prediction={glm_effective_scenes}, "
          f"usage_reports={reviewer.usage_reports}, reported_input_tokens={reviewer.input_tokens}, "
          f"reported_output_tokens={reviewer.output_tokens}, "
          f"accounted_yuan={reviewer.accounted_yuan:.6f}, elapsed={monotonic()-reviewer.started:.2f}s",
          file=sys.stderr)
    done.touch()
    return bool(failures)


if __name__ == '__main__':
    raise SystemExit(main())
