"""Report gold process ranks with the production sort; labels never enter detection."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from submission_agent.adapters.zircolite import run_zircolite
from submission_agent.agent.review import REVIEW_POOL_SIZE, has_review_evidence, rank_review_candidates
from submission_agent.correlation import image
from submission_agent.data_pipeline import load_scenario
from submission_agent.runner import detect_scene
from submission_agent.scoring import HIGH_CONFIDENCE, effective_votes


def net_rarity_class(candidate):
    if not (candidate.get('net_rarity') or 'net_rarity' in candidate.get('votes', ())):
        return None
    if effective_votes(candidate):
        return 'with_independent_votes'
    return 'with_structural_evidence' if has_review_evidence(candidate) else 'isolated'


def pool_summary(events, rows):
    """Describe the actual bounded pool, not the full ranked candidate list."""
    by_id = {e.physical_id: e for e in events}
    kinds, network = Counter(), Counter()
    owner_only = 0
    for c, _, _ in rows[:REVIEW_POOL_SIZE]:
        event = by_id.get(c['physical_id'])
        kinds[event.event_type if event is not None else 'unknown'] += 1
        if category := net_rarity_class(c):
            network[category] += 1
        reasons = [r for r in c['reasons'] if not r.startswith('Sigma')]
        if (event is not None and event.event_type == 'process' and effective_votes(c) == {'rarity'}
                and reasons and all(r.startswith('本主机罕见程序 ') and '发起了仅本主机出现的外部连接' in r
                                    for r in reasons)):
            owner_only += 1
    return {'size': min(len(rows), REVIEW_POOL_SIZE), 'event_types': dict(sorted(kinds.items())),
            'net_rarity': {key: network[key] for key in ('isolated', 'with_independent_votes',
                                                         'with_structural_evidence')},
            'owner_connection_only': owner_only}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('scene', type=Path, help='Scene directory with Label_Index.json and data/')
    parser.add_argument('label', type=Path, help='Offline Label.json for the scene')
    args = parser.parse_args()

    events = load_scenario(args.scene)
    with TemporaryDirectory(prefix='mole-rank-') as work:
        hits, engine = run_zircolite(events, Path(work), timeout=180)
    if engine['status'] != 'used':
        parser.exit(2, f"Zircolite {engine['status']}: {engine['reason']}\n")
    analysis = detect_scene(events, hits)
    rows = rank_review_candidates(events, analysis)
    ranks = {c['physical_id']: (rank, count, user_dir) for rank, (c, count, user_dir) in enumerate(rows, 1)}
    candidates = {c['physical_id']: c for c in analysis['candidates']}

    # Only join labels after all candidates have been ranked.
    gold = set(json.loads(args.label.read_text(encoding='utf-8'))['physical_id_set'])
    processes = {e.physical_id: e for e in events if e.event_type == 'process'}
    gold_processes = gold & processes.keys()
    rarity_hits = {pid for pid in gold_processes if 'rarity' in candidates.get(pid, {}).get('votes', ())}
    kept = sum(pid in ranks and ranks[pid][0] <= REVIEW_POOL_SIZE for pid in rarity_hits)
    non_process = sum(c['physical_id'] not in processes for c, _, _ in rows)
    voted = sum(bool(effective_votes(c)) for c in candidates.values())
    net_totals = Counter(category for c in candidates.values() if (category := net_rarity_class(c)))
    print(f'{args.scene.name}: voted={voted} review_pool={len(rows)} '
          f'gold_process={len(gold_processes)} rarity_hit={len(rarity_hits)}')
    print('  net_rarity_total=' + json.dumps(dict(sorted(net_totals.items())), sort_keys=True))
    print('  top_pool=' + json.dumps(pool_summary(events, rows), sort_keys=True))
    print('  rank  pair_count  in_user_dir  rarity  physical_id  name')
    for pid in sorted(gold_processes, key=lambda pid: (ranks.get(pid, (len(rows) + 1,))[0], pid)):
        event = processes[pid]
        child = image(event.raw.get('Image')).rsplit('/', 1)[-1] or '?'
        parent = image(event.raw.get('ParentImage') or event.raw.get('ParentProcessName')).rsplit('/', 1)[-1]
        rank, count, user = ranks.get(pid, ('-', '-', '-'))
        c = candidates.get(pid)
        status = '' if rank != '-' else (' [high confidence]' if c and c['score'] >= HIGH_CONFIDENCE
                                         else ' [no review evidence]')
        print(f'  {rank:>4}  {count:>10}  {str(user):>11}  {str(pid in rarity_hits):>6}  {pid}  {child}'
              + (f' (parent={parent})' if parent else '') + status)
    print(f'Top-{REVIEW_POOL_SIZE} retained: {kept}/{len(rarity_hits)}; non-process review candidates: {non_process}')


if __name__ == '__main__':
    main()
