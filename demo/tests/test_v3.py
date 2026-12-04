import io
import json
import os
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import redirect_stderr
from dataclasses import replace
from pathlib import Path
from subprocess import TimeoutExpired
from tempfile import TemporaryDirectory
import threading
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from demo.tests.test_detection import event, network
from submission_agent import runner
from submission_agent.agent.review import (apply_reviews, attach_votes, confidence, make_seed_hook,
                                           rank_review_candidates, review_candidates)
from submission_agent.correlation import EvidenceIndex
from submission_agent.detection.rarity import rarity_seeds
from submission_agent.agent.reviewer import ReviewSession
from submission_agent.detection import analyze
from submission_agent.scoring import select_candidates


def candidate(pid, score=0.0, votes=('rarity',), source='votes', **extra):
    return {'physical_id': pid, 'candidate_id': pid, 'action_id': pid, 'score': score,
            'votes': list(votes), 'source': source, 'confidence': 0.35, 'tactics': ['TA0002'],
            'evidence_ids': [pid], 'reasons': [], **extra}


def analysis_of(*candidates):
    prediction, selection = select_candidates(candidates, threshold=0.75, coverage=True)
    return {'prediction': prediction, 'selection': selection, 'candidates': list(candidates)}


def review_of(pid, decision, tactics=()):
    return {'candidate_id': pid, 'decision': decision, 'tactics': list(tactics), 'evidence_ids': [pid]}


class V3CandidateTests(unittest.TestCase):
    def test_pool_filters_and_caps(self):
        candidates = [candidate(f'p{i:03}') for i in range(200)]
        candidates.extend([candidate('a-no-vote', votes=()), candidate('a-high', score=0.90)])
        batches = review_candidates([], {'candidates': candidates})
        self.assertEqual([len(batch) for batch in batches], [10] * 15)
        self.assertEqual([c['physical_id'] for batch in batches for c in batch], [f'p{i:03}' for i in range(150)])

    def test_net_rarity_cannot_fill_pool_or_gain_confidence(self):
        noise = [candidate(f'n{i:03}', votes=(), net_rarity=['address']) for i in range(400)]
        # Defensive coverage for older serialized candidates carrying the contextual tag in votes.
        noise.append(candidate('legacy', votes=('net_rarity',)))
        targets = [candidate(f'p{i}') for i in range(4)]
        batches = review_candidates([], analysis_of(*(noise + targets)))
        self.assertEqual([c['physical_id'] for batch in batches for c in batch], ['p0', 'p1', 'p2', 'p3'])
        self.assertEqual(confidence(noise[0]), 0)
        self.assertEqual(confidence(noise[-1]), 0)
        self.assertEqual(confidence(candidate('mixed', votes=('sigma', 'net_rarity'), sigma_level='medium')), 0.15)
        fresh = {}
        make_seed_hook(analysis_of(noise[0]))(fresh, {'n000': network('n000')})
        self.assertEqual(fresh['n000']['score'], 0)
        self.assertEqual(fresh['n000']['net_rarity'], ['address'])

    def test_isolated_net_rarity_support_cannot_supplement(self):
        for votes in ((), ('net_rarity',)):
            c = candidate('net', votes=votes, confidence=0, net_rarity=['address'])
            result = apply_reviews(analysis_of(c), [review_of('net', 'support', ('TA0011',))])
            self.assertEqual(result['prediction'], {'physical_id_set': [], 'ta_physical_ids': {}})

    def test_net_rarity_with_independent_evidence_is_preserved(self):
        c = candidate('net', votes=('sigma',), sigma_level='high', net_rarity=['address'])
        self.assertEqual(len(review_candidates([], analysis_of(c))), 1)
        result = apply_reviews(analysis_of(c), [review_of('net', 'support', ('TA0011',))])
        self.assertEqual(result['prediction']['physical_id_set'], ['net'])
        local = candidate('local', score=0.85, votes=(), source='process_correlation', net_rarity=['address'])
        self.assertEqual(analysis_of(local)['prediction']['physical_id_set'], ['local'])
        linked = candidate('linked', votes=(), net_rarity=['address'])
        linked['evidence_ids'].append('owner')
        event_list = [network('linked'), event('owner')]
        batches = review_candidates(event_list, analysis_of(local, linked))
        self.assertEqual([entry['physical_id'] for entry in batches[0]], ['local', 'linked'])
        self.assertEqual(batches[0][1]['linked_evidence']['physical_id'], 'owner')

    def test_address_tag_is_separate_but_owner_process_rarity_remains(self):
        owner = replace(event('owner', command=None), raw={'Image': '/usr/bin/python3'})
        flow = replace(network('net'), dst_ip='8.8.8.8')
        marks = rarity_seeds([owner, flow], EvidenceIndex([owner, flow]))
        self.assertEqual([m[0] for m in marks['net']], ['net_rarity'])
        self.assertIn('rarity', [m[0] for m in marks['owner']])
        analysis = attach_votes([owner, flow], analysis_of(), [])
        by_id = {c['physical_id']: c for c in analysis['candidates']}
        self.assertEqual(by_id['net']['votes'], [])
        self.assertTrue(by_id['net']['net_rarity'])
        self.assertEqual(by_id['net']['confidence'], 0)
        self.assertEqual(by_id['owner']['votes'], ['rarity'])
        fresh = {}
        make_seed_hook(analysis)(fresh, {'net': flow, 'owner': owner})
        self.assertEqual(fresh['net']['votes'], [])
        self.assertEqual(fresh['owner']['votes'], ['rarity'])

    def test_low_score_votes_cannot_promote_but_remain_reviewable(self):
        for score in (0.0, 0.65, 0.7499):
            with self.subTest(score=score):
                previous = candidate('low', score, votes=('rarity', 'sigma'), sigma_level='high')
                current = {'low': candidate('low', score, votes=())}
                make_seed_hook(analysis_of(previous))(current, {'low': event('low')})
                c = current['low']
                self.assertGreaterEqual(c['confidence'], 0.55)
                self.assertEqual(c['score'], score)
                self.assertEqual(c['votes'], ['rarity', 'sigma'])
                self.assertEqual(review_candidates([], analysis_of(c))[0][0]['physical_id'], 'low')
        previous = candidate('new', votes=('rarity', 'sigma'), sigma_level='high')
        created = {}
        make_seed_hook(analysis_of(previous))(created, {'new': event('new')})
        self.assertEqual(created['new']['score'], 0)
        self.assertTrue(review_candidates([], analysis_of(created['new'])))

    def test_locally_trusted_votes_still_promote_and_high_scores_are_unchanged(self):
        for score, expected in ((0.75, 0.82), (0.81, 0.82), (0.82, 0.82), (0.90, 0.90), (0.95, 0.95)):
            with self.subTest(score=score):
                previous = candidate('trusted', score, votes=('rarity', 'sigma'), sigma_level='high')
                current = {'trusted': candidate('trusted', score, votes=())}
                make_seed_hook(analysis_of(previous))(current, {'trusted': event('trusted')})
                self.assertEqual(current['trusted']['score'], expected)

    def test_full_rank_key_including_non_process_and_unvoted_pair_counts(self):
        def start(pid, child, parent='parent.exe'):
            return replace(event(pid), raw={'Image': child, 'ParentProcessName': parent})

        events = [network('net'), start('dual', 'app.exe'), start('dual-unvoted', 'app.exe'),
                  start('system', 'C:/Windows/bin.exe'), start('user-low', r'C:\Users\demo\low.exe'),
                  start('user-z', '/var/tmp/z'), start('user-a', '/tmp/a'),
                  start('repeat', '/tmp/repeat'), start('repeat-unvoted', '/tmp/repeat')]
        candidates = [candidate('net'), candidate('dual', votes=('rarity', 'sigma')), candidate('system', 0.8),
                      candidate('user-low'), candidate('user-z', 0.1), candidate('user-a', 0.1), candidate('repeat')]
        rows = rank_review_candidates(events, {'candidates': candidates[::-1]})
        self.assertEqual([(c['physical_id'], count, user) for c, count, user in rows], [
            ('dual', 2, False), ('net', 0, False), ('user-a', 1, True), ('user-z', 1, True),
            ('user-low', 1, True), ('system', 1, False), ('repeat', 2, True),
        ])

    def test_support_promotes_low_score_and_only_uses_model_tactics(self):
        original = analysis_of(candidate('low', rarity_tactics=['TA0002']))
        result = apply_reviews(original, [review_of('low', 'support', ('TA0011',))])
        self.assertEqual(result['prediction'], {'physical_id_set': ['low'], 'ta_physical_ids': {'TA0011': ['low']}})
        self.assertEqual(original['prediction']['physical_id_set'], [])
        for reviews in ([review_of('low', 'exclude')], [review_of('low', 'uncertain')]):
            self.assertEqual(apply_reviews(result, reviews)['prediction'], original['prediction'])
        no_vote = analysis_of(candidate('low', votes=()))
        self.assertEqual(apply_reviews(no_vote, [review_of('low', 'support')])['prediction']['physical_id_set'], [])

    def test_supplement_uses_rarity_fallback_and_does_not_displace_top_three(self):
        preferred = [candidate(pid, 0.83, source='process_correlation') for pid in ('a', 'b', 'c')]
        extra = candidate('low', rarity_tactics=['TA0002'])
        extra['action_id'] = 'a'
        result = apply_reviews(analysis_of(*preferred, extra), [review_of('low', 'support')])
        self.assertEqual(result['prediction']['ta_physical_ids']['TA0002'], ['a', 'b', 'c', 'low'])
        self.assertIn('low', result['prediction']['physical_id_set'])

    def test_votes_can_be_excluded_even_if_already_selected(self):
        original = analysis_of(candidate('v', 0.85), candidate('v2', 0.85, source='zircolite'))
        result = apply_reviews(original, [review_of('v', 'exclude'), review_of('v2', 'exclude')])
        self.assertEqual(result['prediction'], {'physical_id_set': ['v2'], 'ta_physical_ids': {'TA0002': ['v2']}})

    def test_disable_rules_only_suppresses_overrides_and_local_paths(self):
        launch = replace(event('launch', command=None), parent_process_key='shell',
                         raw={'Image': '/tmp/synthetic', 'ParentImage': '/bin/bash'})
        sig = network('sig')
        hits = [{'physical_id': 'sig', 'rule_id': '78567729-ccc2-4cbb-9f67-04b4c0983c03',
                 'title': 'test', 'tactics': []}]
        with patch.dict(os.environ, {'MOLE_DISABLE_RULES': '0'}):
            original = analyze([launch, sig], hits, correlate=False)
        with patch.dict(os.environ, {'MOLE_DISABLE_RULES': '1'}):
            ablated = analyze([launch, sig], hits, correlate=False)
        self.assertEqual([(c['physical_id'], c['score']) for c in original['candidates']], [('launch', 0.65), ('sig', 0.85)])
        self.assertEqual([(c['physical_id'], c['score']) for c in ablated['candidates']], [('sig', 0.62)])


class V3ReviewSessionTests(unittest.TestCase):
    @staticmethod
    def session():
        with patch.object(ReviewSession, 'live_disabled_reason', return_value=None):
            return ReviewSession(Path(__file__))

    def test_concurrent_global_and_scene_admission(self):
        for global_budget, scene_budget in [(0.5, 10), (10, 0.5)]:
            session = self.session()
            session.scene_budget['scene'] = scene_budget
            barrier = threading.Barrier(20)

            def reserve(_):
                barrier.wait(timeout=3)
                return session.reserve('scene', 0.10)

            with self.subTest(global_budget=global_budget), patch(
                'submission_agent.agent.reviewer.BUDGET_YUAN', global_budget,
            ), ThreadPoolExecutor(max_workers=20) as executor:
                self.assertEqual(sum(executor.map(reserve, range(20))), 5)
            self.assertEqual(session.live_attempts, 5)
            self.assertAlmostEqual(session.accounted_yuan, 0.50)
            self.assertAlmostEqual(session.scene_spent['scene'], 0.50)

    def test_settlement_and_failure_limits(self):
        session = self.session()
        self.assertTrue(session.reserve('a', 0.25))
        session.settle('a', 0.25, None)
        self.assertEqual(session.accounted_yuan, 0.25)
        session.settle('a', 0.25, 0.125)
        self.assertEqual(session.accounted_yuan, session.scene_spent['a'])
        self.assertEqual(session.accounted_yuan, 0.125)
        for status in ('failed', 'failed', 'ok', 'failed', 'failed'):
            session.record_batch_result('a', status)
        self.assertTrue(session.can_review('a'))
        session.record_batch_result('a', 'failed')
        session.record_batch_result('a', 'ok')  # A result already in flight cannot reopen admission.
        self.assertFalse(session.reserve('a', 0.01))
        for i in range(5):
            session.record_batch_result(f'later-{i}', 'failed')
        self.assertEqual(session.scene_failures['a'], 5)
        self.assertEqual(session.global_failures, 10)
        self.assertEqual(session.disabled_reason, 'global_failure_limit')
        self.assertFalse(session.reserve('new', 0.01))


class V3RunnerTests(unittest.TestCase):
    def test_worker_uses_its_actual_start_and_skips_expired_jobs(self):
        session = V3ReviewSessionTests.session()
        with patch.object(session, 'review', return_value=([], {'status': 'ok'})) as request:
            with patch.object(runner, 'monotonic', return_value=35):
                runner._review_batch(session, 'scene', [], 'context', 70)
            request.assert_called_once_with([], 'live', 'context', scene='scene', timeout=30)
            with patch.object(runner, 'monotonic', return_value=41):
                self.assertEqual(runner._review_batch(session, 'scene', [], '', 70)[1], 'deadline')
            self.assertEqual(request.call_count, 1)

    def test_hard_cutoff_does_not_drain_slow_workers(self):
        session = V3ReviewSessionTests.session()
        wall_start = monotonic()
        clock = lambda: (monotonic() - wall_start) * 100
        release = threading.Event()
        calls = []

        def slow_review(*args, timeout, **kwargs):
            calls.append((clock(), timeout))
            release.wait(timeout=3)
            return [{'candidate_id': 'too-late'}], {'status': 'ok'}

        # Run a virtual 70-second window in 0.70 wall seconds.
        try:
            with patch.object(runner, 'monotonic', side_effect=clock), patch.object(
                runner, 'wait', side_effect=lambda futures, timeout, **opts: wait(futures, timeout=timeout / 100, **opts),
            ), patch.object(session, 'review', side_effect=slow_review) as review:
                parts, status = runner._review_scene(session, 'scene', [[{}]] * 15, '', 70, 15)
                self.assertIn('deadline', status)
                self.assertEqual(parts, [])
                self.assertEqual(review.call_count, 5)
                self.assertTrue(all(start < 40 and 25 <= timeout <= 65 for start, timeout in calls))
                self.assertLess(clock(), 110)
        finally:
            release.set()

    def test_twenty_one_scenes_keep_local_time_and_write_predictions_on_model_timeout(self):
        session = V3ReviewSessionTests.session()
        now = session.started
        analysis = analysis_of(candidate('local', 0.8, source='zircolite'))
        scenes = [(f'scene-{i:02}', Path(f'{i}/Label_Index.json'), None) for i in range(21)]
        engine_calls, gateway_calls = [], []

        def engine(events, work, *, timeout):
            nonlocal now
            engine_calls.append(timeout)
            now += 95
            return [], {'status': 'used'}

        def gateway(*args, timeout, **kwargs):
            gateway_calls.append(timeout)
            raise TimeoutExpired('mock', timeout)

        with TemporaryDirectory() as output, patch.dict(os.environ, {'DATA_PATH': output, 'ANSWER_PATH': output}), (
            patch.object(runner, 'monotonic', side_effect=lambda: now)
        ), patch.object(runner, 'ReviewSession', return_value=session), patch.object(
            runner, '_discover_scenarios', return_value=scenes,
        ), patch.object(runner, 'load_scenario', return_value=[]), patch.object(
            runner, 'run_zircolite', side_effect=engine,
        ), patch.object(runner, 'detect_scene', return_value=analysis), patch.object(
            runner, 'review_candidates', return_value=[[{'candidate_id': 'local'}]],
        ), patch('submission_agent.agent.reviewer.subprocess.run', side_effect=gateway), redirect_stderr(io.StringIO()):
            self.assertEqual(runner.main(), 0)
            self.assertTrue((Path(output) / 'done.txt').is_file())
            for name, _, _ in scenes:
                prediction = Path(output) / name / 'predict.json'
                self.assertEqual(json.loads(prediction.read_text()), analysis['prediction'])
        self.assertEqual(engine_calls, [180] * 21)
        self.assertEqual(gateway_calls, [65] * 10)
        self.assertEqual(session.disabled_reason, 'global_failure_limit')

    def test_low_budget_reduces_cap_to_eight_batches(self):
        session = V3ReviewSessionTests.session()
        session.remaining_yuan = Mock(return_value=0.29)
        analysis = analysis_of()
        with TemporaryDirectory() as output, patch.dict(os.environ, {'DATA_PATH': output, 'ANSWER_PATH': output}), (
            patch.object(runner, 'ReviewSession', return_value=session)
        ), patch.object(runner, '_discover_scenarios', return_value=[('s', Path('s/index'), None)]), patch.object(
            runner, 'load_scenario', return_value=[],
        ), patch.object(runner, 'run_zircolite', return_value=([], {'status': 'used'})), patch.object(
            runner, 'detect_scene', return_value=analysis,
        ), patch.object(runner, '_review_scene', return_value=([], 'ok')) as dispatch, redirect_stderr(io.StringIO()):
            self.assertEqual(runner.main(), 0)
        self.assertEqual(dispatch.call_args.args[-1], 8)
