"""Batch budget isolation, provider throttling and review capacity regressions."""

from time import monotonic
import unittest
from unittest.mock import patch

import test_hybrid as fixtures
from oxmole.model_client import LARGE_JOB_BUDGET, SMALL_JOB_BUDGET, UNITS_PER_YUAN


class ModelCapacityTests(unittest.TestCase):
    def test_only_completed_scenes_fund_another_scene_and_late_usage_is_settled(self):
        client = fixtures.ModelClientTests.client(budget=900)
        first, active, future = [client.scene_allowance(3) for _ in range(3)]
        self.assertFalse(client._reserve(301, active))
        self.assertTrue(client._reserve(100, first))
        client.close_scene(first)
        client.close_scene(first)
        self.assertFalse(client._reserve(1, first))
        self.assertFalse(client._reserve(501, active))
        self.assertTrue(client._reserve(500, active))
        self.assertTrue(client._reserve(300, future))
        client._settle({"usage": {"prompt_tokens": 10, "completion_tokens": 0}}, 100, first)
        self.assertTrue(client._reserve(80, active))
        self.assertFalse(client._reserve(1, active))
        self.assertEqual(client.diagnostics()["shared_reservations"], 2)

    def test_provider_usage_above_reservation_stops_future_calls(self):
        client = fixtures.ModelClientTests.client(budget=900)
        scene = client.scene_allowance(3)
        self.assertTrue(client._reserve(100, scene))
        client.close_scene(scene)
        client._settle({"usage": {"prompt_tokens": 200, "completion_tokens": 6}}, 100, scene)
        self.assertTrue(client.diagnostics()["disabled"])
        self.assertEqual(client.diagnostics()["reported_completion_tokens"], 6)
        self.assertFalse(client._reserve(1, client.scene_allowance(3)))
        self.assertEqual((SMALL_JOB_BUDGET, LARGE_JOB_BUDGET), (3*UNITS_PER_YUAN, 20*UNITS_PER_YUAN))

    def test_short_throttle_retries_once_and_payment_failure_stops(self):
        connection = fixtures.ModelClientTests.connection
        connections = [connection(429, headers={"Retry-After": "1"}),
                       connection(200, '{"findings":[]}'), connection(402)]
        client = fixtures.ModelClientTests.client()
        with patch("oxmole.model_client.http.client.HTTPSConnection", side_effect=connections) as connect:
            deadline = monotonic() + 5
            self.assertEqual(client.review("JSON", "{}", deadline=deadline), {"findings": []})
            self.assertIsNone(client.review("JSON", "{}", deadline=deadline))
            self.assertIsNone(client.review("JSON", "{}", deadline=deadline))
        self.assertEqual(connect.call_count, 3)
        self.assertEqual(client.diagnostics()["rate_limit_retries"], 1)
        self.assertEqual(client.diagnostics()["http_402"], 1)

    def test_long_throttle_is_not_shortened_to_fit_wave(self):
        client = fixtures.ModelClientTests.client()
        client._status(429, "120")
        self.assertGreater(client._blocked_until - monotonic(), 119)
