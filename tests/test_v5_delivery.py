import json
import unittest

from lab import agent, v5_delivery
from lab import v5, v5_review, v5_run
from unittest.mock import patch


class Delivery(unittest.TestCase):
    def test_future_runner_uses_updated_gate_and_pins_code_without_changing_replay(self):
        gate = v5_review.SingleRequest
        original = v5.CODE
        def check():
            self.assertIs(v5_review.SingleRequest, v5_delivery.ReviewRequest)
            self.assertIn("v5_delivery.py", v5.CODE)
            self.assertIn("v5_run.py", v5.CODE)
        with patch.object(v5, "main", check):
            v5_run.main()
        self.assertIs(v5_review.SingleRequest, gate)
        self.assertIs(v5.CODE, original)

    def request(self, suffix=None, **kwargs):
        user = {"role": "user", "content": "exact observations"}
        return json.dumps({"messages": [user] + (suffix or []), "model": agent.MODEL, **kwargs}).encode()

    def test_tools_update_can_follow_prompt_without_allowing_second_call(self):
        update = {"role": "user", "content": "System prompt update.\n## Tooling\nTools disabled."}
        once = v5_delivery.ReviewRequest("exact observations")
        _, receipt = once(self.request([update]), 7)
        self.assertTrue(receipt["no_tools"])
        self.assertEqual(receipt["system_updates"], 1)
        with self.assertRaises(RuntimeError):
            once(self.request(), 7)

    def test_reject_extra_task_wrong_prompt_and_tool_schemas(self):
        for body in (self.request([{"role": "user", "content": "another task"}]),
                     self.request(tools=[{"name": "exec"}]), self.request().replace(b"exact", b"altered")):
            with self.assertRaises(RuntimeError):
                v5_delivery.ReviewRequest("exact observations")(body, 7)
