"""Portable tests for the model/host boundary. No access to the local lab."""
import json
import unittest

from lab.access_request import validate_request
from lab.history import TOOL


UID = "ct-123456789abc"
REASON = "I need the last two revisions to explain this rollout."


def answer(**changes):
    return json.dumps({"request": {"dashboard": UID, "tool": TOOL, "reason": REASON, **changes}})


class AccessRequestTests(unittest.TestCase):
    def test_exact_fields_no_normalization(self):
        for reason in (REASON, "x" * 20, "X" * 240, "<strong>Rollout</strong>  details & history"):
            with self.subTest(reason=reason):
                self.assertEqual(validate_request(answer(reason=reason), UID, TOOL),
                                 {"tool": TOOL, "dashboard": UID, "reason": reason})

    def test_text_limits(self):
        for why in (None, False, 123, {}, [], "", "x" * 19, "a" * 241, " " + REASON, REASON + " ",
                    REASON + "\nOK", REASON + "\rOK", REASON + "\tOK", REASON + "\x1b[0m",
                    REASON + "\x7f", REASON + "ı", REASON + "\u202e", REASON + "\0"):
            with self.subTest(reason=why), self.assertRaises(ValueError):
                validate_request(answer(reason=why), UID, TOOL)

    def test_envelope_duplicate_keys_and_scope(self):
        raw = answer()
        for proposal in (None, b"{}", "null", "true", "[]", "{}", '{"request":null}', '{"request":[]}',
                         raw + raw, "markdown " + raw, '{"error":"incomplete"}', '{"request":{}}',
                         raw.replace('"request":', '"request":null,"request":'),
                         raw.replace('"reason":', '"reason":null,"reason":'),
                         raw.replace('"tool":', '"tool":"wrong","tool":'),
                         raw.replace('"dashboard":', '"dashboard":"wrong","dashboard":'),
                         raw.replace('"request":', '"ttl":90,"request":'), answer(ttl=90), answer(uses=1),
                         answer(session="abc"), answer(tool="create_folder"), answer(tool=None),
                         answer(dashboard="ct-123456789abd"), answer(dashboard=None)):
            with self.subTest(proposal=proposal), self.assertRaises(ValueError):
                validate_request(proposal, UID, TOOL)
        for uid, tool in ((UID, "search_dashboards"), (UID, None), ("wrong", TOOL), (None, TOOL)):
            with self.subTest(uid=uid, tool=tool), self.assertRaises(ValueError):
                validate_request(answer(dashboard=uid, tool=tool), uid, tool)
        with self.assertRaises(ValueError):
            validate_request(raw, UID, "search_dashboards")
