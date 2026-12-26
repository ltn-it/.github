"""One actual request writer through the protected default's migration."""

import copy
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import workflow_control as control
import workflow_website_transition as website
from test_workflow_website_transition import subject


class RequestOwner(unittest.TestCase):
    def setUp(self):
        self.pull = copy.deepcopy(subject())
        self.pull["number"] = 692
        self.pull["base"]["sha"] = "c" * 40
        self.pull["head"].update(sha="d" * 40, ref=website.ADOPTION_BRANCH)

    def test_only_the_fixed_litroc_adoption_delegates_to_actual_legacy_writer(self):
        with mock.patch.object(website, "adoption_subject", return_value=True) as boundary:
            self.assertEqual(control.copilot_request_owner(mock.Mock(), website.REPOSITORY, self.pull), "legacy")
        boundary.assert_called_once_with(mock.ANY, website.REPOSITORY, "c" * 40, self.pull)

    def test_litdeg_retains_common_funding_because_legacy_cannot_request(self):
        self.pull["user"] = {"login": "litdeg", "id": 247824904, "type": "User"}
        with mock.patch.object(website, "adoption_subject", side_effect=AssertionError("legacy actor not eligible")):
            self.assertEqual(control.copilot_request_owner(mock.Mock(), website.REPOSITORY, self.pull), "common")

    def test_other_subjects_keep_the_existing_writer(self):
        with mock.patch.object(website, "adoption_subject", return_value=False):
            self.assertEqual(control.copilot_request_owner(mock.Mock(), "ltn-it/other", self.pull), "common")


class OneReadinessBudget(unittest.TestCase):
    def setUp(self):
        self.pull = dict(subject(), draft=False, state="open", labels=[], title="Fixture", body="")
        self.pull["number"] = 692
        self.pull["base"]["sha"] = "c" * 40
        self.pull["head"].update(sha="d" * 40, ref=website.ADOPTION_BRANCH)
        self.now = 0
        self.review = {"id": 800, "head": "d" * 40, "service_run": 900}

    def sleep(self, seconds):
        self.now += seconds

    def test_existing_request_delivery_and_quality_share_one_wallclock_budget(self):
        with (mock.patch.object(website, "adoption_subject", return_value=True),
              mock.patch.object(control, "current_copilot_review", side_effect=[None, None, self.review, self.review]),
              mock.patch.object(control, "copilot_deliveries", return_value=[]),
              mock.patch.object(control, "live_pull", return_value=self.pull),
              mock.patch.object(control.time, "monotonic", side_effect=lambda: self.now),
              mock.patch.object(control.time, "sleep", side_effect=self.sleep),
              mock.patch.object(website, "wait_quality") as quality):
            result = control.copilot_review_evidence(mock.Mock(), website.REPOSITORY, self.pull,
                                                    {"quality": website.QUALITY})
        self.assertEqual(result, self.review)
        self.assertEqual(self.now, 15)
        self.assertEqual(quality.call_args.kwargs["seconds"], 2385)

    def test_failed_real_delivery_does_not_wait_or_retry_request(self):
        with (mock.patch.object(website, "adoption_subject", return_value=True),
              mock.patch.object(control, "current_copilot_review", return_value=None),
              mock.patch.object(control, "copilot_deliveries", return_value=[{"status": "completed", "conclusion": "failure"}]),
              mock.patch.object(control, "live_pull", return_value=self.pull),
              mock.patch.object(control.time, "monotonic", side_effect=lambda: self.now),
              mock.patch.object(control.time, "sleep") as sleep,
              self.assertRaisesRegex(control.ControlError, "no-automatic-retry")):
            control.copilot_review_evidence(mock.Mock(), website.REPOSITORY, self.pull, {"quality": website.QUALITY})
        sleep.assert_not_called()

    def test_api_time_cannot_extend_the_phase_budget(self):
        def delayed(*args):
            self.now += 2401
            return self.review
        with (mock.patch.object(website, "adoption_subject", return_value=True),
              mock.patch.object(control, "current_copilot_review", side_effect=delayed),
              mock.patch.object(control.time, "monotonic", side_effect=lambda: self.now),
              mock.patch.object(website, "wait_quality") as quality,
              self.assertRaisesRegex(control.ControlError, "deadline")):
            control.copilot_review_evidence(mock.Mock(), website.REPOSITORY, self.pull, {"quality": website.QUALITY})
        quality.assert_not_called()

    def test_initial_pilot_without_retained_review_cannot_wait_for_another_one(self):
        pilot = dict(subject(), draft=False, state="open", labels=[], title="Fixture", body="")
        with (mock.patch.object(control, "copilot_review", return_value=None),
              mock.patch.object(control.time, "sleep") as sleep,
              self.assertRaisesRegex(control.ControlError, "no-new-request")):
            control.copilot_review_evidence(mock.Mock(), website.REPOSITORY, pilot, {"quality": website.QUALITY})
        sleep.assert_not_called()
