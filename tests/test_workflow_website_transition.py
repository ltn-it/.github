"""Initial admission is Source-owned and cannot widen to another subject."""

import copy
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import workflow_control as control
import workflow_website_transition as website
from workflow_control import ControlError


def subject():
    repo = {"id": website.REPOSITORY_ID, "full_name": website.REPOSITORY}
    return {"number": 691, "user": {"id": 76040632, "login": "litroc", "type": "User"},
            "base": {"sha": website.BASE, "ref": "develop", "repo": copy.deepcopy(repo)},
            "head": {"sha": website.HEAD, "ref": website.FEATURE, "repo": copy.deepcopy(repo)}}


class API:
    def __init__(self):
        self.repo = {"id": website.REPOSITORY_ID, "full_name": website.REPOSITORY,
                     "private": True, "archived": False, "disabled": False, "default_branch": "develop"}
        self.branch = {"protected": True, "commit": {"sha": website.BASE}}

    def call(self, endpoint):
        if endpoint == "repos/" + website.REPOSITORY:
            return self.repo
        if endpoint == "repos/" + website.REPOSITORY + "/branches/develop":
            return self.branch
        if endpoint.startswith("repos/" + website.REPOSITORY + "/git/commits/"):
            return {"sha": endpoint.rsplit("/", 1)[1], "parents": []}
        raise AssertionError(endpoint)


class InitialWebsitePolicy(unittest.TestCase):
    def policy(self, api=None, pull=None):
        return website.policy(api or API(), website.REPOSITORY, website.BASE,
                              "a" * 40, subject() if pull is None else pull)

    def test_exact_initial_policy_and_no_approval_effect(self):
        result = self.policy()
        self.assertEqual(result["quality"], website.QUALITY)
        self.assertEqual(result["accepted_sources"], [])
        self.assertFalse(result["artifact_publication"])
        self.assertNotIn("review", result)
        result["quality"][0]["job"] = "altered"
        self.assertEqual(self.policy()["quality"], website.QUALITY)

    def test_other_scope_retains_regular_policy(self):
        self.assertIsNone(website.policy(API(), "ltn-it/other", website.BASE, "a" * 40, subject()))
        self.assertIsNone(website.policy(API(), website.REPOSITORY, "b" * 40, "a" * 40, subject()))

    def test_existing_policy_entry_uses_normal_source_lineage(self):
        result = control.policy(API(), website.REPOSITORY, website.BASE, "a" * 40, pull=subject())
        self.assertIn("a" * 40, result["accepted_sources"])
        self.assertEqual(result["quality"], website.QUALITY)

    def test_only_authenticated_review17_is_reused(self):
        result = {"id": website.REVIEW, "head": website.HEAD, "service_run": website.SERVICE_RUN}
        with mock.patch.object(control, "copilot_review", return_value=result) as reader:
            self.assertIs(control.current_copilot_review(API(), website.REPOSITORY, subject()), result)
        reader.assert_called_once()

    def test_missing_or_different_review_cannot_fund_another_request(self):
        for result in (None, {}, {"id": website.REVIEW + 1, "head": website.HEAD,
                                 "service_run": website.SERVICE_RUN},
                       {"id": website.REVIEW, "head": "b" * 40, "service_run": website.SERVICE_RUN},
                       {"id": website.REVIEW, "head": website.HEAD, "service_run": 7}):
            with (self.subTest(result=result),
                  mock.patch.object(control, "copilot_review", return_value=result),
                  self.assertRaisesRegex(ControlError, "no-new-request")):
                control.current_copilot_review(API(), website.REPOSITORY, subject())

    def test_other_repository_review_behavior_is_preserved(self):
        with mock.patch.object(control, "copilot_review", return_value=None):
            self.assertIsNone(control.current_copilot_review(API(), "ltn-it/other", subject()))

    def test_subject_or_author_change_denied(self):
        for field, value in (("number", 692), ("user", {"id": 7, "login": "litroc", "type": "User"})):
            with self.subTest(field=field), self.assertRaises(ControlError):
                self.policy(pull=dict(subject(), **{field: value}))

    def test_fork_and_main_not_admitted(self):
        for side, field, value in (("head", "sha", "b" * 40), ("base", "ref", "main"),
                                   ("head", "repo", {"id": 7, "full_name": website.REPOSITORY})):
            pull = subject()
            pull[side][field] = value
            with self.subTest(side=side, field=field), self.assertRaises(ControlError):
                self.policy(pull=pull)

    def test_live_identity_and_protection_are_not_optional(self):
        for change in (lambda a: a.repo.update(id=7), lambda a: a.repo.update(private=False),
                       lambda a: a.branch.update(protected=False),
                       lambda a: a.branch["commit"].update(sha="b" * 40)):
            api = API()
            change(api)
            with self.assertRaises(ControlError):
                self.policy(api=api)
