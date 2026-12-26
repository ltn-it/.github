"""Private runtime boundaries; synthetic fixtures cannot activate a native rule."""

import copy
import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import workflow_control as control
import workflow_website_transition as website
from test_workflow_website_transition import API, subject


def descriptor():
    raw = b"trusted test fixture; never a deployed runtime\n"
    return {"version": 1, "repository": website.REPOSITORY, "repository_id": website.REPOSITORY_ID,
            "branch": "develop", "initial": {"number": 691, "base": website.BASE, "head": website.HEAD},
            "runtime": {"repository": website.SOURCE_REPOSITORY, "revision": "a" * 40,
                        "files": {path: hashlib.sha256(raw).hexdigest() for path in website.RUNTIME_FILES}},
            "normal": {"quality": website.QUALITY, "signal": ".github/workflows/review-events.yml",
                       "receiver": ".github/workflows/delivery-operations.yml"}}


def native_result():
    return {"version": 1, "kind": "website691-native-continuation", "repository_id": website.REPOSITORY_ID,
            "base": website.BASE, "head": website.HEAD, "review_id": website.REVIEW}


class PrivateRuntime(unittest.TestCase):
    def test_defining_descriptor_not_a_consumer_flag(self):
        with mock.patch.object(Path, "read_bytes", return_value=json.dumps(descriptor()).encode()):
            self.assertEqual(website.descriptor(), descriptor())
        for change in (lambda d: d.update(repository="ltn-it/other"),
                       lambda d: d["initial"].update(number=692),
                       lambda d: d["runtime"].update(repository="ltn-it/website"),
                       lambda d: d["runtime"].update(revision=None),
                       lambda d: d["runtime"]["files"].pop("scripts/website-main-review.py"),
                       lambda d: d["normal"].update(signal="candidate-signal.yml")):
            value = descriptor()
            change(value)
            with (self.subTest(change=change),
                  mock.patch.object(Path, "read_bytes", return_value=json.dumps(value).encode()),
                  self.assertRaises(control.ControlError)):
                website.descriptor()

    def test_four_pinned_source_files_and_only_consumer_credential_in_container(self):
        raw = b"trusted test fixture; never a deployed runtime\n"
        result = subprocess.CompletedProcess([], 0, json.dumps(native_result()).encode(), b"")
        with (mock.patch.object(website, "descriptor", return_value=descriptor()),
              mock.patch.object(website.SourceRead, "file", return_value=raw) as reader,
              mock.patch.object(website.subprocess, "run", return_value=result) as run):
            proof = website.evidence(API(), website.REPOSITORY, subject(), additional_quality=True)
        self.assertEqual(reader.call_count, 4)
        self.assertEqual({call.args[1] for call in reader.call_args_list}, website.RUNTIME_FILES)
        self.assertTrue(all(call.args[0] == website.SOURCE_REPOSITORY
                            and call.args[2] == "a" * 40 for call in reader.call_args_list))
        command = run.call_args.args[0]
        self.assertIn("--additional-quality", command)
        self.assertIn("--env", command)
        self.assertIn("GH_TOKEN", command)
        self.assertNotIn("WEBSITE_SOURCE_READ_TOKEN", " ".join(command))
        self.assertNotIn("RELEASE_AUTOMATION_APP_PRIVATE_KEY", " ".join(command))
        self.assertEqual(proof["runtime_revision"], "a" * 40)

    def test_substituted_source_never_executes(self):
        with (mock.patch.object(website, "descriptor", return_value=descriptor()),
              mock.patch.object(website.SourceRead, "file", return_value=b"changed"),
              mock.patch.object(website.subprocess, "run") as run,
              self.assertRaisesRegex(control.ControlError, "source-bytes")):
            website.evidence(API(), website.REPOSITORY, subject(), additional_quality=True)
        run.assert_not_called()

    def test_unqualified_container_output_is_not_a_proof(self):
        raw = b"trusted test fixture; never a deployed runtime\n"
        for result in (subprocess.CompletedProcess([], 1, b"", b"PRIVATE_DIAGNOSTIC"),
                       subprocess.CompletedProcess([], 0, b"not JSON", b""),
                       subprocess.CompletedProcess([], 0, json.dumps(dict(native_result(), head="b" * 40)).encode(), b"")):
            with (self.subTest(status=result.returncode),
                  mock.patch.object(website, "descriptor", return_value=descriptor()),
                  mock.patch.object(website.SourceRead, "file", return_value=raw),
                  mock.patch.object(website.subprocess, "run", return_value=result),
                  self.assertRaises(control.ControlError) as raised):
                website.evidence(API(), website.REPOSITORY, subject(), additional_quality=True)
            self.assertNotIn("PRIVATE_DIAGNOSTIC", str(raised.exception))

    def test_source_token_transport_is_read_only_and_four_files_only(self):
        reader = website.SourceRead()
        for path, method in ((f"repos/{website.SOURCE_REPOSITORY}/contents/scripts/other.py?ref={'a' * 40}", "GET"),
                             (f"repos/{website.REPOSITORY}/contents/scripts/website-main-review.py?ref={'a' * 40}", "GET"),
                             (f"repos/{website.SOURCE_REPOSITORY}/contents/scripts/website-main-review.py?ref={'a' * 40}", "PATCH")):
            with (self.subTest(path=path, method=method), mock.patch.object(website.subprocess, "run") as run,
                  self.assertRaises(control.ControlError)):
                reader.call(path, method=method)
            run.assert_not_called()
        with (mock.patch.dict(os.environ, {"GH_TOKEN": "consumer-fixture", "WEBSITE_SOURCE_READ_TOKEN": "source-fixture"}),
              mock.patch.object(website.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"{}", b"")) as run):
            reader.call(f"repos/{website.SOURCE_REPOSITORY}/contents/scripts/website-main-review.py?ref={'a' * 40}")
            self.assertEqual(run.call_args.kwargs["env"]["GH_TOKEN"], "source-fixture")
            self.assertEqual(os.environ["GH_TOKEN"], "consumer-fixture")

    def test_every_other_scope_keeps_existing_signal_and_review_behavior(self):
        with mock.patch.object(website, "descriptor", side_effect=AssertionError("outside scope")):
            self.assertIsNone(website.evidence(API(), "ltn-it/other", subject(), additional_quality=True))
            self.assertEqual(website.attach_evidence(API(), "ltn-it/other", subject(), {"id": 7}), {"id": 7})

    def test_review_and_finalize_share_real_evidence_without_duplicate_collection(self):
        review = {"id": website.REVIEW, "head": website.HEAD, "service_run": website.SERVICE_RUN}
        with mock.patch.object(website, "evidence", return_value=native_result()) as collector:
            self.assertIn("website691_continuation", website.attach_evidence(API(), website.REPOSITORY, subject(), review))
            collector.assert_called_once_with(mock.ANY, website.REPOSITORY, subject(), additional_quality=False)
        with mock.patch.object(website, "evidence", side_effect=AssertionError("must reuse actual signal")):
            result = website.attach_evidence(API(), website.REPOSITORY, subject(), review, initial_proof=native_result())
            self.assertEqual(result["website691_continuation"], native_result())


class AdoptionPolicy(unittest.TestCase):
    def setUp(self):
        self.pull = copy.deepcopy(subject())
        self.pull["number"] = 692
        self.pull["base"]["sha"] = "c" * 40
        self.pull["head"].update(sha="d" * 40, ref=website.ADOPTION_BRANCH)
        self.api = API()
        self.api.branch["commit"]["sha"] = "c" * 40
        self.predecessor = dict(subject(), merged=True, state="closed", merge_commit_sha="c" * 40,
                                merged_by={"login": "litroc", "id": 76040632, "type": "User"})
        original_call = self.api.call

        def call(endpoint):
            if endpoint.endswith("/git/commits/" + "c" * 40):
                return {"sha": "c" * 40, "parents": [{"sha": website.BASE}, {"sha": website.HEAD}],
                        "tree": {"sha": website.TREE}}
            if endpoint.endswith("/pulls/691"):
                return self.predecessor
            return original_call(endpoint)
        self.api.call = call

    def policy(self):
        return website.policy(self.api, website.REPOSITORY, "c" * 40, "a" * 40, self.pull)

    def test_fixed_adoption_profile_for_both_authorized_accounts(self):
        for actor in control.AUTHORIZED_OPERATORS:
            self.pull["user"] = dict(zip(("login", "id", "type"), actor))
            self.assertEqual(self.policy()["quality"], website.QUALITY)

    def test_no_arbitrary_branch_or_unmerged_predecessor(self):
        for change in (lambda: self.pull["head"].update(ref="other"),
                       lambda: self.predecessor.update(merged=False),
                       lambda: self.predecessor["merged_by"].update(id=7)):
            with self.subTest(change=change):
                old_pull, old_previous = copy.deepcopy(self.pull), copy.deepcopy(self.predecessor)
                change()
                with self.assertRaises(control.ControlError):
                    self.policy()
                self.pull, self.predecessor = old_pull, old_previous


class CompletedPremerge(unittest.TestCase):
    def setUp(self):
        self.source = "a" * 40
        self.pull = dict(subject(), merged=True, state="closed", merge_commit_sha="c" * 40,
                         merged_at="2026-12-25T20:10:00Z", draft=False, title="Fixture", body="", labels=[],
                         merged_by={"login": "litroc", "id": 76040632, "type": "User"})
        self.continuation = dict(native_result(), tree=website.TREE, activation_run=51820358956,
                                activation_job=160205633855, historical_producer=51819339628,
                                historical_policy_job=160202366722, artifact=17861138126,
                                original_history_sha256="1" * 64, historical_source_revision="2" * 40,
                                receipt={"receipt": 160204962016, "producer": 51820360000, "attempt": 1,
                                         "policy_job": 160205700000, "summary_sha256": "3" * 64, "action": "reopened"})
        recorded = copy.deepcopy(self.continuation)
        recorded.update(runtime_revision="a" * 40, runtime_files=descriptor()["runtime"]["files"])
        self.proof = {"version": 1, "source_sha": self.source, "binding": control.binding(self.pull),
                      "route": "copilot", "authorization": None, "native_conversation_guard": [71],
                      "evidence": {"id": website.REVIEW, "head": website.HEAD, "service_run": website.SERVICE_RUN,
                                   "website691_continuation": recorded}}
        self.native = {"run": 123, "attempt": 1, "job": 789, "head": website.HEAD,
                       "source_sha": self.source, "route": "copilot", "proof_sha256": control.digest(self.proof)}
        self.jobs = [{"name": name, "status": "completed", "conclusion": "success",
                      "completed_at": "2026-12-25T20:09:00Z"} for name in (
                          "Source common quality", "Protected current revision", "Current revision review")]
        self.api = mock.Mock()
        self.run = {"id": 123, "run_attempt": 1, "updated_at": "2026-12-25T20:09:00Z"}

        def call(endpoint):
            if endpoint.endswith("/pulls/691"):
                return self.pull
            if endpoint.endswith("/actions/runs/123/attempts/1"):
                return self.run
            raise AssertionError(endpoint)
        self.api.call.side_effect = call

    def invoke(self):
        with (mock.patch.object(website, "selected_source", return_value=self.source),
              mock.patch.object(website, "descriptor", return_value=descriptor()),
              mock.patch.object(control, "check_native_control", return_value=self.native),
              mock.patch.object(control, "artifact_record", return_value=self.proof),
              mock.patch.object(website, "completed_core_jobs", side_effect=lambda *args: (self.jobs, {"same": True})),
              mock.patch.object(control, "native_conversation_guard", return_value=[71])):
            return website.completed_premerge(self.api, website.REPOSITORY, self.pull,
                                              source_sha=self.source, continuation=self.continuation)

    def refresh_artifact_digest(self):
        self.native["proof_sha256"] = control.digest(self.proof)

    def test_completed_reference_and_postmerge_history_difference(self):
        self.continuation["receipt"]["history_sha256"] = "4" * 64
        self.proof["evidence"]["website691_continuation"]["receipt"]["history_sha256"] = "5" * 64
        self.refresh_artifact_digest()
        result = self.invoke()
        self.assertTrue(result["completed_before_merge"])
        self.assertEqual((result["head"], result["route"]), (website.HEAD, "copilot"))

    def test_all_native_core_jobs_must_finish_before_merge(self):
        for change in (lambda: self.jobs.pop(), lambda: self.jobs[0].update(conclusion="failure"),
                       lambda: self.jobs[0].update(completed_at="2026-12-25T20:11:00Z"),
                       lambda: self.run.update(updated_at="2026-12-25T20:11:00Z")):
            saved_jobs, saved_run = copy.deepcopy(self.jobs), copy.deepcopy(self.run)
            change()
            with self.subTest(change=change), self.assertRaises(control.ControlError):
                self.invoke()
            self.jobs, self.run = saved_jobs, saved_run

    def test_native_proof_cannot_change_source_review_runtime_or_guard(self):
        for change in (lambda p: p.update(source_sha="b" * 40),
                       lambda p: p["evidence"].update(id=7),
                       lambda p: p.update(native_conversation_guard=[]),
                       lambda p: p["evidence"]["website691_continuation"].update(runtime_revision="b" * 40)):
            saved = copy.deepcopy(self.proof)
            change(self.proof)
            self.refresh_artifact_digest()
            with self.subTest(change=change), self.assertRaises(control.ControlError):
                self.invoke()
            self.proof = saved
            self.refresh_artifact_digest()

    def test_publisher_change_or_omitted_original_fields_is_rejected(self):
        for change in (lambda p: p["receipt"].update(producer=7), lambda p: p.pop("artifact"),
                       lambda p: p["receipt"].pop("summary_sha256")):
            saved = copy.deepcopy(self.continuation)
            change(self.continuation)
            with self.subTest(change=change), self.assertRaises(control.ControlError):
                self.invoke()
            self.continuation = saved

    def test_native_rule_is_an_external_source_not_a_consumer_flag(self):
        workflow = {"repository_id": 1112629689, "path": ".github/workflows/change-control-required.yml",
                    "ref": "refs/heads/main", "sha": self.source}
        rule = {"type": "workflows", "ruleset_source_type": "Organization", "ruleset_source": "ltn-it",
                "parameters": {"workflows": [workflow]}}
        self.api.call.side_effect = None
        self.api.call.return_value = [rule]
        self.assertEqual(website.selected_source(self.api), self.source)
        for rules in ([], [rule, rule], [dict(rule, ruleset_source_type="Repository")],
                      [dict(rule, parameters={"workflows": None})]):
            self.api.call.return_value = rules
            with self.subTest(rules=rules), self.assertRaises(control.ControlError):
                website.selected_source(self.api)


class PilotReadinessAndMetadata(unittest.TestCase):
    def setUp(self):
        self.pull = dict(subject(), draft=False, state="open", title="Fixture", body="", labels=[])
        self.api = mock.Mock()
        self.api.call.return_value = self.pull
        self.config = {"quality": website.QUALITY}
        self.now = 0

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds

    def test_queued_new_quality_cannot_hide_behind_original_success(self):
        original = {"id": 1, "head_sha": website.HEAD, "path": website.QUALITY[0]["workflow"],
                    "status": "completed", "conclusion": "success"}
        newer = dict(original, id=2, status="queued", conclusion=None)
        self.api.pages.side_effect = [[original, newer], [original, dict(newer, status="completed", conclusion="success")]]
        with mock.patch.object(control, "check_quality", return_value=[]) as checks:
            website.wait_quality(self.api, website.REPOSITORY, self.pull, self.config,
                                 seconds=30, clock=self.clock, sleep=self.sleep)
        self.assertEqual(self.now, 15)
        checks.assert_called_once()

    def test_failed_quality_is_terminal(self):
        self.api.pages.return_value = [{"head_sha": website.HEAD, "path": website.QUALITY[0]["workflow"],
                                       "status": "completed", "conclusion": "failure"}]
        with (mock.patch.object(control, "check_quality") as checks,
              self.assertRaisesRegex(control.ControlError, "quality-failed")):
            website.wait_quality(self.api, website.REPOSITORY, self.pull, self.config,
                                 seconds=30, clock=self.clock, sleep=self.sleep)
        checks.assert_not_called()
        self.assertEqual(self.now, 0)

    def test_api_elapsed_time_counts_against_existing_readiness_budget(self):
        def acquire(*args):
            self.now += 3
            return [{"head_sha": website.HEAD, "path": website.QUALITY[0]["workflow"],
                     "status": "completed", "conclusion": "success"}]
        self.api.pages.side_effect = acquire
        with (mock.patch.object(control, "check_quality", return_value=[]),
              self.assertRaisesRegex(control.ControlError, "deadline")):
            website.wait_quality(self.api, website.REPOSITORY, self.pull, self.config,
                                 seconds=2, clock=self.clock, sleep=self.sleep)

    def test_current_labels_still_need_actual_native_policy(self):
        self.pull["labels"] = [{"name": "pilot"}]
        with (mock.patch.object(website, "evidence", side_effect=control.ControlError("actual-native-policy-missing")),
              self.assertRaisesRegex(control.ControlError, "actual-native-policy-missing")):
            control.validate_signal(self.api, website.REPOSITORY, self.pull)

    def test_other_scopes_do_not_acquire_new_readiness_or_metadata_authority(self):
        self.pull["labels"] = [{"name": "changed"}]
        website.wait_quality(self.api, "ltn-it/other", self.pull, self.config,
                             clock=lambda: (_ for _ in ()).throw(AssertionError("outside scope")))
        self.api.pages.assert_not_called()
