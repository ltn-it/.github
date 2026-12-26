"""Actual finalization publication boundary with native quality wire fixtures."""

import contextlib
import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import workflow_collection_release as collection
import workflow_control as control
import workflow_security_profile as security
import workflow_website_transition as website
from test_workflow_website_transition import subject


class FinalPublicationFence(unittest.TestCase):
    def setUp(self):
        self.pull = dict(subject(), draft=False, state="open", title="Fixture", body="", labels=[])
        self.config = {"quality": website.QUALITY}
        self.stage = None
        self.change = "failure"
        self.pending_reads = 0
        self.trace = []
        self.security_reads = self.approval_reads = 0
        self.api = mock.Mock()
        self.api.call.side_effect = self.call
        self.api.pages.side_effect = self.pages

    def prepare_quality(self):
        self.runs, self.visible = {}, {}
        for item in self.config["quality"]:
            path = item["workflow"]
            if path in self.visible:
                continue
            identifier = (len(self.runs) + 1) * 10
            self.runs[identifier] = {"id": identifier, "run_attempt": 1, "head_sha": website.HEAD,
                                     "path": path, "event": "pull_request", "status": "completed",
                                     "conclusion": "success", "pull_requests": [{"number": 691,
                                         "base": {"sha": website.BASE}, "head": {"sha": website.HEAD}}]}
            self.visible[path] = identifier

    def call(self, endpoint, **kwargs):
        self.assertEqual(kwargs.get("method", "GET"), "GET")
        if endpoint.endswith("/pulls/691"):
            return copy.deepcopy(self.pull)
        if "/actions/runs/" in endpoint:
            identifier = int(endpoint.rsplit("/", 1)[1])
            return copy.deepcopy({"id": 9999} if identifier == 9999 else self.runs[identifier])
        raise AssertionError(endpoint)

    def pages(self, endpoint, key):
        if key == "workflow_runs":
            rows = copy.deepcopy(list(self.runs.values()))
            if self.pending_reads:
                self.pending_reads -= 1
                rows[0].update(status="queued", conclusion=None)
            return rows
        if key == "check_runs":
            checks = []
            for i, item in enumerate(self.config["quality"], 1):
                identifier = self.visible[item["workflow"]]
                checks.append({"id": identifier * 1000 + i, "name": item["job"], "app": {"id": 15368},
                               "status": "completed", "conclusion": "success",
                               "details_url": f"https://github.com/{website.REPOSITORY}/actions/runs/{identifier}/job/{identifier * 100 + i}"})
            return checks
        if key == "jobs":
            identifier = int(endpoint.split("/actions/runs/", 1)[1].split("/", 1)[0])
            return [{"id": identifier * 100 + i, "run_id": identifier, "conclusion": "success",
                     "check_run_url": f"https://api.github.com/repos/{website.REPOSITORY}/check-runs/{identifier * 1000 + i}"}
                    for i, item in enumerate(self.config["quality"], 1)
                    if item["workflow"] == self.runs[identifier]["path"]]
        raise AssertionError((endpoint, key))

    def acquire(self, stage, value):
        self.trace.append(stage)
        if stage == self.stage:
            if self.change == "metadata":
                self.pull["labels"] = [{"name": "changed"}]
            else:
                newer = dict(self.runs[10], id=11, status="queued" if self.change == "queued" else "completed",
                             conclusion=None if self.change == "queued" else self.change)
                self.runs[11] = newer
                if self.change == "success":
                    self.visible[newer["path"]] = 11
        return value

    def security_read(self, *args):
        self.security_reads += 1
        value = mock.Mock()
        value.summary.return_value = {"profile": "fixture"}
        return self.acquire("security" if self.security_reads > 1 else "initial-security", value)

    def approval_read(self, *args, **kwargs):
        self.approval_reads += 1
        return self.acquire("approval" if self.approval_reads > 1 else "initial-approval", {"id": 71})

    def finalize(self, *, expected_error=None, collection_scope=False, security_scope=False, generated=False):
        if generated:
            self.config = {"quality": [{"workflow": path, "job": job} for path, job in sorted(control.GENERATED_QUALITY)]}
        if security_scope:
            self.config["security_profile"] = "fixture"
        self.prepare_quality()
        evidence = {"id": 7, "head": website.HEAD}
        if generated:
            evidence["generated_artifact_coverage"] = {"quality": [{"run": "stale-supporting-quality"}]}
        record = {"binding": control.binding(self.pull)}
        if security_scope:
            record["security"] = {"profile": "fixture"}
        with tempfile.TemporaryDirectory() as temporary, contextlib.chdir(temporary):
            event = Path(temporary) / "event.json"
            event.write_text(json.dumps({"pull_request": self.pull}))
            environment = {"GITHUB_REPOSITORY": website.REPOSITORY, "GITHUB_RUN_ID": "9999",
                           "GITHUB_RUN_ATTEMPT": "1", "NATIVE_JOB": "{}", "GITHUB_EVENT_PATH": str(event),
                           "COMMON_QUALITY_RESULT": "success", "REVIEW_RESULT": "success", "APPROVAL_RESULT": "success"}
            patches = [mock.patch.dict(os.environ, environment), mock.patch.object(sys, "argv", ["control", "finalize"]),
                  mock.patch.object(control, "API", return_value=self.api),
                  mock.patch.object(control, "current_repository", return_value=website.REPOSITORY_ID),
                  mock.patch.object(control, "source_identity", return_value="a" * 40),
                  mock.patch.object(control, "native_required", return_value=True),
                  mock.patch.object(control, "operation_record", return_value=record),
                  mock.patch.object(control, "policy", return_value=self.config),
                  mock.patch.object(control, "classify", return_value="codex" if collection_scope else "copilot"),
                  mock.patch.object(control, "normal_approval_required", return_value=collection_scope),
                  mock.patch.object(control, "normal_environment"),
                  mock.patch.object(control, "validate_signal", side_effect=lambda *args: self.acquire("signal", {"id": 1})),
                  mock.patch.object(control, "native_conversation_guard", side_effect=lambda *args: self.acquire("conversation", [71])),
                  mock.patch.object(control, "verify_existing_route", side_effect=lambda *args, **kwargs: self.acquire("route", evidence)),
                  mock.patch.object(security, "authorize", side_effect=self.security_read),
                  mock.patch.object(collection, "native_approval", side_effect=self.approval_read),
                  mock.patch.object(control, "complete_generated_lock_quality", wraps=control.complete_generated_lock_quality),
                  mock.patch.object(control.time, "sleep"),
                  mock.patch.object(control, "reserve_request"),
                  mock.patch.object(control.subprocess, "run", side_effect=AssertionError("no subprocess effect"))]
            with contextlib.ExitStack() as stack:
                entered = [stack.enter_context(patch) for patch in patches]
                coverage, sleep, funding = entered[-4:-1]

                if expected_error is None:
                    control.main()
                    proof = json.loads(Path("control-proof.json").read_bytes())
                else:
                    with self.assertRaisesRegex(control.ControlError, expected_error):
                        control.main()
                    self.assertFalse(Path("control-proof.json").exists())
                    coverage.assert_not_called()
                    proof = None
                funding.assert_not_called()
                return proof, sleep.call_count, coverage

    def test_new_failed_or_pending_generation_during_every_acquisition_blocks_publication(self):
        for stage in ("signal", "conversation", "route", "security", "approval"):
            for change in ("failure", "queued"):
                with self.subTest(stage=stage, change=change):
                    self.setUp()
                    self.stage, self.change = stage, change
                    _, sleeps, _ = self.finalize(expected_error="quality-pending" if change == "queued" else "quality-not-successful",
                                                 collection_scope=stage == "approval", security_scope=stage == "security")
                    self.assertIn(stage, self.trace)
                    self.assertEqual(sleeps, 0)

    def test_unmodified_current_quality_succeeds_after_all_acquisition_paths(self):
        for collection_scope, security_scope in ((False, False), (False, True), (True, False)):
            with self.subTest(collection=collection_scope, security=security_scope):
                self.setUp()
                proof, sleeps, _ = self.finalize(collection_scope=collection_scope, security_scope=security_scope)
                self.assertEqual(proof["binding"], control.binding(self.pull))
                self.assertEqual(proof["native_conversation_guard"], [71])
                self.assertEqual(sleeps, 0)
                if security_scope:
                    self.assertEqual(proof["security"], {"profile": "fixture"})
                if collection_scope:
                    self.assertEqual(proof["authorization"], {"run": 9999, "approval": {"id": 71}})

    def test_final_strict_failure_never_reopens_previously_used_retry_budget(self):
        for change in ("failure", "queued"):
            with self.subTest(change=change):
                self.setUp()
                self.stage, self.change, self.pending_reads = "route", change, 2
                _, sleeps, _ = self.finalize(expected_error="quality-pending" if change == "queued" else "quality-not-successful")
                self.assertEqual(sleeps, 2)

    def test_exhausted_initial_budget_does_not_acquire_or_publish(self):
        self.pending_reads = 80
        _, sleeps, _ = self.finalize(expected_error="quality-pending")
        self.assertEqual(sleeps, 79)
        self.assertEqual(self.trace, [])

    def test_new_success_replaces_stale_generated_supporting_quality(self):
        self.stage, self.change = "route", "success"
        proof, sleeps, coverage = self.finalize(generated=True)
        records = proof["evidence"]["generated_artifact_coverage"]["quality"]
        self.assertEqual(records, coverage.call_args.args[2])
        self.assertIn(11, [record["run"] for record in records])
        self.assertNotIn(10, [record["run"] for record in records])
        self.assertEqual(len(records), len(self.config["quality"]))
        self.assertEqual(sleeps, 0)

    def test_late_metadata_change_during_security_or_approval_still_blocks(self):
        for stage in ("security", "approval"):
            with self.subTest(stage=stage):
                self.setUp()
                self.stage, self.change = stage, "metadata"
                self.finalize(expected_error="stale-not-applicable", collection_scope=stage == "approval",
                              security_scope=stage == "security")
