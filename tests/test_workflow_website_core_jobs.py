"""Synthetic public Core-job histories; no native deployment or acceptance."""

import copy
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import workflow_control as control
import workflow_website_transition as website

SOURCE = "a" * 40
PREFIX = "repos/" + website.REPOSITORY
NAMES = ("Source common quality", "Protected current revision", "Current revision review")


class CompletedCoreJobs(unittest.TestCase):
    def fixture(self, attempt=2, *, review_attempt=1, closure=False):
        pull = {"number": 691, "merged_at": "2026-12-25T20:10:00Z", "merged": True, "state": "closed"}
        def run(number, conclusion="success"):
            return {"id": 123, "run_attempt": number, "workflow_id": 55,
                    "workflow_url": f"https://api.github.com/{PREFIX}/actions/required_workflows/55",
                    "path": control.WORKFLOW, "repository": {"id": website.REPOSITORY_ID},
                    "head_sha": website.HEAD, "event": "pull_request", "status": "completed",
                    "conclusion": conclusion, "updated_at": "2026-12-25T20:09:59Z",
                    "pull_requests": [{"number": 691, "head": {"sha": website.HEAD}, "base": {"sha": website.BASE}}]}
        checks, jobs = {}, {}
        def job(identifier, name, number, outcome="success"):
            check_id = identifier + 5000
            value = {"id": identifier, "run_id": 123, "run_attempt": number, "head_sha": website.HEAD,
                     "name": name, "status": "completed", "conclusion": outcome,
                     "completed_at": "2026-12-25T20:09:50Z",
                     "check_run_url": f"https://api.github.com/{PREFIX}/check-runs/{check_id}"}
            checks[check_id] = {"id": check_id, "name": name, "head_sha": website.HEAD,
                                "status": "completed", "conclusion": outcome, "app": {"id": 15368},
                                "details_url": f"https://github.com/{website.REPOSITORY}/actions/runs/123/job/{identifier}"}
            jobs[identifier] = value
            return value
        quality = job(101, NAMES[0], 1)
        review = job(102 if review_attempt == 1 else 302, NAMES[1], review_attempt)
        gate = job(100 * attempt + 3, NAMES[2], attempt)
        history = {1: [quality]}
        history.setdefault(review_attempt, []).append(review)
        history.setdefault(attempt, []).append(gate)
        if attempt > 1:
            history[1].append(job(103, NAMES[2], 1, "failure"))
        origins = {number: run(number, "failure" if number < attempt else "success") for number in history}
        selected = origins[attempt]
        latest = copy.deepcopy(selected)
        native = {"run": 123, "attempt": attempt, "job": gate["id"], "source_sha": SOURCE}
        associated = [quality, review, gate]
        if closure:
            latest = run(attempt + 1, "failure")
            latest["updated_at"] = "2026-12-25T20:11:00Z"
            failed = job(903, NAMES[2], attempt + 1, "failure")
            failed["completed_at"] = "2026-12-25T20:11:00Z"
            associated = [quality, review, failed]
            history[attempt + 1] = [failed]
            origins[attempt + 1] = latest
            native["post_merge_failed_attempts"] = [{"attempt": attempt + 1, "job": failed["id"],
                "conclusion": "failure", "reason": "pull-not-reviewable-after-merge",
                "completed_at": failed["completed_at"]}]
        state = {"selected": selected, "latest": latest, "history": history, "origins": origins,
                 "jobs": jobs, "checks": checks, "associated": associated, "native": native, "source": SOURCE}
        api = Mock()
        def call(path):
            if "/actions/jobs/" in path:
                return copy.deepcopy(state["jobs"][int(path.rsplit("/", 1)[1])])
            if "/check-runs/" in path:
                return copy.deepcopy(state["checks"][int(path.rsplit("/", 1)[1])])
            if "/attempts/" in path:
                return copy.deepcopy(state["origins"][int(path.rsplit("/", 1)[1])])
            if path == PREFIX + "/actions/runs/123":
                return copy.deepcopy(state["latest"])
            raise AssertionError(path)
        def pages(path, key):
            self.assertEqual(key, "jobs")
            if "/attempts/" in path:
                values = state["history"][int(path.split("/attempts/")[1].split("/")[0])]
            elif "filter=all" in path:
                values = [value for entries in state["history"].values() for value in entries]
            else:
                self.assertIn("filter=latest", path)
                values = state["associated"]
            return copy.deepcopy(values)
        api.call.side_effect, api.pages.side_effect = call, pages
        def log(repo, identifier):
            self.assertEqual(repo, website.REPOSITORY)
            context = {"workflow_repository": control.SOURCE, "workflow_file_path": control.WORKFLOW,
                       "workflow_sha": state["source"], "check_run_id": identifier + 5000}
            text = "  NATIVE_JOB: " + json.dumps(context, indent=2)
            return "\n".join("2026-12-25T20:09:50.123Z " + line for line in text.splitlines())
        api.native_job_log.side_effect = log
        return api, pull, state

    def invoke(self, api, pull, state):
        return website.completed_core_jobs(api, pull, state["selected"], state["native"], SOURCE)

    def test_full_original_success_has_three_real_jobs(self):
        api, pull, state = self.fixture(1)
        jobs, _ = self.invoke(api, pull, state)
        self.assertEqual([job["run_attempt"] for job in jobs], [1, 1, 1])

    def test_gate_only_attempt_two_retains_failed_origin_without_new_review(self):
        api, pull, state = self.fixture()
        jobs, observed = self.invoke(api, pull, state)
        self.assertEqual([job["run_attempt"] for job in jobs], [1, 1, 2])
        self.assertEqual(observed["origins"][0]["run"]["conclusion"], "failure")
        self.assertEqual(observed["origins"][0]["jobs"][-1]["conclusion"], "failure")
        self.assertEqual(observed["observations"][0]["check"]["id"], 5101)
        self.assertEqual(observed["observations"][0]["job"]["id"], 101)

    def test_latest_list_current_attempt_tags_do_not_replace_actual_carried_origins(self):
        api, pull, state = self.fixture()
        state["associated"] = [dict(job, run_attempt=2) for job in state["associated"]]
        jobs, observed = self.invoke(api, pull, state)
        self.assertEqual([job["run_attempt"] for job in jobs], [1, 1, 2])
        self.assertEqual([job["run_attempt"] for job in observed["located"]], [2, 2, 2])
        self.assertIn(PREFIX + "/actions/runs/123/attempts/1", [call.args[0] for call in api.call.call_args_list])

    def test_attempt_inventory_can_explicitly_include_authenticated_carried_jobs(self):
        api, pull, state = self.fixture(3, review_attempt=3)
        state["associated"] = [dict(job, run_attempt=3) for job in state["associated"]]
        state["history"][3].insert(0, dict(state["jobs"][101], run_attempt=3))
        jobs, _ = self.invoke(api, pull, state)
        self.assertEqual([job["run_attempt"] for job in jobs], [1, 3, 3])

    def test_retagged_job_still_requires_real_origin_inventory_and_unambiguous_identity(self):
        for change in (lambda s: s["history"][1].clear(),
                       lambda s: s["jobs"][102].update(run_attempt=0),
                       lambda s: s["jobs"][102].update(run_id=999),
                       lambda s: s["associated"].append(dict(s["associated"][1]))):
            api, pull, state = self.fixture()
            state["associated"] = [dict(job, run_attempt=2) for job in state["associated"]]
            change(state)
            with self.subTest(change=change), self.assertRaises(control.ControlError):
                self.invoke(api, pull, state)

    def test_actual_new_failure_cannot_hide_behind_a_later_list_association_tag(self):
        api, pull, state = self.fixture(closure=True)
        newer = dict(state["jobs"][102], id=202, run_attempt=2, conclusion="failure")
        newer["check_run_url"] = PREFIX + "/check-runs/5202"
        state["jobs"][202] = newer
        state["history"][2].append(newer)
        original = api.pages.side_effect

        def retag(path, key):
            rows = original(path, key)
            return [dict(job, run_attempt=3) for job in rows] if "filter=all" in path else rows

        api.pages.side_effect = retag
        with self.assertRaisesRegex(control.ControlError, "not-successful-before-merge"):
            self.invoke(api, pull, state)

    def test_review_and_gate_attempt_three_can_carry_quality_one(self):
        api, pull, state = self.fixture(3, review_attempt=3)
        jobs, _ = self.invoke(api, pull, state)
        self.assertEqual([job["run_attempt"] for job in jobs], [1, 3, 3])

    def test_qualified_postmerge_failure_does_not_replace_premerge_gate(self):
        api, pull, state = self.fixture(closure=True)
        jobs, observed = self.invoke(api, pull, state)
        self.assertEqual(jobs[-1]["id"], 203)
        self.assertEqual(observed["latest"]["conclusion"], "failure")
        self.assertTrue(observed["locator_path"].endswith("filter=all"))

    def test_unknown_later_attempt_cannot_be_an_old_ready_flag(self):
        api, pull, state = self.fixture(closure=True)
        del state["native"]["post_merge_failed_attempts"]
        with self.assertRaisesRegex(control.ControlError, "unqualified-later-attempt"):
            self.invoke(api, pull, state)

    def test_closed_native_associations_can_be_omitted_under_authenticated_checker(self):
        api, pull, state = self.fixture()
        for value in [state['latest'], *state['origins'].values()]:
            value['pull_requests'] = []
        jobs, _ = self.invoke(api, pull, state)
        self.assertEqual([job['run_attempt'] for job in jobs], [1, 1, 2])

    def test_present_foreign_association_cannot_use_historical_omission(self):
        api, pull, state = self.fixture()
        state['origins'][1]['pull_requests'][0]['number'] = 692
        with self.assertRaisesRegex(control.ControlError, 'pull-association'):
            self.invoke(api, pull, state)

    def test_missing_carried_review_is_not_success(self):
        api, pull, state = self.fixture()
        state["associated"] = [job for job in state["associated"] if job["name"] != NAMES[1]]
        with self.assertRaisesRegex(control.ControlError, "job-missing"):
            self.invoke(api, pull, state)

    def test_failed_latest_review_cannot_fall_back_to_old_success(self):
        api, pull, state = self.fixture(closure=True)
        review = {**copy.deepcopy(state["jobs"][102]), "id": 202, "run_attempt": 2, "conclusion": "failure"}
        state["jobs"][202] = review
        state["history"][2].append(review)
        with self.assertRaisesRegex(control.ControlError, "not-successful-before-merge"):
            self.invoke(api, pull, state)

    def test_original_inventory_must_contain_actual_carried_job(self):
        api, pull, state = self.fixture()
        state["history"][1] = [job for job in state["history"][1] if job["id"] != 102]
        with self.assertRaisesRegex(control.ControlError, "original-job-missing"):
            self.invoke(api, pull, state)

    def test_wrong_origin_head_or_required_workflow_is_rejected(self):
        for field, value in (("head_sha", "b" * 40), ("workflow_id", 56), ("path", "candidate.yml")):
            api, pull, state = self.fixture()
            state["origins"][1][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(control.ControlError, "attempt-origin"):
                self.invoke(api, pull, state)

    def test_job_check_and_source_are_independent_bindings(self):
        for change in (lambda s: s["checks"][5102].update(conclusion="failure"),
                       lambda s: s["checks"][5102].update(details_url="https://github.com/other"),
                       lambda s: s["checks"][5102].update(app={"id": 1})):
            api, pull, state = self.fixture()
            change(state)
            with self.subTest(change=change), self.assertRaisesRegex(control.ControlError, "native-check"):
                self.invoke(api, pull, state)

    def test_wrong_provider_definition_source_is_rejected(self):
        api, pull, state = self.fixture()
        state["source"] = "b" * 40
        with self.assertRaisesRegex(control.ControlError, "native-source"):
            self.invoke(api, pull, state)

    def test_context_substrings_cannot_replace_provider_context(self):
        api, pull, state = self.fixture()
        api.native_job_log.side_effect = None
        api.native_job_log.return_value = json.dumps({"workflow_sha": SOURCE, "check_run_id": 5101})
        with self.assertRaisesRegex(control.ControlError, "source-missing"):
            self.invoke(api, pull, state)

    def test_conflicting_native_contexts_are_rejected(self):
        api, pull, state = self.fixture()
        original = api.native_job_log.side_effect
        def log(repo, identifier):
            return original(repo, identifier) + "\n  NATIVE_JOB: " + json.dumps({
                "workflow_repository": control.SOURCE, "workflow_file_path": control.WORKFLOW,
                "workflow_sha": "b" * 40, "check_run_id": identifier + 5000})
        api.native_job_log.side_effect = log
        with self.assertRaisesRegex(control.ControlError, "native-source"):
            self.invoke(api, pull, state)

    def test_any_selected_job_completed_after_actual_merge_is_rejected(self):
        api, pull, state = self.fixture()
        state["jobs"][102]["completed_at"] = "2026-12-25T20:10:01Z"
        with self.assertRaisesRegex(control.ControlError, "not-successful-before-merge"):
            self.invoke(api, pull, state)

    def test_latest_gate_must_really_be_selected_attempt(self):
        api, pull, state = self.fixture()
        state["native"]["job"] = 103
        with self.assertRaisesRegex(control.ControlError, "current-gate"):
            self.invoke(api, pull, state)

    def completed_fixture(self):
        api, pull, state = self.fixture()
        repo = {"id": website.REPOSITORY_ID, "full_name": website.REPOSITORY}
        pull.update(merged=True, state="closed", merge_commit_sha="e" * 40,
                    merged_by={"login": "litroc", "id": 76040632, "type": "User"},
                    user={"login": "litroc", "id": 76040632, "type": "User"}, title="Synthetic fixture",
                    body="", labels=[], draft=False,
                    base={"sha": website.BASE, "ref": "develop", "repo": copy.deepcopy(repo)},
                    head={"sha": website.HEAD, "ref": website.FEATURE, "repo": copy.deepcopy(repo)})
        continuation = {"kind": "website691-native-continuation", "version": 1,
            "repository_id": website.REPOSITORY_ID, "base": website.BASE, "head": website.HEAD,
            "tree": website.TREE, "review_id": website.REVIEW, "activation_run": 1, "activation_job": 2,
            "historical_producer": 3, "historical_policy_job": 4, "artifact": 5,
            "original_history_sha256": "b" * 64, "historical_source_revision": "c" * 40,
            "receipt": {"receipt": 11, "producer": 12, "attempt": 1, "policy_job": 13,
                        "summary_sha256": "d" * 64, "action": "reopened"}}
        runtime = {"revision": "f" * 40, "files": {path: "a" * 64 for path in website.RUNTIME_FILES}}
        recorded = {**copy.deepcopy(continuation), "runtime_revision": runtime["revision"], "runtime_files": runtime["files"]}
        proof = {"version": 1, "source_sha": SOURCE, "binding": control.binding(pull), "route": "copilot",
                 "authorization": None, "native_conversation_guard": [71],
                 "evidence": {"id": website.REVIEW, "service_run": website.SERVICE_RUN, "head": website.HEAD,
                              "website691_continuation": recorded}}
        state["native"].update(proof_sha256=control.digest(proof), head=website.HEAD, route="copilot")
        original = api.call.side_effect
        api.call.side_effect = lambda path: copy.deepcopy(pull) if path.endswith('/pulls/691') else original(path)
        return api, pull, state, continuation, runtime, proof

    def completed(self, values, *, artifact=None, native=None):
        api, pull, state, continuation, runtime, proof = values
        with patch.object(website, 'selected_source', return_value=SOURCE), \
             patch.object(website, 'descriptor', return_value={'runtime': runtime}), \
             patch.object(control, 'check_native_control', side_effect=native or [copy.deepcopy(state['native']), copy.deepcopy(state['native'])]) as checker, \
             patch.object(control, 'artifact_record', side_effect=artifact or (lambda *args: proof)), \
             patch.object(control, 'native_conversation_guard', return_value=[71]):
            result = website.completed_premerge(api, website.REPOSITORY, pull, source_sha=SOURCE, continuation=continuation)
        self.assertEqual(checker.call_count, 2)
        return result

    def test_completed_premerge_revalidates_public_checker_after_core_and_artifact_qualification(self):
        values = self.completed_fixture()
        result = self.completed(values)
        self.assertEqual(result['attempt'], 2)
        self.assertEqual(result['job'], 203)
        self.assertTrue(result['completed_before_merge'])

    def test_completed_premerge_accepts_only_authenticated_origins_of_retagged_carried_jobs(self):
        values = self.completed_fixture()
        values[2]['associated'] = [dict(job, run_attempt=2) for job in values[2]['associated']]
        result = self.completed(values)
        self.assertEqual((result['attempt'], result['job']), (2, 203))
        self.assertTrue(result['completed_before_merge'])

    def test_changed_native_generation_after_artifact_is_rejected(self):
        values = self.completed_fixture()
        native = copy.deepcopy(values[2]['native'])
        changed = {**native, 'attempt': 3}
        with self.assertRaisesRegex(control.ControlError, 'native-generation-drift'):
            self.completed(values, native=[native, changed])

    def test_changed_check_during_artifact_read_is_rejected(self):
        values = self.completed_fixture()
        def artifact(*args):
            values[2]['checks'][5102]['conclusion'] = 'failure'
            return values[5]
        with self.assertRaisesRegex(control.ControlError, 'native-check'):
            self.completed(values, artifact=artifact)

    def test_changed_source_during_artifact_read_is_rejected(self):
        values = self.completed_fixture()
        def artifact(*args):
            values[2]['source'] = 'b' * 40
            return values[5]
        with self.assertRaisesRegex(control.ControlError, 'native-source'):
            self.completed(values, artifact=artifact)

    def test_changed_job_association_during_artifact_read_is_rejected(self):
        values = self.completed_fixture()
        def artifact(*args):
            values[2]['associated'] = [job for job in values[2]['associated'] if job['name'] != NAMES[1]]
            return values[5]
        with self.assertRaisesRegex(control.ControlError, 'job-missing'):
            self.completed(values, artifact=artifact)


if __name__ == "__main__":
    unittest.main()
