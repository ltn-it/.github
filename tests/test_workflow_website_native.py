"""Private runtime boundaries; synthetic fixtures cannot activate a native rule."""

import contextlib
import copy
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import workflow_control as control
import workflow_website_runtime as runtime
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


def failure_plan_result():
    return {**native_result(), "kind": "website691-product-quality-resume-plan",
            "authorizes_native_execution": False, "quality_accepted": False,
            "prior_continuation": native_result(),
            "delivery_failure": {"synthetic": True, "conclusion": "failure"}}


class PrivateRuntime(unittest.TestCase):
    def setUp(self):
        consumer = mock.patch.dict(os.environ, {"WEBSITE_CONSUMER_READ_TOKEN": "read-only-consumer-fixture", "WEBSITE_HISTORY_READ_TOKEN": "history-fixture"})
        consumer.start()
        self.addCleanup(consumer.stop)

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
              mock.patch.object(runtime, "run_private", return_value=result) as run):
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

    def test_missing_consumer_never_falls_back_to_host_credentials(self):
        for missing in (None, ""):
            with self.subTest(missing=missing), mock.patch.dict(os.environ, {
                    "GH_TOKEN": "funding-fixture", "GITHUB_TOKEN": "alternative-fixture",
                    "WEBSITE_SOURCE_READ_TOKEN": "source-fixture"}):
                if missing is None:
                    os.environ.pop("WEBSITE_CONSUMER_READ_TOKEN", None)
                else:
                    os.environ["WEBSITE_CONSUMER_READ_TOKEN"] = missing
                with (mock.patch.object(website.SourceRead, "file") as reader,
                      mock.patch.object(website.subprocess, "run") as run,
                      self.assertRaisesRegex(control.ControlError, "consumer-read-token-missing")):
                    website.evidence(API(), website.REPOSITORY, subject(), additional_quality=False)
                reader.assert_not_called()
                run.assert_not_called()

    def test_real_subprocess_receives_only_read_bearer_and_explicit_container_environment(self):
        raw = b"trusted test fixture; never a deployed runtime\n"
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            capture = directory / "capture.json"
            shim = directory / "docker"
            shim.write_text("#!" + sys.executable + "\n" +
                            "import json, os, sys\n"
                            "args = sys.argv[1:]\n"
                            "if args[0] == 'rm': sys.exit(0)\n"
                            "with open(args[args.index('--cidfile') + 1], 'w') as stream: stream.write('a'*64)\n"
                            "forwarded = {}\n"
                            "for i, arg in enumerate(args):\n"
                            "    if arg == '--env':\n"
                            "        key, sep, value = args[i + 1].partition('=')\n"
                            "        forwarded[key] = value if sep else os.environ.get(key)\n"
                            "with open(" + repr(str(capture)) + ", 'w') as stream:\n"
                            "    json.dump({'args': args, 'forwarded': forwarded, 'credentials': "
                            "{key: os.environ.get(key) for key in "
                            "['GH_TOKEN', 'GITHUB_TOKEN', 'WEBSITE_SOURCE_READ_TOKEN', "
                            "'WEBSITE_CONSUMER_READ_TOKEN', 'WEBSITE_HISTORY_READ_TOKEN']}}, stream)\n"
                            "print(" + repr(json.dumps({"kind": "proof", "data": native_result()})) + ")\n")
            shim.chmod(0o700)
            with (mock.patch.dict(os.environ, {"PATH": str(directory) + os.pathsep + os.environ["PATH"],
                                               "GH_TOKEN": "funding-fixture", "GITHUB_TOKEN": "alternative-fixture",
                                               "WEBSITE_SOURCE_READ_TOKEN": "source-fixture"}),
                  mock.patch.object(website, "descriptor", return_value=descriptor()),
                  mock.patch.object(website.SourceRead, "file", return_value=raw)):
                proof = website.evidence(API(), website.REPOSITORY, subject(), additional_quality=True)
                self.assertEqual(os.environ["GH_TOKEN"], "funding-fixture")
            observed = json.loads(capture.read_text())
            self.assertEqual(observed["forwarded"], {"GH_TOKEN": "read-only-consumer-fixture",
                                                     "GH_CONFIG_DIR": "/tmp/gh", "PYTHONDONTWRITEBYTECODE": "1"})
            self.assertEqual(observed["credentials"], {"GH_TOKEN": "read-only-consumer-fixture",
                                                       "GITHUB_TOKEN": None, "WEBSITE_SOURCE_READ_TOKEN": None,
                                                       "WEBSITE_CONSUMER_READ_TOKEN": None, "WEBSITE_HISTORY_READ_TOKEN": None})
            for token in ("funding-fixture", "alternative-fixture", "source-fixture", "read-only-consumer-fixture"):
                self.assertNotIn(token, " ".join(observed["args"]))
            self.assertEqual(proof["runtime_revision"], "a" * 40)

    def test_workflow_issues_separate_website_read_token_only_where_host_can_write(self):
        import yaml
        root = Path(__file__).resolve().parents[1]
        workflow = yaml.safe_load((root / ".github/workflows/change-control-required.yml").read_text())
        jobs = workflow["jobs"]
        review = jobs["review"]
        required = jobs["required"]
        self.assertEqual(review["permissions"]["pull-requests"], "write")
        self.assertEqual(required.get("permissions", workflow["permissions"]),
                         {"contents": "read", "actions": "read", "checks": "read", "pull-requests": "read", "issues": "read"})
        review_steps = {step.get("id", step["name"]): step for step in review["steps"]}
        final_steps = {step.get("id", step["name"]): step for step in required["steps"]}
        consumer = review_steps["website-consumer"]
        source = review_steps["website-source"]
        self.assertEqual(consumer["uses"], source["uses"])
        self.assertEqual(consumer["if"], source["if"])
        for expected in ("1182126063", "691", website.BASE, website.HEAD):
            self.assertIn(expected, consumer["if"])
        self.assertEqual(consumer["with"], {"client-id": source["with"]["client-id"],
                         "private-key": source["with"]["private-key"], "owner": "ltn-it", "repositories": "website",
                         **{f"permission-{scope}": "read" for scope in ("actions", "checks", "contents", "pull-requests", "issues")}})
        for steps in (review_steps, final_steps):
            self.assertEqual(steps["website-source"]["with"],
                             {"client-id": source["with"]["client-id"], "private-key": source["with"]["private-key"],
                              "owner": "ltn-it", "repositories": "shared-assets-lit", "permission-contents": "read"})
        self.assertNotIn("website-consumer", final_steps)
        for steps in (review_steps, final_steps):
            history = steps["website-history"]
            self.assertEqual(history["with"]["repositories"].split(), ["website", "shared-assets-lit"])
            self.assertEqual(history["if"], consumer["if"])
            self.assertEqual(history["uses"], source["uses"])
            self.assertEqual(history["with"], {
                "client-id": source["with"]["client-id"],
                "private-key": source["with"]["private-key"],
                "owner": "ltn-it", "repositories": "website\nshared-assets-lit\n",
                "permission-issues": "read", "permission-pull-requests": "read",
                "permission-contents": "read",
            })
        for steps, command, expected in ((review_steps, "review", "${{ steps.website-consumer.outputs.token }}"),
                                          (final_steps, "finalize", "${{ github.token }}")):
            step = next(step for step in steps.values()
                        if step.get("run") == "python3 -B scripts/workflow_control.py " + command)
            self.assertEqual(step["env"]["WEBSITE_CONSUMER_READ_TOKEN"], expected)
            self.assertEqual(step["env"]["GH_TOKEN"], "${{ github.token }}")
            self.assertEqual(step["env"]["WEBSITE_SOURCE_READ_TOKEN"], "${{ steps.website-source.outputs.token }}")
            preflight = next(item for item in steps.values()
                             if item.get("run") == "python3 -B scripts/workflow_control.py website-history-access")
            self.assertEqual(preflight["if"], consumer["if"])
            self.assertEqual(preflight["env"], {"WEBSITE_CONSUMER_READ_TOKEN": expected})
            self.assertLess(list(steps.values()).index(preflight), list(steps.values()).index(step))
        review_order = review["steps"]
        consumer_index = review_order.index(consumer)
        self.assertEqual(review_order[consumer_index + 2]["run"],
                         "python3 -B scripts/workflow_control.py website-history-access")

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
                  mock.patch.object(runtime, "run_private", return_value=result),
                  mock.patch("builtins.print") as emitted,
                  self.assertRaises(control.ControlError) as raised):
                website.evidence(API(), website.REPOSITORY, subject(), additional_quality=True)
            self.assertNotIn("PRIVATE_DIAGNOSTIC", str(raised.exception))
            if result.returncode:
                emitted.assert_called_once()
                self.assertEqual(json.loads(emitted.call_args.args[0])["kind"], "website-private-worker-failure/v1")
                self.assertNotIn("PRIVATE_DIAGNOSTIC", emitted.call_args.args[0])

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


class ProductFailurePlan(unittest.TestCase):
    def evidence(self, value, **options):
        raw = b"trusted test fixture; never a deployed runtime\n"
        result = subprocess.CompletedProcess([], 0, json.dumps(value).encode(), b"")
        with (mock.patch.dict(os.environ, {"WEBSITE_CONSUMER_READ_TOKEN": "consumer-fixture",
                                           "WEBSITE_HISTORY_READ_TOKEN": "history-fixture"}),
              mock.patch.object(website, "descriptor", return_value=descriptor()),
              mock.patch.object(website.SourceRead, "file", return_value=raw),
              mock.patch.object(runtime, "run_private", return_value=result) as worker):
            proof = website.evidence(API(), website.REPOSITORY, subject(), **options)
        return proof, worker.call_args

    def test_explicit_plan_keeps_transport_and_cannot_claim_quality_or_effect(self):
        proof, call = self.evidence(failure_plan_result(), additional_quality=False,
                                    delivery_failure_plan=True)
        self.assertEqual(proof["kind"], "website691-product-quality-resume-plan")
        self.assertIs(proof["authorizes_native_execution"], False)
        self.assertIs(proof["quality_accepted"], False)
        self.assertEqual(call.args[0][-2:], ["--history-relay", "--delivery-failure-plan"])
        self.assertNotIn("--additional-quality", call.args[0])
        self.assertEqual(sum(value == "--mount" for value in call.args[0]), 2)
        self.assertEqual(call.args[1]["GH_TOKEN"], "consumer-fixture")
        self.assertNotIn("WEBSITE_HISTORY_READ_TOKEN", call.args[1])

    def test_normal_acceptance_and_plan_outputs_are_not_interchangeable(self):
        for value, options in ((failure_plan_result(), {"additional_quality": False}),
                               (failure_plan_result(), {"additional_quality": True}),
                               (native_result(), {"additional_quality": False,
                                                  "delivery_failure_plan": True})):
            with self.subTest(options=options), self.assertRaises(control.ControlError):
                self.evidence(value, **options)

    def test_plan_rejects_missing_or_changed_original_subject_and_authority_flags(self):
        mutations = (lambda value: value.update(authorizes_native_execution=True),
                     lambda value: value.update(quality_accepted=True),
                     lambda value: value.pop("authorizes_native_execution"),
                     lambda value: value.update(version=True),
                     lambda value: value.update(prior_continuation={}),
                     lambda value: value["prior_continuation"].update(version=True),
                     lambda value: value["prior_continuation"].update(head="b" * 40),
                     lambda value: value["prior_continuation"].update(review_id=18),
                     lambda value: value.update(delivery_failure={}))
        for change in mutations:
            value = failure_plan_result()
            change(value)
            with self.subTest(change=change), self.assertRaises(control.ControlError):
                self.evidence(value, additional_quality=False, delivery_failure_plan=True)

    def test_numeric_subject_identity_requires_exact_integers_at_each_boundary(self):
        cases = (("normal", False, False), ("additional-quality", True, False),
                 ("plan", False, True), ("prior-continuation", False, True))
        for boundary, additional, plan in cases:
            value = failure_plan_result() if plan else native_result()
            proof, _ = self.evidence(value, additional_quality=additional,
                                    delivery_failure_plan=plan)
            target = proof["prior_continuation"] if boundary == "prior-continuation" else proof
            for key in ("version", "repository_id", "review_id"):
                self.assertIs(type(target[key]), int)
                for wrong in (float(target[key]), True, False, str(target[key]), None, [], {}):
                    changed = copy.deepcopy(value)
                    subject = changed["prior_continuation"] if boundary == "prior-continuation" else changed
                    subject[key] = wrong
                    with (self.subTest(boundary=boundary, field=key, wrong=wrong),
                          self.assertRaises(control.ControlError)):
                        self.evidence(changed, additional_quality=additional,
                                      delivery_failure_plan=plan)

    def test_conflicting_or_untyped_modes_never_load_or_start_private_source(self):
        for additional, plan in ((True, True), (None, True), (0, True), (False, "true"), (False, 1)):
            with (self.subTest(additional=additional, plan=plan),
                  mock.patch.object(website, "descriptor") as source,
                  mock.patch.object(runtime, "run_private") as worker,
                  self.assertRaisesRegex(control.ControlError, "failure-plan-mode")):
                website.evidence(API(), website.REPOSITORY, subject(), additional_quality=additional,
                                 delivery_failure_plan=plan)
            source.assert_not_called()
            worker.assert_not_called()
            with (mock.patch.object(runtime.runpy, "run_path") as loader,
                  self.assertRaisesRegex(control.ControlError, "failure-plan-mode")):
                runtime.collect(Path("/unused"), website.REPOSITORY, 691,
                                additional_quality=additional, delivery_failure_plan=plan,
                                history=mock.Mock())
            loader.assert_not_called()

    def test_isolated_worker_entry_routes_fixed_plan_and_live_history_without_api_scope_expansion(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            scripts = root / "scripts"
            scripts.mkdir()
            # Synthetic data-only collector: this tests the actual isolated
            # entry and relay, not Source validation or a native acceptance.
            (scripts / "website691_continuation.py").write_text(
                "import json\nfrom types import SimpleNamespace\n"
                "ns=SimpleNamespace(module=lambda name:SimpleNamespace(bootstrap_metadata=lambda n:{}))\n"
                "def collect(*args,**kwargs):raise AssertionError('ordinary collector selected')\n"
                "def collect_delivery_failure_plan(read,graphql,metadata,*,cutoff):\n"
                " assert cutoff and metadata(691)=={}\n"
                " first=json.loads(read('issues/691/timeline?per_page=100&page=1'))\n"
                " second=json.loads(read('issues/691/timeline?per_page=100&page=1'))\n"
                " return {'synthetic':True,'kind':'website691-product-quality-resume-plan','fresh':first!=second}\n")
            command = [sys.executable, "-I", "-B", runtime.__file__, "--runtime", str(root),
                       "--repository", website.REPOSITORY, "--number", "691", "--history-relay",
                       "--delivery-failure-plan"]
            reads = []

            def read(request, deadline):
                self.assertGreater(deadline, runtime.time.monotonic())
                self.assertEqual(request["operation"], "timeline-rest")
                self.assertEqual(request["page"], 1)
                reads.append(request)
                return {"sequence": len(reads)}

            result = runtime.run_private(command, {"PATH": os.environ["PATH"]}, root / "worker.cid",
                                         reader=read, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), {
                "synthetic": True, "kind": "website691-product-quality-resume-plan", "fresh": True})
            self.assertEqual([row["id"] for row in reads], [1, 2])
            rejected = subprocess.run([*command, "--additional-quality"], capture_output=True,
                                      timeout=5, check=False)
            self.assertEqual(rejected.returncode, 2)
            self.assertIn(b"not allowed with argument", rejected.stderr)

    def test_delivery_log_contract_requires_previously_observed_exact_native_scope(self):
        payload = b"synthetic log data\n" * 20000
        self.assertGreater(len(payload), control.MAX_OPERATION_BYTES)
        for observed, wrong, mutate_alias, attempt in (
                (True, False, False, 1), (True, False, False, 2),
                (False, False, False, 1), (True, True, False, 1),
                (True, True, True, 1), (True, False, False, 3)):
            row = {"id": 9000, "run_id": 421 if wrong else 420, "run_attempt": attempt,
                   "head_sha": "a" * 40, "status": "completed",
                   "workflow_name": "Website delivery",
                   "name": "delivery / full quality and immutable artifact",
                   "run_url": "https://api.github.com/repos/ltn-it/website/actions/runs/420",
                   "check_run_url": "https://api.github.com/repos/ltn-it/website/check-runs/9100"}
            api = control.API()
            api.call = mock.Mock(return_value=row)

            def probe(read, *args, observed=observed, mutate_alias=mutate_alias, row=row, **kwargs):
                if observed:
                    read("actions/jobs/9000")
                    if mutate_alias:
                        row["run_id"] = 420
                return {"bytes": len(read("actions/jobs/9000/logs"))}

            def download(command, *, stdout, **kwargs):
                self.assertEqual(command[-1], "repos/ltn-it/website/actions/jobs/9000/logs")
                stdout.write(payload)
                return subprocess.CompletedProcess(command, 0, b"", b"")

            kernel = {"collect": probe, "ns": mock.Mock(), "HEAD": "a" * 40, "DELIVERY_RESUME_RUN": 420}
            with (self.subTest(observed=observed, wrong=wrong, alias=mutate_alias, attempt=attempt),
                  mock.patch.object(runtime, "API", return_value=api),
                  mock.patch.object(runtime.runpy, "run_path", return_value=kernel),
                  mock.patch.object(runtime.subprocess, "run", side_effect=download)):
                if observed and not wrong and attempt in {1, 2}:
                    self.assertEqual(runtime.collect(Path("/trusted"), website.REPOSITORY, 691,
                                                    additional_quality=False, history=mock.Mock()),
                                     {"bytes": len(payload)})
                else:
                    with self.assertRaisesRegex(control.ControlError, "native-log-size"):
                        runtime.collect(Path("/trusted"), website.REPOSITORY, 691,
                                        additional_quality=False, history=mock.Mock())
        self.assertEqual(control.MAX_OPERATION_BYTES, 262144)

    def test_delivery_log_scope_and_resource_ceiling_remain_bounded(self):
        row = {"id": 9000, "run_id": 420, "run_attempt": 2, "head_sha": "a" * 40,
               "status": "completed", "workflow_name": "Website delivery",
               "name": "delivery / full quality and immutable artifact",
               "run_url": "https://api.github.com/repos/ltn-it/website/actions/runs/420",
               "check_run_url": "https://api.github.com/repos/ltn-it/website/check-runs/9100"}
        kernel = {"DELIVERY_RESUME_RUN": 420, "HEAD": "a" * 40}
        self.assertTrue(runtime.delivery_log_scope(row, website.REPOSITORY, 9000, kernel))
        for key, value in (("id", True), ("run_id", 421), ("run_attempt", True),
                           ("head_sha", "b" * 40), ("status", "in_progress"),
                           ("name", "other job"), ("workflow_name", "other workflow"),
                           ("run_url", "https://example.invalid"),
                           ("check_run_url", "https://example.invalid")):
            with self.subTest(field=key):
                self.assertFalse(runtime.delivery_log_scope({**row, key: value}, website.REPOSITORY, 9000, kernel))
        self.assertFalse(runtime.delivery_log_scope(row, "ltn-it/other", 9000, kernel))
        self.assertFalse(runtime.delivery_log_scope(row, website.REPOSITORY, 9000, {**kernel, "DELIVERY_RESUME_RUN": True}))
        for size in (runtime.DELIVERY_LOG_MAX, runtime.DELIVERY_LOG_MAX + 1):
            def download(command, *, stdout, size=size, **kwargs):
                stdout.write(b"x" * size)
                return subprocess.CompletedProcess(command, 0, b"", b"")
            with self.subTest(size=size), mock.patch.object(runtime.subprocess, "run", side_effect=download):
                if size == runtime.DELIVERY_LOG_MAX:
                    self.assertEqual(len(runtime.delivery_job_log(website.REPOSITORY, 9000)), size)
                else:
                    with self.assertRaisesRegex(control.ControlError, "website-delivery-log-size"):
                        runtime.delivery_job_log(website.REPOSITORY, 9000)


class HistoryAccess(unittest.TestCase):
    @staticmethod
    def reply(count=1):
        return {"data": {"repository": {"databaseId": website.REPOSITORY_ID, "pullRequest": {
            "number": 691, "baseRefOid": website.BASE, "headRefOid": website.HEAD,
            "userContentEdits": {"totalCount": count, "pageInfo": {"hasNextPage": count > 1, "endCursor": "cursor"},
                                 "nodes": [{"editedAt": "2026-12-26T01:00:00Z", "deletedAt": None}] if count else []}}}}}

    def execute(self, reply, *, status=0, environment=None, event=None, side_effect=None, cli=False, no_request=False):
        with tempfile.TemporaryDirectory() as temporary, contextlib.chdir(temporary):
            path = Path(temporary) / "event.json"
            path.write_text(json.dumps({"pull_request": subject()} if event is None else event))
            env = {"GITHUB_REPOSITORY": website.REPOSITORY, "GITHUB_REPOSITORY_ID": str(website.REPOSITORY_ID),
                   "GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": str(path),
                   "WEBSITE_CONSUMER_READ_TOKEN": "consumer-fixture", "GH_TOKEN": "funding-fixture",
                   "GITHUB_TOKEN": "alternative-fixture", "WEBSITE_SOURCE_READ_TOKEN": "source-fixture",
                   "GH_HOST": "foreign.invalid"}
            env.update(environment or {})
            raw = reply if type(reply) is bytes else json.dumps(reply).encode()
            result = subprocess.CompletedProcess([], status, raw, b"PRIVATE_RESPONSE_OR_CREDENTIAL")
            stdout = io.StringIO()
            with (mock.patch.dict(os.environ, env), contextlib.redirect_stdout(stdout),
                  mock.patch.object(website.subprocess, "run", return_value=result, side_effect=side_effect) as run,
                  mock.patch.object(website, "descriptor", side_effect=AssertionError("no Source acquisition")),
                  mock.patch.object(control, "API", side_effect=AssertionError("no funding/native acceptance API")),
                  mock.patch.object(website, "wait_quality", side_effect=AssertionError("no quality wait")),
                  mock.patch.object(sys, "argv", ["control", "website-history-access"])):
                try:
                    returned = control.main() if cli else website.preflight_edit_history()
                finally:
                    for output in ("control-proof.json", "control-operation.json", "control-review.json"):
                        self.assertFalse(Path(output).exists())
                    self.assertNotIn("PRIVATE_RESPONSE_OR_CREDENTIAL", stdout.getvalue())
                    if no_request:
                        run.assert_not_called()
                self.assertIsNone(returned)
                self.assertEqual(run.call_args.kwargs["env"]["GH_TOKEN"], "consumer-fixture")
                for name in ("GITHUB_TOKEN", "WEBSITE_SOURCE_READ_TOKEN", "WEBSITE_CONSUMER_READ_TOKEN"):
                    self.assertNotIn(name, run.call_args.kwargs["env"])
                self.assertEqual(os.environ["GH_TOKEN"], "funding-fixture")
                command = run.call_args.args[0]
                self.assertEqual(command[:8], ["gh", "api", "--hostname", "github.com", "graphql", "--method", "POST", "-f"])
                query = command[8]
                self.assertIn('repository(owner:"ltn-it",name:"website")', query)
                self.assertIn("pullRequest(number:691)", query)
                self.assertIn("userContentEdits(first:1)", query)
                self.assertIn("nodes { editedAt deletedAt }", query)
                self.assertNotIn("mutation", query)
                for token in ("consumer-fixture", "funding-fixture", "source-fixture", "alternative-fixture"):
                    self.assertNotIn(token, " ".join(command))
                self.assertEqual(run.call_args.kwargs["timeout"], 60)
                return stdout.getvalue()

    def test_exact_field_access_has_no_acceptance_source_funding_or_quality_wait(self):
        for count in (0, 1, 2):
            with self.subTest(count=count):
                self.assertIn("no acceptance or proof generated", self.execute(self.reply(count), cli=True))

    def test_typed_permission_errors_and_other_unavailability_are_safe(self):
        for errors, expected in (([{"type": "FORBIDDEN"}], "permission"),
                                  ([{"extensions": {"code": "UNAUTHENTICATED"}}], "permission"),
                                  ([{"type": "NOT_FOUND"}], "unavailable"),
                                  ([{"type": ["FORBIDDEN"]}], "unavailable"),
                                  ([{"type": "UNKNOWN", "message": "FORBIDDEN PRIVATE_RESPONSE_OR_CREDENTIAL"}], "unavailable")):
            with self.subTest(errors=errors), self.assertRaisesRegex(control.ControlError, "website-history-access-" + expected) as error:
                self.execute({"data": None, "errors": errors}, status=1)
            self.assertNotIn("PRIVATE_RESPONSE_OR_CREDENTIAL", str(error.exception))
        for effect in (OSError("PRIVATE_RESPONSE_OR_CREDENTIAL"),
                       subprocess.TimeoutExpired("PRIVATE_RESPONSE_OR_CREDENTIAL", 60)):
            with self.subTest(effect=type(effect)), self.assertRaisesRegex(control.ControlError, "access-unavailable") as error:
                self.execute(self.reply(), side_effect=effect)
            self.assertNotIn("PRIVATE_RESPONSE_OR_CREDENTIAL", str(error.exception))

    def test_partial_wrong_subject_oversized_and_malformed_responses_never_count_as_access(self):
        changes = (lambda d: d.update(data=None), lambda d: d.update(errors=None),
                   lambda d: d["data"]["repository"].update(databaseId=1),
                   lambda d: d["data"]["repository"]["pullRequest"].update(number=692),
                   lambda d: d["data"]["repository"]["pullRequest"].update(baseRefOid="a" * 40),
                   lambda d: d["data"]["repository"]["pullRequest"].update(headRefOid="a" * 40),
                   lambda d: d["data"]["repository"]["pullRequest"].update(userContentEdits=None),
                   lambda d: d["data"]["repository"]["pullRequest"]["userContentEdits"].update(nodes=[None]),
                   lambda d: d["data"]["repository"]["pullRequest"]["userContentEdits"].update(nodes=[]),
                   lambda d: d["data"]["repository"]["pullRequest"]["userContentEdits"].update(totalCount=True),
                   lambda d: d["data"]["repository"]["pullRequest"]["userContentEdits"].update(pageInfo=None))
        for change in changes:
            value = self.reply()
            change(value)
            with self.subTest(change=change), self.assertRaisesRegex(control.ControlError, "access-unavailable"):
                self.execute(value)
        for raw in (b"", b"not JSON PRIVATE_RESPONSE_OR_CREDENTIAL", b"x" * 65537, b"[]"):
            with self.subTest(size=len(raw)), self.assertRaisesRegex(control.ControlError, "access-unavailable"):
                self.execute(raw)

    def test_missing_consumer_or_wrong_event_never_uses_an_alternative_bearer(self):
        for env, expected in (({"WEBSITE_CONSUMER_READ_TOKEN": ""}, "consumer-read-token-missing"),
                              ({"GITHUB_REPOSITORY": "ltn-it/other"}, "history-access-subject"),
                              ({"GITHUB_REPOSITORY_ID": "1"}, "history-access-subject"),
                              ({"GITHUB_EVENT_NAME": "workflow_dispatch"}, "history-access-subject")):
            with self.subTest(env=env), self.assertRaisesRegex(control.ControlError, expected):
                self.execute(self.reply(), environment=env, no_request=True)
        for pull in ({}, dict(subject(), number=692), dict(subject(), base=None)):
            with self.subTest(pull=pull), self.assertRaisesRegex(control.ControlError, "history-access-subject"):
                self.execute(self.reply(), event={"pull_request": pull}, no_request=True)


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
        self.config = {"quality": website.QUALITY}
        self.now = 0
        self.poll = -1
        self.index_cost = 0
        self.jobs_valid = True
        self.success = [self.quality_run(10 * (i + 1), i) for i in range(len(website.QUALITY))]
        self.indexes = [self.success]
        self.check_indexes = [self.success]
        self.actual = {run["id"]: run for run in self.success}
        self.api.call.side_effect = self.call
        self.api.pages.side_effect = self.pages

    def quality_run(self, number, workflow=0, **changes):
        value = {"id": number, "run_attempt": 1, "head_sha": website.HEAD,
                 "path": website.QUALITY[workflow]["workflow"], "event": "pull_request",
                 "pull_requests": [{"number": self.pull["number"], "base": {"sha": website.BASE},
                                    "head": {"sha": website.HEAD}}],
                 "status": "completed", "conclusion": "success"}
        value.update(changes)
        return value

    def call(self, path):
        if path.endswith("/pulls/691"):
            return copy.deepcopy(self.pull)
        if "/actions/runs/" in path:
            return copy.deepcopy(self.actual[int(path.rsplit("/", 1)[1])])
        raise AssertionError(path)

    @staticmethod
    def job_id(run):
        return run["id"] * 100 + run["run_attempt"]

    def pages(self, path, key):
        if key == "workflow_runs":
            self.poll += 1
            self.now += self.index_cost
            return copy.deepcopy(self.indexes[min(self.poll, len(self.indexes) - 1)])
        if key == "check_runs":
            runs = self.check_indexes[min(self.poll, len(self.check_indexes) - 1)]
            jobs = {item["workflow"]: item["job"] for item in website.QUALITY}
            return [{"id": self.job_id(run) + 10000, "name": jobs[run["path"]], "app": {"id": 15368},
                     "status": run["status"], "conclusion": run["conclusion"],
                     "details_url": f"https://github.com/{website.REPOSITORY}/actions/runs/{run['id']}/job/{self.job_id(run)}"}
                    for run in runs]
        if key == "jobs":
            run = self.actual[int(path.split("/actions/runs/", 1)[1].split("/", 1)[0])]
            return [{"id": self.job_id(run), "run_id": run["id"] if self.jobs_valid else 99999,
                     "check_run_url": f"https://api.github.com/repos/{website.REPOSITORY}/check-runs/{self.job_id(run) + 10000}",
                     "conclusion": run["conclusion"]}]
        raise AssertionError((path, key))

    def exercise(self, *, seconds=30):
        return website.wait_quality(self.api, website.REPOSITORY, self.pull, self.config,
                                    seconds=seconds, clock=self.clock, sleep=self.sleep)

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds

    def test_queued_new_quality_cannot_hide_behind_original_success(self):
        newer = self.quality_run(11, status="queued", conclusion=None)
        done = dict(newer, status="completed", conclusion="success")
        self.actual[11] = done
        self.indexes = [[*self.success, newer], [*self.success, done]]
        self.check_indexes = [[*self.success, done]]
        self.assertTrue(self.exercise())
        self.assertEqual(self.now, 15)
        self.assertTrue(any("/attempts/1/jobs" in call.args[0] for call in self.api.pages.call_args_list))

    def test_old_failed_or_pending_generation_does_not_hide_new_success(self):
        for status, conclusion in (("completed", "failure"), ("queued", None)):
            self.setUp()
            old = self.quality_run(9, status=status, conclusion=conclusion)
            self.actual[9] = old
            self.indexes = [[old, *self.success]]
            self.check_indexes = [[old, *self.success]]
            with self.subTest(status=status):
                self.assertTrue(self.exercise())
                self.assertEqual(self.now, 0)

    def test_newest_attempt_uses_the_same_generation_order_as_native_quality(self):
        newer = self.quality_run(10, run_attempt=2)
        self.actual[10] = newer
        self.indexes = [[newer, *self.success[1:]]]
        self.check_indexes = [[self.quality_run(10, conclusion="failure"), newer, *self.success[1:]]]
        self.assertTrue(self.exercise())
        self.assertTrue(any("/attempts/2/jobs" in call.args[0] for call in self.api.pages.call_args_list))

    def test_new_known_success_waits_for_its_checks_instead_of_accepting_or_failing_old_checks(self):
        for old_conclusion in ("success", "failure"):
            self.setUp()
            old = self.quality_run(9, conclusion=old_conclusion)
            self.actual[9] = old
            self.check_indexes = [[old, *self.success[1:]], self.success]
            with self.subTest(old_conclusion=old_conclusion):
                self.assertTrue(self.exercise())
                self.assertEqual(self.now, 15)

    def test_empty_initial_index_and_missing_checks_retry_the_actual_quality_checker(self):
        self.indexes = [[], self.success]
        self.check_indexes = [[], self.success]
        self.assertTrue(self.exercise())
        self.assertEqual(self.now, 15)
        self.assertEqual(sum(call.args[1] == "check_runs" for call in self.api.pages.call_args_list), 1)

    def test_empty_or_partial_index_cannot_authorize_visible_old_successful_checks(self):
        for rows in ([], self.success[:1]):
            self.setUp()
            self.indexes = [rows]
            with self.subTest(rows=rows), self.assertRaisesRegex(control.ControlError, "deadline"):
                self.exercise()
            self.assertEqual(self.now, 30)
            self.assertFalse(any(call.args[1] == "check_runs" for call in self.api.pages.call_args_list))

    def test_final_index_must_still_authenticate_every_required_workflow(self):
        for final in ([], self.success[:1]):
            self.setUp()
            self.indexes = [self.success, final]
            with self.subTest(final=final), self.assertRaisesRegex(control.ControlError, "quality-check-missing-or-ambiguous"):
                control.check_quality(self.api, website.REPOSITORY, self.pull, self.config)

    def test_multiple_jobs_of_one_workflow_must_prove_one_common_generation(self):
        path = website.QUALITY[0]["workflow"]
        self.config = {"quality": [website.QUALITY[0], {"workflow": path, "job": "second quality job"}]}
        original = self.api.pages.side_effect
        newer = self.quality_run(11)
        self.actual[11] = newer
        same = {"value": True}

        def pages(endpoint, key):
            if key == "workflow_runs":
                return [self.success[0]]
            if key == "check_runs":
                return [{"id": job + 10000, "name": name, "app": {"id": 15368},
                         "status": "completed", "conclusion": "success",
                         "details_url": f"https://github.com/{website.REPOSITORY}/actions/runs/{run}/job/{job}"}
                        for run, job, name in [(10, 1001, website.QUALITY[0]["job"]),
                                              (10 if same["value"] else 11, 1002, "second quality job")]]
            if key == "jobs":
                run = int(endpoint.split("/actions/runs/", 1)[1].split("/", 1)[0])
                return [{"id": job, "run_id": run, "conclusion": "success",
                         "check_run_url": f"https://api.github.com/check-runs/{job + 10000}"}
                        for job in ([1001, 1002] if same["value"] else [1001] if run == 10 else [1002])]
            return original(endpoint, key)

        self.api.pages.side_effect = pages
        self.assertEqual(len(control.check_quality(self.api, website.REPOSITORY, self.pull, self.config)), 2)
        same["value"] = False
        with self.assertRaisesRegex(control.ControlError, "quality-pending"):
            control.check_quality(self.api, website.REPOSITORY, self.pull, self.config)

    def test_valid_other_pr_or_base_generations_are_separate(self):
        for number, base in ((700, website.BASE), (691, "b" * 40)):
            self.setUp()
            foreign = self.quality_run(999, status="queued", conclusion=None, pull_requests=[
                {"number": number, "base": {"sha": base}, "head": {"sha": website.HEAD}}])
            self.actual[999] = foreign
            self.indexes = [[*self.success, foreign]]
            self.check_indexes = [[*self.success, foreign]]
            with self.subTest(number=number, base=base):
                self.assertTrue(self.exercise())
                self.assertEqual(self.now, 0)

    def test_unknown_or_ambiguous_relevant_index_metadata_fails_closed(self):
        exact = self.quality_run(11)["pull_requests"][0]
        changes = ({"pull_requests": None}, {"pull_requests": []}, {"pull_requests": [{}]},
                   {"pull_requests": [exact, exact]},
                   {"pull_requests": [exact, dict(exact, number=700)]},
                   {"run_attempt": None}, {"run_attempt": True}, {"id": True}, {"path": None}, {"event": "push"},
                   {"status": "unknown"}, {"conclusion": "unknown"},
                   {"pull_requests": [{"number": 691, "base": {"sha": "bad"},
                                       "head": {"sha": website.HEAD}}]})
        for change in changes:
            self.setUp()
            self.indexes = [[*self.success, self.quality_run(11, **change)]]
            with self.subTest(change=change), self.assertRaises(control.ControlError):
                self.exercise()
            self.assertEqual(self.now, 0)

    def test_duplicate_run_index_and_any_returned_wrong_head_fail_closed(self):
        for row in (self.success[0], self.quality_run(99, path="other-workflow.yml", head_sha="b" * 40)):
            self.setUp()
            self.indexes = [[*self.success, row]]
            with self.subTest(row=row), self.assertRaises(control.ControlError):
                self.exercise()

    def test_older_unknown_metadata_is_not_silently_discarded(self):
        self.indexes = [[self.quality_run(9, status="unknown"), *self.success]]
        with self.assertRaisesRegex(control.ControlError, "run-status"):
            self.exercise()

    def test_new_queued_quality_keeps_the_existing_deadline(self):
        self.indexes = [[*self.success, self.quality_run(11, status="queued", conclusion=None)]]
        with self.assertRaisesRegex(control.ControlError, "deadline"):
            self.exercise()
        self.assertEqual(self.now, 30)

    def test_failed_quality_is_terminal(self):
        self.indexes = [[*self.success, self.quality_run(11, conclusion="failure")]]
        with self.assertRaisesRegex(control.ControlError, "quality-not-successful"):
            self.exercise()
        self.assertEqual(self.now, 0)

    def test_authoritative_native_job_provenance_failure_is_not_retried(self):
        self.jobs_valid = False
        with self.assertRaisesRegex(control.ControlError, "job-run-drift"):
            self.exercise()
        self.assertEqual(self.now, 0)

    def test_api_elapsed_time_counts_against_existing_readiness_budget(self):
        self.index_cost = 3
        with self.assertRaisesRegex(control.ControlError, "deadline"):
            self.exercise(seconds=2)
        self.assertGreater(self.now, 2)

    def test_quality_checker_itself_resolves_new_generation_without_a_caller_minimum(self):
        for stage in ("initial", "during-checks"):
            for status, conclusion, error in (("queued", None, "quality-pending"),
                                               ("completed", "failure", "quality-not-successful")):
                self.setUp()
                newer = self.quality_run(11, status=status, conclusion=conclusion)
                self.indexes = ([self.success, [*self.success, newer]] if stage == "during-checks"
                                else [[*self.success, newer]])
                with self.subTest(stage=stage, status=status), self.assertRaisesRegex(control.ControlError, error):
                    control.check_quality(self.api, website.REPOSITORY, self.pull, self.config)
                if stage == "during-checks":
                    self.assertTrue(any(call.args[1] == "jobs" for call in self.api.pages.call_args_list))

    def test_real_finalization_cannot_accept_a_new_generation_before_its_check_is_visible(self):
        for stage in ("initial", "during-checks"):
            for status, conclusion in (("queued", None), ("completed", "failure")):
                self.setUp()
                newer = self.quality_run(11, status=status, conclusion=conclusion)
                self.indexes = ([self.success, [*self.success, newer]] if stage == "during-checks"
                                else [[*self.success, newer]])
                self.actual[9999] = {"id": 9999}
                with tempfile.TemporaryDirectory() as temporary:
                    event = Path(temporary) / "event.json"
                    event.write_text(json.dumps({"pull_request": self.pull}))
                    environment = {"GITHUB_REPOSITORY": website.REPOSITORY, "GITHUB_RUN_ID": "9999",
                                   "NATIVE_JOB": "{}", "GITHUB_EVENT_PATH": str(event),
                                   "COMMON_QUALITY_RESULT": "success"}
                    error = "quality-not-successful" if conclusion == "failure" else "test-quality-retry"
                    with (self.subTest(stage=stage, status=status),
                          mock.patch.dict(os.environ, environment), mock.patch.object(sys, "argv", ["control", "finalize"]),
                          mock.patch.object(control, "API", return_value=self.api),
                          mock.patch.object(control, "current_repository", return_value=website.REPOSITORY_ID),
                          mock.patch.object(control, "source_identity", return_value="a" * 40),
                          mock.patch.object(control, "native_required", return_value=True),
                          mock.patch.object(control, "operation_record", return_value={"binding": control.binding(self.pull)}),
                          mock.patch.object(control, "policy", return_value=self.config),
                          mock.patch.object(control, "classify", return_value="copilot"),
                          mock.patch.object(control, "normal_approval_required", return_value=False),
                          mock.patch.object(control, "verify_existing_route") as accepted,
                          mock.patch.object(control.time, "sleep", side_effect=control.ControlError("test-quality-retry")),
                          self.assertRaisesRegex(control.ControlError, error)):
                        # The actual main(finalize) loop calls the actual checker;
                        # fixtures replace only unrelated authority and native I/O.
                        control.main()
                    accepted.assert_not_called()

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


class LiveHistoryRelay(unittest.TestCase):
    def child(self, source, reader, *, timeout=2):
        with tempfile.TemporaryDirectory() as temporary:
            cidfile = Path(temporary) / "worker.cid"
            return runtime.run_private([sys.executable, "-I", "-B", "-c", source],
                                       {"PATH": os.environ["PATH"], "GH_TOKEN": "site-read-only"},
                                       cidfile, reader=reader, timeout=timeout)

    def test_real_child_requests_are_fresh_and_never_receive_parent_bearer(self):
        source = ("import sys,json,os;sys.path.insert(0," + repr(str(Path(runtime.__file__).parent)) + ");"
                  "from workflow_website_runtime import HistoryClient,canonical;h=HistoryClient();"
                  "a=json.loads(h.request('timeline-rest',page=1));"
                  "b=json.loads(h.request('timeline-rest',page=1));"
                  "assert 'WEBSITE_HISTORY_READ_TOKEN' not in os.environ;"
                  "sys.stdout.buffer.write(canonical({'kind':'proof','data':{'fresh':a!=b}})+b'\\n')")
        reads = []
        def read(request, deadline):
            self.assertGreater(deadline, runtime.time.monotonic())
            reads.append(request)
            return {"revision": len(reads)}
        result = self.child(source, read)
        self.assertEqual(json.loads(result.stdout), {"fresh": True})
        self.assertEqual([row["id"] for row in reads], [1, 2])

    def test_collect_routes_every_history_reread_and_keeps_other_reads_on_consumer(self):
        api, history, namespace = mock.Mock(), mock.Mock(), mock.Mock()
        api.call.return_value = {"ordinary": True}
        history.request.return_value = b"{}"
        def kernel(read, graphql, metadata, **options):
            for _ in range(2):
                self.assertEqual(read("issues/691/timeline?per_page=100&page=1"), b"{}")
                for query in runtime.QUERIES.values():
                    self.assertEqual(graphql(query, {"owner": "ltn-it", "name": "website", "number": 691, "after": None}), b"{}")
            self.assertEqual(json.loads(read("pulls/691")), {"ordinary": True})
            with self.assertRaises(control.ControlError):
                graphql("mutation{}", {})
            return {"accepted": True}
        with mock.patch.object(runtime, "API", return_value=api), mock.patch.object(runtime.runpy, "run_path",
                return_value={"ns": namespace, "collect": kernel}):
            self.assertEqual(runtime.collect(Path("/trusted"), website.REPOSITORY, 691,
                                            additional_quality=True, history=history), {"accepted": True})
        self.assertEqual(history.request.call_count, 6)
        api.call.assert_called_once_with("repos/ltn-it/website/pulls/691")

    def test_client_rejects_bad_reply_ids_eof_and_shapes(self):
        for reply in (b"", b"{}\n", b'{"kind":"history-reply","id":true,"data":{}}\n',
                      b'{"kind":"history-reply","id":2,"data":{}}\n'):
            with self.subTest(reply=reply), self.assertRaises(control.ControlError):
                runtime.HistoryClient(io.BytesIO(reply), io.BytesIO()).request("timeline-rest", page=1)

    def test_parent_provider_constructs_only_fixed_queries_with_history_credential(self):
        with (mock.patch.dict(os.environ, {"WEBSITE_HISTORY_READ_TOKEN": "history-only", "GH_TOKEN": "funding-secret",
                                          "WEBSITE_SOURCE_READ_TOKEN": "source-secret", "GITHUB_TOKEN": "other-secret"}),
              mock.patch.object(runtime.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"{}", b"")) as run):
            for operation, argument in (("timeline-rest", {"page": 1}), ("timeline-graphql", {"cursor": None}),
                                        ("edits-graphql", {"cursor": "cursor"})):
                request = {"kind": "history", "id": 1, "operation": operation, **argument}
                self.assertEqual(runtime.history_response(request, runtime.time.monotonic() + 10), {})
                env = run.call_args.kwargs["env"]
                self.assertEqual(env["GH_TOKEN"], "history-only")
                self.assertNotIn("funding-secret", str(run.call_args))
                self.assertNotIn("source-secret", str(run.call_args))
                self.assertNotIn("other-secret", str(run.call_args))
            count = run.call_count
            for operation in ("arbitrary", "mutation", "repos/ltn-it/shared-assets-lit/pulls/2731"):
                with self.assertRaises(control.ControlError):
                    runtime.history_response({"kind": "history", "id": 1, "operation": operation}, runtime.time.monotonic()+10)
            self.assertEqual(run.call_count, count)

    def test_malformed_eof_order_size_and_unknown_operation_fail_closed(self):
        messages = ["", "not-json", json.dumps({"kind": "history", "id": 2, "operation": "timeline-rest", "page": 1}),
                    json.dumps({"kind": "history", "id": 1, "operation": "arbitrary"}),
                    json.dumps({"kind": "proof", "data": {}, "extra": True}),
                    json.dumps({"kind": "proof", "data": {"large": "x"*100001}}),
                    json.dumps({"kind": "proof", "data": {}})+"\n"+json.dumps({"kind": "proof", "data": {}})]
        for message in messages:
            with self.subTest(message=message[:70]), self.assertRaises((control.ControlError, ValueError)):
                self.child("print(" + repr(message) + ")", runtime.history_response)
        with self.assertRaises(control.ControlError):
            self.child("import sys;sys.stdout.write('{')", runtime.history_response)

    def test_timeout_terminates_only_the_process_owned_by_the_relay(self):
        foreign = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(10)"])
        try:
            with self.assertRaises(control.ControlError):
                self.child("import time;time.sleep(10)", mock.Mock(), timeout=0.3)
            self.assertIsNone(foreign.poll())
        finally:
            foreign.kill()
            foreign.wait(timeout=2)

    def test_failure_retains_only_bounded_stderr_and_allowlisted_frames(self):
        source = ("import sys;sys.stderr.write('SECRET'*10000+'\\n  File \\\"/private/scripts/website691_continuation.py\\\", line 117, in baseline\\nAuditError: PRIVATE_BODY\\n');sys.exit(1)")
        result = self.child(source, mock.Mock())
        self.assertEqual(result.returncode, 1)
        self.assertLessEqual(len(result.stderr), 16384)
        summary = runtime.failure_summary(result)
        self.assertEqual(summary["exception"], "AuditError")
        self.assertEqual(summary["frames"], [{"file": "website691_continuation.py", "line": 117}])
        self.assertNotIn("SECRET", json.dumps(summary))
        self.assertNotIn("PRIVATE_BODY", json.dumps(summary))

    def test_transform_can_change_only_two_mount_source_paths(self):
        command = ["docker", "run", "--cidfile", "/parent/worker.cid", "--mount",
                   "type=bind,src=/job/private,dst=/private,readonly", "--mount",
                   "type=bind,src=/job/root/scripts,dst=/common/scripts,readonly", "--env", "GH_TOKEN"]
        valid = list(command)
        valid[5] = "type=bind,src=/host/private,dst=/private,readonly"
        self.assertEqual(runtime.transformed_command(command, lambda _: valid), valid)
        for index, value in ((3, "/daemon/worker.cid"), (1, "rm"), (9, "WEBSITE_HISTORY_READ_TOKEN"),
                             (5, "type=bind,src=/var/run/docker.sock,dst=/other,readonly")):
            altered = list(command)
            altered[index] = value
            with self.subTest(index=index), self.assertRaises(control.ControlError):
                runtime.transformed_command(command, lambda _command, changed=altered: changed)

    def test_cleanup_uses_only_valid_own_cidfile(self):
        process = mock.Mock()
        process.poll.return_value = None
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/"own.cid"
            path.write_text("a"*64)
            with mock.patch.object(runtime.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as remove:
                runtime._cleanup(process, path, {}, runtime.time.monotonic()+2)
                self.assertEqual(remove.call_args.args[0], ["docker", "rm", "--force", "a"*64])
            process.kill.assert_called_once()
            path.write_text("foreign-name")
            with mock.patch.object(runtime.subprocess, "run") as remove, self.assertRaises(control.ControlError):
                runtime._cleanup(process, path, {}, runtime.time.monotonic()+2)
            remove.assert_not_called()
