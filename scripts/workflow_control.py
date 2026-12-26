"""Protected change control. Never imports or executes consumer candidate code.

Native Required Workflows bind the immutable source; all operations run inside
that consumer. Native run/job records reserve funded effects, independently of
candidate-authored checks or editable PR comments. Unknown outcomes fail closed.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote

if __name__ == "__main__":
    sys.modules.setdefault("workflow_control", sys.modules[__name__])

SOURCE = "ltn-it/.github"
ORGANIZATION_ID = 54334171
RENAMED_REPOSITORIES = {
    ".github": 1112629689,
    "github-management-lit": 1273655215,
    "shared-assets-lit": 1120841013,
    "ansible-collection-supplementary": 1103407173,
    "modulix-validation": 1269461997,
    "container-ee-wunder-devtools-ubi9": 1110305651,
}
WORKFLOW = ".github/workflows/change-control-required.yml"
SUPPLEMENTARY_GENESIS_BRANCH = "qualification/supplementary-funding-v2"
RELEASE = ("lightning-it-release-automation[bot]", 307565056, "Bot")
SYNC = ("lightning-it-shared-assets-sync[bot]", 307342877, "Bot")
RENOVATE = ("renovate[bot]", 29139614, "Bot")
COPILOT = "copilot-pull-request-reviewer[bot]"
COPILOT_WORKFLOW = "dynamic/agents/copilot-pull-request-reviewer"
AUTHORIZED_OPERATORS = frozenset({
    ("litroc", 76040632, "User"),
    ("litdeg", 247824904, "User"),
})
FUNDED_COPILOT_AUTHORS = AUTHORIZED_OPERATORS
VERSION = "workflow-control/v1"
MAX_OPERATION_BYTES = 262144
MAX_PROOF_BYTES = 50 * 1024 * 1024


class ControlError(RuntimeError):
    """Missing, stale, unsuccessful or ambiguous native evidence."""


class SupplementaryDeferred(ControlError):
    """A source-owned, read-only generation guard stopped before its sink."""

    def __init__(self, generation):
        super().__init__("supplementary-newer-generation-before-request")
        self.generation = generation


def require(condition, message):
    if not condition:
        raise ControlError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def sha(value):
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{40}", value), "invalid-revision")
    return value


def current_repository(api, repository):
    """Bind current names to GitHub identity; never relabel historical proofs."""
    require(type(repository) is str and re.fullmatch(r"ltn-it/[A-Za-z0-9_.-]+", repository),
            "consumer-repository")
    value = api.call(f"repos/{repository}")
    identifier = value.get("id")
    owner = value.get("owner") or {}
    require(type(identifier) is int and identifier > 0 and value.get("full_name") == repository
            and owner.get("login") == "ltn-it" and type(owner.get("id")) is int
            and owner["id"] == ORGANIZATION_ID and value.get("archived") is False
            and value.get("disabled") is False, "current-repository-identity")
    expected = RENAMED_REPOSITORIES.get(repository.split("/", 1)[1])
    require(expected is None or identifier == expected, "renamed-repository-id-drift")
    return identifier


class API:
    """No mutation retry; errors never echo provider bodies or private paths."""

    @staticmethod
    def failure(path, method, attempt, reason):
        # A digest identifies the failed request without exposing repository
        # paths, query values, stderr, response bodies or credentials.
        locator = hashlib.sha256(path.encode("utf-8")).hexdigest()[:12]
        verb = method if method in {"GET", "POST", "PUT", "PATCH", "DELETE"} else "other"
        return ControlError(
            f"native-api-unavailable-{verb}-{reason}-attempts{attempt}-locator-{locator}"
        )

    def call(self, path, *, method="GET", data=None):
        require(not path.startswith(("/", "http")), "api-path")
        command = ["gh", "api", "--method", method, path]
        if re.fullmatch(r"repos/ltn-it/[A-Za-z0-9_.-]+/pulls/[1-9][0-9]*/reviews(?:\?.*)?", path):
            command += ["--header", "Accept: application/vnd.github-commitcomment.full+json"]
        if data is not None:
            command += ["--input", "-"]
        maximum = 3 if method == "GET" and data is None else 1
        for attempt in range(1, maximum + 1):
            try:
                result = subprocess.run(command, input=canonical(data) if data is not None else None,
                                        capture_output=True, timeout=60, check=False)
            except subprocess.TimeoutExpired:
                # A timeout does not establish a transient HTTP response. In
                # particular, never replay a possibly completed mutation.
                raise self.failure(path, method, attempt, "timeout") from None
            if result.returncode == 0:
                break
            statuses = re.findall(rb"(?m)^gh: [^\r\n]*\(HTTP ([1-5][0-9]{2})\)\r?$", result.stderr)
            statuses += re.findall(rb"(?m)^gh: HTTP ([1-5][0-9]{2})\r?$", result.stderr)
            # gh uses a bare status for non-JSON gateway responses. Count all
            # claims across both forms, including hints inside provider text,
            # before either exact CLI line can authorize an idempotent read.
            hints = re.findall(rb"\bHTTP ([1-5][0-9]{2})\b", result.stderr)
            status = int(statuses[0]) if len(statuses) == len(hints) == 1 else None
            # Only explicit transient gateway/service responses grant another
            # idempotent read. Auth, missing data, rate limits, unknown CLI
            # failures and every mutating request remain fail-closed.
            if status in {502, 503, 504} and attempt < maximum:
                time.sleep(attempt)
                continue
            reason = f"http{status}" if status is not None else "httpunknown"
            raise self.failure(path, method, attempt, reason)
        if method != "GET" and not result.stdout.strip():
            return {}
        try:
            return json.loads(result.stdout)
        except ValueError as error:
            raise ControlError("native-api-malformed") from error

    def pages(self, path, key=None):
        result = []
        separator = "&" if "?" in path else "?"
        supplementary = (path.startswith("repos/ltn-it/ansible-collection-supplementary/")
                         and key in {"check_runs", "workflow_runs", "jobs"})
        total, seen = None, set()
        for page in range(1, 101):
            payload = self.call(f"{path}{separator}per_page=100&page={page}")
            items = payload[key] if key else payload
            require(type(items) is list, "native-pagination-shape")
            if supplementary:
                count = payload.get("total_count")
                require(type(count) is int and count >= 0 and (total is None or count == total),
                        "supplementary-pagination-total-drift")
                total = count
                for item in items:
                    identifier = item.get("id") if type(item) is dict else None
                    require(type(identifier) is int and identifier > 0 and identifier not in seen,
                            "supplementary-pagination-duplicate-or-malformed-id")
                    seen.add(identifier)
            result.extend(items)
            if len(items) < 100:
                if key and "total_count" in payload:
                    require(len(result) == payload["total_count"], "native-pagination-drift")
                return result
        raise ControlError("native-pagination-incomplete")

    def file(self, repo, path, revision):
        sha(revision)
        value = self.call(f"repos/{repo}/contents/{quote(path, safe='/')}?ref={revision}")
        require(value.get("type") == "file" and value.get("path") == path
                and value.get("encoding") == "base64", "protected-file-shape")
        data = base64.b64decode(value["content"].replace("\n", ""), validate=True)
        blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        require(blob == value["sha"], "protected-file-digest")
        return data

    def native_job_log(self, repo, job):
        require(re.fullmatch(r"ltn-it/[A-Za-z0-9_.-]+", repo)
                and type(job) is int and job > 0, "native-log-locator")
        with tempfile.TemporaryFile() as stream:
            result = subprocess.run(["gh", "api", "--allow-escape-sequences",
                                     f"repos/{repo}/actions/jobs/{job}/logs"],
                                    stdout=stream, stderr=subprocess.PIPE, timeout=60, check=False)
            require(result.returncode == 0, "native-log-unavailable")
            stream.seek(0)
            payload = stream.read(MAX_OPERATION_BYTES + 1)
        require(len(payload) <= MAX_OPERATION_BYTES, "native-log-size")
        return payload.decode("utf-8")

    def native_run_log_archive(self, repo, run, attempt):
        require(re.fullmatch(r"ltn-it/[A-Za-z0-9_.-]+", repo)
                and type(run) is int and run > 0 and type(attempt) is int and attempt > 0,
                "native-archive-locator")
        with tempfile.TemporaryFile() as stream:
            path = f"repos/{repo}/actions/runs/{run}/attempts/{attempt}/logs"
            result = subprocess.run(["gh", "api", path], stdout=stream, stderr=subprocess.PIPE,
                                    timeout=60, check=False)
            require(result.returncode == 0, "native-archive-unavailable")
            stream.seek(0)
            payload = stream.read(8_000_001)
        require(0 < len(payload) <= 8_000_000, "native-archive-size")
        return payload


def source_identity(job, expected_path=WORKFLOW):
    require(job.get("workflow_repository") == SOURCE, "untrusted-source-repository")
    require(job.get("workflow_file_path") == expected_path, "untrusted-source-path")
    require(type(job.get("check_run_id")) is int and job["check_run_id"] > 0, "native-job-missing")
    return sha(job.get("workflow_sha"))


def identity(user):
    return user.get("login"), user.get("id"), user.get("type")


def binding(pull):
    return {"number": pull["number"], "base": sha(pull["base"]["sha"]),
            "head": sha(pull["head"]["sha"]), "base_ref": pull["base"]["ref"],
            "head_ref": pull["head"]["ref"], "head_repository": (pull["head"].get("repo") or {}).get("full_name"),
            "author": list(identity(pull["user"])), "title": pull["title"], "body": pull.get("body"),
            "labels": sorted(label["name"] for label in pull["labels"]), "draft": pull["draft"]}


def live_pull(api, repo, number, expected=None):
    value = api.call(f"repos/{repo}/pulls/{number}")
    require(value["number"] == number and value["state"] == "open" and not value["draft"], "pull-not-reviewable")
    require(value["base"]["repo"]["full_name"] == repo
            and value["base"]["ref"] in {"develop", "main"}, "unsupported-target")
    if expected is not None:
        require(binding(value) == expected, "stale-not-applicable")
    return value


def classify(pull, repo, *, security=None):
    author = identity(pull["user"])
    same = (pull["head"].get("repo") or {}).get("full_name") == repo
    head, base = pull["head"]["ref"], pull["base"]["ref"]
    if author == RELEASE and same and head == "develop" and base == "main":
        return "promotion"
    if author == RELEASE and same and base == "main" and security is not None:
        from workflow_security_profile import permits
        require(permits(security, repo, pull), "security-independent-proof-required")
        return "codex"
    from workflow_collection_release import normal_release
    if normal_release(pull, repo):
        return "codex"
    require(base != "main", "main-requires-exact-protected-promotion")
    if (same and base == "develop" and head.startswith("backmerge/") and head.endswith("-main")
            and (author == RELEASE or repo == SOURCE and author == SYNC)):
        return "ancestry"
    if author == RELEASE:
        require(same, "release-app-fork-forbidden")
        return "codex"
    if author == RENOVATE:
        labels = {label["name"] for label in pull["labels"]}
        if (same and base == "develop" and head.startswith("renovate/")
                and {"renovate", "dependencies", "safe-automerge"} <= labels and "breaking-update" not in labels):
            return "renovate"
        return "copilot"
    if author == SYNC:
        require(same and base == "develop", "distribution-shape")
        return "distribution"
    require(pull["user"].get("type") == "User", "unclassified-automation")
    return "copilot"


def policy(api, repo, base, source_sha, *, pull=None):
    from workflow_devtools_bootstrap import policy as first_policy
    value = first_policy(api, repo, base, source_sha, pull)
    if value is None:
        from workflow_validation_transition import policy as validation_policy
        value = validation_policy(api, repo, base, source_sha, pull)
    if value is None:
        from workflow_website_transition import policy as website_policy
        value = website_policy(api, repo, base, source_sha, pull)
    if value is None:
        value = json.loads(api.file(repo, ".lit/workflow-control.json", base))
    # A namespace repair must still judge the installed protected base before
    # a consumer can merge its own metadata update. Authenticate the unchanged
    # numeric identity; never take an alias/admission flag from consumer JSON.
    identifier = current_repository(api, repo) if value.get("repository") != repo else None
    return policy_value(value, repo, source_sha, renamed_repository_id=identifier)


def policy_value(value, repo, source_sha, *, renamed_repository_id=None):
    """The same protected lineage validation for installed and typed bootstrap reads."""
    name = repo.split("/", 1)[-1]
    migrated_base = (repo == f"ltn-it/{name}" and name in RENAMED_REPOSITORIES
                     and type(renamed_repository_id) is int
                     and renamed_repository_id == RENAMED_REPOSITORIES[name]
                     and value.get("repository") == f"lightning-it/{name}")
    version = value.get("version")
    allowed_version = version == 1 or (repo == "ltn-it/ansible-collection-supplementary"
                                      and type(version) is int and version == 2)
    require(allowed_version and (value.get("repository") == repo or migrated_base),
            "protected-policy-shape")
    require(value.get("mode") in {"reference", "enforce"}, "scope-not-admitted")
    require(type(value.get("quality")) is list and value["quality"], "quality-policy-missing")
    for item in value["quality"]:
        require(set(item) == {"workflow", "job"} and item["workflow"].startswith(".github/workflows/"), "quality-policy-entry")
    lineage = json.loads((Path(__file__).resolve().parents[1] / ".lit/workflow-source-lineage.json").read_text())
    require(lineage.get("version") == 1 and type(lineage.get("accepted_predecessors")) is list, "central-lineage-shape")
    allowed = {sha(source_sha), *(sha(item) for item in lineage["accepted_predecessors"])}
    requested = value.get("accepted_sources", [])
    require(type(requested) is list and set(requested) <= allowed, "consumer-cannot-admit-central-source")
    # The externally selected native defining source owns its proof lineage.
    # Keep consumer configuration compatible with the previous immutable reader
    # throughout cutover; it cannot add sources or select candidate authority.
    value["accepted_sources"] = sorted(allowed)
    if "security_profile" in value:
        from workflow_security_profile import validate_policy
        validate_policy(value, repo)
    if "supplementary_funding_contract" in value:
        require(repo == "ltn-it/ansible-collection-supplementary"
                and type(value["supplementary_funding_contract"]) is dict
                and type(value["supplementary_funding_contract"].get("version")) is int
                and value["supplementary_funding_contract"] == {
                    "version": 2, "candidate_scope": "repository-head", "legacy_claims": "consumed",
                    "unknown_outcomes": "consumed_uncertain"}, "supplementary-funding-contract-shape")
    return value


def native_required(run, repo):
    workflow = run.get("workflow_id")
    return (type(workflow) is int and workflow > 0
            and run.get("workflow_url") == f"https://api.github.com/repos/{repo}/actions/required_workflows/{workflow}"
            and run.get("path", "").split("@", 1)[0] in {
                WORKFLOW, f"{SOURCE}/{WORKFLOW}", f"lightning-it/.github/{WORKFLOW}"})


def artifact_record(api, repo, run, name, filename):
    from workflow_proofs import read_native_json
    artifacts = api.pages(f"repos/{repo}/actions/runs/{run['id']}/artifacts", "artifacts")
    matches = [a for a in artifacts if a["name"] == name and not a["expired"]]
    require(len(matches) == 1, "protected-native-artifact-missing-or-ambiguous")
    if filename == "security-premerge-proof.json":
        from single_review_resources import wire_limit
        from workflow_security_profile import MAX_ARTIFACT_BYTES
        size = matches[0].get("size_in_bytes")
        require(type(size) is int and 0 < size <= min(MAX_ARTIFACT_BYTES, wire_limit()),
                "security-artifact-download-size")
    with tempfile.TemporaryDirectory(prefix="native-control-proof-") as temp:
        result = subprocess.run(["gh", "run", "download", str(run["id"]), "--repo", repo,
                                 "--name", name, "--dir", temp], capture_output=True, timeout=60, check=False)
        require(result.returncode == 0, "protected-native-artifact-unavailable")
        file = Path(temp) / filename
        if filename == "security-premerge-proof.json":
            require(list(Path(temp).iterdir()) == [file] and file.is_file() and not file.is_symlink(),
                    "security-artifact-exact-single-file")
        maximum = MAX_OPERATION_BYTES if filename in {"control-operation.json", "security-premerge-proof.json"} else MAX_PROOF_BYTES
        value = read_native_json(file, maximum)
        if filename == "security-premerge-proof.json":
            from workflow_security_profile import decode
            return decode(file.read_bytes(), canonical_required=True)
        return value


def same_immutable_tuple(left, right):
    keys = {"number", "base", "head", "base_ref", "head_ref", "head_repository", "author"}
    return all(canonical(left.get(key)) == canonical(right.get(key)) for key in keys)


def historical_binding_matches(api, repo, pull, recorded, *, immutable=False):
    """Compare old names only for the same authenticated, merged repository.

    Retained operations/proofs and their digests remain byte-for-byte intact.
    Open subjects, forks, recreated repositories and every other tuple change
    retain the ordinary exact comparison.
    """
    expected = binding(pull)
    compare = same_immutable_tuple if immutable else lambda a, b: a == b
    if compare(recorded, expected):
        return True
    name = repo.split("/", 1)[-1]
    identifier = RENAMED_REPOSITORIES.get(name)
    if (type(recorded) is not dict or pull.get("merged") is not True
            or pull.get("state") != "closed" or not pull.get("merge_commit_sha")
            or repo != f"ltn-it/{name}" or identifier is None
            or recorded.get("head_repository") != f"lightning-it/{name}"
            or expected["head_repository"] != repo):
        return False
    for side in ("base", "head"):
        value = pull[side].get("repo") or {}
        if (value.get("full_name") != repo or type(value.get("id")) is not int
                or value["id"] != identifier):
            return False
    if current_repository(api, repo) != identifier:
        return False
    return compare(recorded | {"head_repository": repo}, expected)


def normal_environment(api, repo):
    env = api.call(f"repos/{repo}/environments/normal-release-promotion-approval")
    require(env.get("name") == "normal-release-promotion-approval" and env.get("can_admins_bypass") is False,
            "normal-environment-bypass-or-missing")
    rules = [r for r in env.get("protection_rules", []) if r.get("type") == "required_reviewers"]
    require(len(rules) == 1 and rules[0].get("prevent_self_review") is False
            and rules[0].get("reviewers"), "one-person-native-approval-not-configured")
    # GitHub requires ONE member of this reviewer set, not one per listed team.
    require(all(r.get("type") in {"User", "Team", "BusinessTeam"} for r in rules[0]["reviewers"]),
            "native-approver-shape")
    return env


def native_approval(api, repo, run_id):
    history = api.call(f"repos/{repo}/actions/runs/{run_id}/approvals")
    require(type(history) is list, "native-approval-history-shape")
    matches = [entry for entry in history if entry.get("state") == "approved"
               and entry.get("user", {}).get("type") == "User"
               and any(e.get("name") == "normal-release-promotion-approval" for e in entry.get("environments", []))]
    require(len(matches) == 1, "one-native-human-approval-required")
    return matches[0]


def previous_approval(api, repo, pull, source, *, normal_collection=False):
    if normal_collection:
        return None  # Stable Collections always execute a fresh normal gate.
    runs = api.pages(f"repos/{repo}/actions/runs?head_sha={pull['head']['sha']}", "workflow_runs")
    expected = binding(pull)
    for run in sorted(runs, key=lambda r: r["id"], reverse=True):
        if not native_required(run, repo):
            continue
        if not any(pr.get("number") == pull["number"] and pr.get("base", {}).get("sha") == expected["base"]
                   and pr.get("head", {}).get("sha") == expected["head"] for pr in run.get("pull_requests", [])):
            continue
        artifacts = api.pages(f"repos/{repo}/actions/runs/{run['id']}/artifacts", "artifacts")
        if not any(re.fullmatch(r"control-operation-[1-9][0-9]*", a["name"]) and not a["expired"] for a in artifacts):
            continue
        record = operation_record(api, repo, run)
        if record.get("source_sha") != source or not same_immutable_tuple(record.get("binding", {}), expected):
            continue
        history = api.call(f"repos/{repo}/actions/runs/{run['id']}/approvals")
        if any(a.get("state") == "approved" and any(e.get("name") == "normal-release-promotion-approval"
               for e in a.get("environments", [])) for a in history):
            native_approval(api, repo, run["id"])
            return run["id"]
    return None


def native_jobs(api, repo, run):
    items = api.pages(f"repos/{repo}/actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs", "jobs")
    require(all(item.get("run_id") == run["id"] for item in items), "job-run-drift")
    return items


def quality_generation(run):
    require(type(run.get("id")) is int and run["id"] > 0
            and type(run.get("run_attempt")) is int and run["run_attempt"] > 0,
            "quality-run-generation")
    return run["id"], run["run_attempt"]


def quality_run_applies(run, pull, workflow):
    """One native PR/base/head selector for readiness and final quality proof."""
    if (run.get("path") != workflow or run.get("head_sha") != pull["head"]["sha"]
            or run.get("event") != "pull_request"):
        return False
    associations = native_pull_locators(run, "quality-run-association-malformed")
    require(len(associations) == len(set(associations)), "quality-run-association-ambiguous")
    expected = (pull["number"], pull["base"]["sha"], pull["head"]["sha"])
    if expected not in associations:
        return False
    require(len(associations) == 1, "quality-run-association-ambiguous")
    return True


def latest_quality_runs(api, repo, pull, config):
    """Resolve the native generation inside the quality authority, not its caller."""
    head = sha(pull["head"]["sha"])
    runs = api.pages(f"repos/{repo}/actions/runs?head_sha={head}&event=pull_request", "workflow_runs")
    require(type(runs) is list and all(type(run) is dict and run.get("head_sha") == head for run in runs),
            "quality-run-subject")
    identifiers = [run.get("id") for run in runs]
    require(all(type(identifier) is int and identifier > 0 for identifier in identifiers)
            and len(set(identifiers)) == len(identifiers), "quality-run-index")
    paths = {item["workflow"] for item in config["quality"]}
    selected = {}
    for run in runs:
        path = run.get("path")
        require(type(path) is str and path, "quality-workflow-unknown")
        if path not in paths:
            continue
        quality_generation(run)
        require(run.get("event") == "pull_request"
                and native_pull_locators(run, "quality-run-association-malformed"),
                "quality-run-association-unknown")
        require(run.get("status") in {"completed", "queued", "in_progress", "waiting", "pending", "requested"}
                and (run["status"] == "completed" and run.get("conclusion") in {
                    "success", "failure", "cancelled", "timed_out", "action_required", "neutral", "skipped",
                    "stale", "startup_failure"}
                     or run["status"] != "completed" and run.get("conclusion") is None), "quality-run-status")
        if quality_run_applies(run, pull, path) and (path not in selected
                or quality_generation(run) > quality_generation(selected[path])):
            selected[path] = run
    return selected


def check_quality(api, repo, pull, config):
    latest = latest_quality_runs(api, repo, pull, config)
    paths = {item["workflow"] for item in config["quality"]}
    require(paths <= latest.keys(), "quality-check-missing-or-ambiguous")
    require(all(run["status"] == "completed" for run in latest.values()), "quality-pending")
    require(all(run["conclusion"] == "success" for run in latest.values()), "quality-not-successful")
    checks = api.pages(f"repos/{repo}/commits/{pull['head']['sha']}/check-runs?filter=latest", "check_runs")
    proof, proved = [], {}
    for required in config["quality"]:
        candidates = []
        for check in checks:
            if check.get("name") != required["job"] or check.get("app", {}).get("id") != 15368:
                continue
            match = re.fullmatch(rf"https://github.com/{re.escape(repo)}/actions/runs/([1-9][0-9]*)/job/([1-9][0-9]*)", check.get("details_url", ""))
            require(match is not None, "quality-job-origin")
            run = api.call(f"repos/{repo}/actions/runs/{match[1]}")
            # Default PR checkout tests the integration represented by this native
            # association. Never accept a B1/H run for B2/H, or a head-only push
            # as proof of an untested PR integration.
            if quality_run_applies(run, pull, required["workflow"]):
                candidates.append((run, check, int(match[2])))
        require(candidates, "quality-check-missing-or-ambiguous")
        # Newer pending/failed evidence cannot be hidden behind an older success.
        run, check, job_id = max(candidates, key=lambda item: (*quality_generation(item[0]), item[1]["id"]))
        minimum = latest.get(required["workflow"])
        require(minimum is None or quality_generation(run) >= quality_generation(minimum), "quality-pending")
        require(run.get("status") == "completed", "quality-pending")
        require(run.get("conclusion") == "success", "quality-not-successful")
        require(check.get("status") == "completed", "quality-pending")
        require(check.get("conclusion") == "success", "quality-not-successful")
        require(any(job["id"] == job_id and job.get("check_run_url", "").endswith(f"/{check['id']}")
                    and job["conclusion"] == "success" for job in native_jobs(api, repo, run)), "quality-native-job")
        proof.append({"check": check["id"], "run": run["id"], "attempt": run["run_attempt"],
                      "base": pull["base"]["sha"], "head": pull["head"]["sha"]})
        path, generation = required["workflow"], quality_generation(run)
        require(path not in proved or proved[path] == generation, "quality-pending")
        proved[path] = generation
    # This same fence also protects finalization when no readiness caller ran,
    # and a generation started while native checks/jobs were being acquired.
    final = latest_quality_runs(api, repo, pull, config)
    require(paths <= final.keys(), "quality-check-missing-or-ambiguous")
    for path, run in final.items():
        require(run["status"] == "completed", "quality-pending")
        require(run["conclusion"] == "success", "quality-not-successful")
        require(proved[path] >= quality_generation(run), "quality-pending")
    return proof


def validate_signal(api, repo, pull):
    from workflow_website_transition import evidence, initial_subject
    if initial_subject(repo, pull.get("base", {}).get("sha"), pull):
        return evidence(api, repo, pull, additional_quality=True)
    path = ".github/workflows/review-events.yml"
    trusted = (Path(__file__).resolve().parents[1] / path).read_bytes()
    require(api.file(repo, path, pull["head"]["sha"]) == trusted, "candidate-review-signal-missing-or-modified")


def native_conversation_guard(api, repo, pull):
    # This live GitHub merge condition handles resolve/unresolve atomically;
    # no comment-event or a cached successful Actions job can substitute for it.
    rules = api.call(f"repos/{repo}/rules/branches/{quote(pull['base']['ref'], safe='')}")
    require(type(rules) is list and all(type(r) is dict for r in rules), "native-rule-shape")
    pulls = [r for r in rules if r.get("type") == "pull_request"]
    require(all(r.get("parameters", {}).get("required_approving_review_count") == 0
                and r.get("parameters", {}).get("require_code_owner_review") is False
                and r.get("parameters", {}).get("require_last_push_approval") is False for r in pulls),
            "native-extra-human-review-policy")
    guards = [r for r in pulls if r.get("type") == "pull_request"
              and (r.get("ruleset_source_type"), r.get("ruleset_source"))
                  in {("Organization", "ltn-it"), ("Repository", repo)}
              and r.get("parameters", {}).get("required_review_thread_resolution") is True
              and r.get("parameters", {}).get("required_approving_review_count") == 0
              and r.get("parameters", {}).get("require_code_owner_review") is False
              and r.get("parameters", {}).get("require_last_push_approval") is False]
    require(guards, "native-one-person-conversation-guard-missing")
    return sorted({r["ruleset_id"] for r in guards})


def strictly_predates_pull(run, pull):
    """Return true only for an exact same-head run proven older than the PR."""
    times = [run.get("created_at"), pull.get("created_at")]
    if (run.get("head_sha") == pull["head"]["sha"]
            and all(type(value) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value)
                    for value in times)):
        try:
            created, opened = (datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ") for value in times)
        except ValueError:
            pass
        else:
            return created < opened
    return False


def associated_delivery(run, pull):
    # A native service run created before this PR existed cannot reserve its
    # review budget, even when branch deletion removed the old run's locator.
    # Only strict native second-resolution UTC timestamps establish exclusion;
    # missing, invalid or equal timestamps retain the existing fail-closed path.
    if run.get("event") == "dynamic" and strictly_predates_pull(run, pull):
        return False
    associations = native_pull_locators(run, "native-copilot-pr-association-malformed")
    require(associations, "native-copilot-pr-association-unavailable")
    matches = [locator for locator in associations if locator[0] == pull["number"]]
    require(len(matches) <= 1, "native-copilot-pr-association-ambiguous")
    if not matches:
        return False
    require(len(associations) == 1, "native-copilot-pr-association-ambiguous")
    return matches[0][1:] == (pull["base"]["sha"], pull["head"]["sha"])


def native_pull_locators(run, reason):
    """Return strict PR locators without allowing malformed rows to disappear."""
    values = run.get("pull_requests")
    require(type(values) is list, reason)
    locators = []
    for value in values:
        require(type(value) is dict and type(value.get("number")) is int
                and value["number"] > 0 and type(value.get("base")) is dict
                and type(value.get("head")) is dict
                and type(value["base"].get("sha")) is str
                and re.fullmatch(r"[0-9a-f]{40}", value["base"]["sha"])
                and type(value["head"].get("sha")) is str
                and re.fullmatch(r"[0-9a-f]{40}", value["head"]["sha"]), reason)
        locators.append((value["number"], value["base"]["sha"], value["head"]["sha"]))
    return locators


def request_native_inventory(rows, pull, run_id):
    """Validate every native row before excluding proven pre-PR empty rows."""
    identifiers = [candidate.get("id") for candidate in rows]
    require(all(type(identifier) is int and identifier > 0 for identifier in identifiers)
            and len(set(identifiers)) == len(identifiers),
            "request-native-inventory-duplicate")
    associations = {candidate["id"]: native_pull_locators(
        candidate, "request-native-association-malformed") for candidate in rows}
    historical = {candidate["id"] for candidate in rows
                  if candidate["id"] != run_id and not associations[candidate["id"]]
                  and strictly_predates_pull(candidate, pull)}
    return ([candidate for candidate in rows if candidate["id"] not in historical],
            {identifier: locators for identifier, locators in associations.items()
             if identifier not in historical})


def copilot_deliveries(api, repo, pull):
    """Read the native Copilot ledger through its actual workflow index.

    GitHub's repository-wide ``actions/runs?head_sha=`` index can omit dynamic
    agent runs even though the workflow-specific ledger contains them. Resolve
    the one active native workflow first, then discard other heads before any
    PR-association decision. Unknown records on the current head fail closed.
    """
    workflows = api.pages(f"repos/{repo}/actions/workflows", "workflows")
    require(all(type(workflow) is dict for workflow in workflows),
            "native-copilot-workflow-inventory")
    matches = [workflow for workflow in workflows
               if workflow.get("path") == COPILOT_WORKFLOW and workflow.get("state") == "active"]
    require(len(matches) == 1, "native-copilot-workflow-missing-or-ambiguous")
    workflow = matches[0]
    identifier = workflow.get("id")
    require(type(identifier) is int and identifier > 0
            and workflow.get("url") == f"https://api.github.com/repos/{repo}/actions/workflows/{identifier}",
            "native-copilot-workflow-identity")
    runs = api.pages(f"repos/{repo}/actions/workflows/{identifier}/runs", "workflow_runs")
    require(all(type(run) is dict for run in runs), "native-copilot-workflow-run-inventory")
    head = sha(pull["head"]["sha"])
    # Validate the workflow ledger's head keys before using them as a filter.
    # A missing or malformed key must not hide an otherwise current delivery
    # and thereby authorize another funded review request.
    identifiers = []
    for run in runs:
        sha(run.get("head_sha"))
        run_identifier = run.get("id")
        require(type(run_identifier) is int and run_identifier > 0,
                "native-copilot-workflow-run-identity")
        identifiers.append(run_identifier)
    require(len(set(identifiers)) == len(identifiers),
            "native-copilot-workflow-run-duplicate")
    candidates = [run for run in runs if run["head_sha"] == head]
    require(all(type(run.get("id")) is int and run["id"] > 0
                and type(run.get("workflow_id")) is int and run["workflow_id"] == identifier
                and run.get("path") == COPILOT_WORKFLOW
                and run.get("event") == "dynamic" for run in candidates),
            "native-copilot-workflow-run-drift")
    return [run for run in candidates if associated_delivery(run, pull)]


# This exact source-owned admission requires independent native source selection.
# Consumer inputs cannot populate or override the protected registry.
GENERATED_LOCK_ADMISSIONS = (
    {
        "version": 1,
        "id": "devtools-v1-52-6-generated-lock",
        "repository": "lightning-it/container-ee-wunder-devtools-ubi9",
        "excluded_file": {
            "path": "container-toolchain/pnpm-lock.yaml",
            "native_reason": "Generated file",
            "coverage": "not-reviewed-by-copilot"
        },
        "canonical_unit": [
            {
                "path": "Dockerfile",
                "mode": "100644",
                "git_blob": "27fbf7c9e0a22ecacc97a1792c70dd76615327df",
                "bytes": 37747,
                "sha256": "41f46959c2a98af691ed4dc46a9fe1097c807bc2c2c4e5a09f07af4757c41114"
            },
            {
                "path": "container-toolchain/package.json",
                "mode": "100644",
                "git_blob": "c210b9119878f35cfedbd95dbf2136d8f78d8239",
                "bytes": 519,
                "sha256": "e86f0e519a0aa548a2b073956bc371c7a7dbf906b12f6e4b6a8568fa15f73744"
            },
            {
                "path": "container-toolchain/pnpm-lock.yaml",
                "mode": "100644",
                "git_blob": "7870f2fbf716238d50480f75cb8018f1389a9043",
                "bytes": 205506,
                "sha256": "8c70669f26e97f8bd4ee10c0c099880f48d4ed7d3be43ad601ebb39b4db0a0b1"
            },
            {
                "path": "container-toolchain/pnpm-workspace.yaml",
                "mode": "100644",
                "git_blob": "292a996cff51555f79bafb7fc47048329bcb0702",
                "bytes": 818,
                "sha256": "90b597d9bf425e3cfc4237c4483ce07313d0d602250229cba90748996df0a963"
            },
            {
                "path": "renovate.json",
                "mode": "100644",
                "git_blob": "7a486b92cfd7ef4dbef3f62c2ac005de7b28919c",
                "bytes": 17029,
                "sha256": "eef4ebbe5dc9b3d1a73114e1935aa50d5066dc6aba7bb6a15d1df37bbff645f4"
            }
        ],
        "admitted_target_tree": "c36a9ead2cb6bdbe887e95fde4d6b60773754f52",
        "producer_provenance": {
            "source_main": "3b917d5281766050731a61bb5d5005da61e25f81",
            "release": "v1.52.6",
            "release_id": 421314767,
            "publisher": {
                "run": 39874917419,
                "attempt": 1,
                "job": 120158544792,
                "conclusion": "success",
                "cleanup": "success",
                "token_revoked_at": "2026-10-22T23:58:14.5432533Z"
            },
            "canonical_manifest_sha256": "761e7d2b2d52af090726c3fe3963381c8f44a6b7be70310434c7d949b370f686"
        }
    },
)
GENERATED_LOCK_REPOSITORY = "lightning-it/container-ee-wunder-devtools-ubi9"
GENERATED_LOCK_PATH = "container-toolchain/pnpm-lock.yaml"
GENERATED_UNIT_PATHS = {"Dockerfile", "renovate.json", "container-toolchain/package.json",
                        "container-toolchain/pnpm-workspace.yaml", GENERATED_LOCK_PATH}
GENERATED_QUALITY = {
    (".github/workflows/semantic-release.yml", "Lint"),
    (".github/workflows/semantic-release.yml", "Semantic Release (dry run)"),
    (".github/workflows/container-ci.yml", "Validate container repository"),
    (".github/workflows/container-trivy.yml", "Trivy"),
}


def generated_lock_descriptor(repo):
    entries = [entry for entry in GENERATED_LOCK_ADMISSIONS if entry.get("repository") == repo]
    require(len(entries) <= 1, "generated-admission-ambiguous")
    if not entries:
        return None
    value = entries[0]
    require(repo == GENERATED_LOCK_REPOSITORY and set(value) == {
        "version", "id", "repository", "excluded_file", "canonical_unit",
        "admitted_target_tree", "producer_provenance"}, "generated-admission-shape")
    require(type(value["version"]) is int and value["version"] == 1
            and type(value["id"]) is str and re.fullmatch(r"[a-z0-9-]{1,80}", value["id"]),
            "generated-admission-shape")
    sha(value["admitted_target_tree"])
    require(value["excluded_file"] == {"path": GENERATED_LOCK_PATH, "native_reason": "Generated file",
            "coverage": "not-reviewed-by-copilot"}, "generated-admission-exclusion")
    unit = value["canonical_unit"]
    require(type(unit) is list and len(unit) == len(GENERATED_UNIT_PATHS)
            and all(type(item) is dict and set(item) == {"path", "mode", "git_blob", "bytes", "sha256"}
                    for item in unit), "generated-admission-unit")
    require({item["path"] for item in unit} == GENERATED_UNIT_PATHS, "generated-admission-unit")
    for item in unit:
        require(item["mode"] == "100644" and type(item["bytes"]) is int
                and 0 < item["bytes"] <= 2 * 1024 * 1024
                and type(item["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", item["sha256"]),
                "generated-admission-unit")
        sha(item["git_blob"])
    provenance = value["producer_provenance"]
    require(type(provenance) is dict and set(provenance) == {
        "source_main", "release", "release_id", "publisher", "canonical_manifest_sha256"},
        "generated-admission-provenance")
    sha(provenance["source_main"])
    require(type(provenance["release"]) is str and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", provenance["release"])
            and type(provenance["release_id"]) is int and provenance["release_id"] > 0
            and provenance["canonical_manifest_sha256"] == digest(unit), "generated-admission-provenance")
    producer = provenance["publisher"]
    require(type(producer) is dict and set(producer) == {
        "run", "attempt", "job", "conclusion", "cleanup", "token_revoked_at"}
        and all(type(producer[key]) is int and producer[key] > 0 for key in ("run", "attempt", "job"))
        and producer["conclusion"] == producer["cleanup"] == "success"
        and type(producer["token_revoked_at"]) is str
        and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z", producer["token_revoked_at"]),
        "generated-admission-provenance")
    return value


def generated_lock_coverage(api, repo, pull, descriptor, unreviewed):
    require(descriptor is not None and unreviewed == [{"path": GENERATED_LOCK_PATH,
            "reason": "Generated file", "reviewed_by_copilot": False}], "generated-exclusion-not-admitted")
    files = api.pages(f"repos/{repo}/pulls/{pull['number']}/files")
    require(type(pull.get("changed_files")) is int and len(files) == pull["changed_files"]
            and len({entry.get("filename") for entry in files}) == len(files), "generated-native-files")
    excluded = [entry for entry in files if entry.get("filename") == GENERATED_LOCK_PATH]
    require(len(excluded) == 1 and excluded[0].get("status") in {"added", "modified"}
            and not excluded[0].get("previous_filename"), "generated-native-files")
    head = sha(pull["head"]["sha"])
    commit = api.call(f"repos/{repo}/git/commits/{head}")
    require(commit.get("sha") == head and type(commit.get("tree")) is dict, "generated-native-commit")
    tree_sha = sha(commit["tree"].get("sha"))
    require(tree_sha != head and tree_sha == descriptor["admitted_target_tree"], "generated-native-tree")
    tree = api.call(f"repos/{repo}/git/trees/{tree_sha}?recursive=1")
    require(tree.get("sha") == tree_sha and tree.get("truncated") is False
            and type(tree.get("tree")) is list, "generated-native-tree")
    for item in descriptor["canonical_unit"]:
        entries = [entry for entry in tree["tree"] if entry.get("path") == item["path"]]
        require(len(entries) == 1 and entries[0].get("type") == "blob"
                and entries[0].get("mode") == item["mode"]
                and entries[0].get("sha") == item["git_blob"]
                and entries[0].get("size") == item["bytes"], "generated-native-unit")
        data = api.file(repo, item["path"], head)
        require(type(data) is bytes and len(data) == item["bytes"]
                and hashlib.sha256(data).hexdigest() == item["sha256"], "generated-native-unit")
    return {"version": 1, "descriptor_id": descriptor["id"], "descriptor_sha256": digest(descriptor),
            "target_tree": tree_sha, "unreviewed": unreviewed,
            "canonical_unit_manifest_sha256": digest(descriptor["canonical_unit"])}


# Inactive local draft. A successful reproduction is not owner acceptance or
# native activation. Never populate this registry from consumer JSON or a label.
SOURCE_GENERATED_LOCK_ADMISSIONS = (
{'version': 1,
 'id': 'source-2658-generated-lock',
 'subject': {'base': 'b500e5ded3c4117b53516d97e385e4e8147b2ebc',
             'head': '965a9d188af3212fa556644ac2fb54fe15a3a3ff',
             'path': 'container/overrides/container-ee-wunder-devtools-ubi9/container-toolchain/pnpm-lock.yaml',
             'pr': 2658,
             'repository': 'lightning-it/shared-assets-lit',
             'tree': 'ae6b8b7c79cc26a23f4c05c5c2a4063895d3891e'},
 'unit': [{'path': 'container/overrides/container-ee-wunder-devtools-ubi9/container-toolchain/package.json',
           'mode': '100644',
           'git_blob': '416e941045ef461a902c20135de8844efd90ea2d',
           'bytes': 519,
           'sha256': '3d9c77719e23d8f76611009148c767a19b09debdb45fc4bfd43c36acde426ed8'},
          {'path': 'container/overrides/container-ee-wunder-devtools-ubi9/container-toolchain/pnpm-workspace.yaml',
           'mode': '100644',
           'git_blob': 'bf1bad02bf29fe25831d92672dd2c4cc39479960',
           'bytes': 798,
           'sha256': 'e0b5e7ddf01889b29f44b724d960e4c4995855b29c4f018574a238ad819a02e3'},
          {'path': 'container/overrides/container-ee-wunder-devtools-ubi9/container-toolchain/pnpm-lock.yaml',
           'mode': '100644',
           'git_blob': 'a347fcd4fe10e9a9debaefeac852fa56e2e2b033',
           'bytes': 205506,
           'sha256': '3a665ed8f2b2780823664a4cac84d8c236b5e147cc21970ae667124cd1fa0ecf'},
          {'path': 'container/overrides/container-ee-wunder-devtools-ubi9/Dockerfile',
           'mode': '100644',
           'git_blob': 'fd72d1a0346d68cea7702c39a2192d58c3c649c6',
           'bytes': 37193,
           'sha256': '0a4554e3d7f1465224a9070db82a9b0c2fd3a5b1d35139827dd511fbfeaaee21'},
          {'path': 'container/overrides/container-ee-wunder-devtools-ubi9/renovate.json',
           'mode': '100644',
           'git_blob': '9cb9d3dd6285099169921048eddebddf7650a663',
           'bytes': 16774,
           'sha256': '0500d74e92608a29e460a42a4f82ec1507d7f5840edc10d314166c167fda47b1'}],
 'review': {'id': 5606349606,
            'service_run': 39677277582,
            'body_sha256': '4fddbee83d801df5000924042edec0f4322d4e727b1a1b124c5ea1985f016229'},
 'qualification': {'baseline_lock_sha256': '62ae5fc96a9740cb1f68eb1108e84a393a1652b58db16a3e7919d3ba14401848',
                   'checks': {'baseline_regeneration_bytes_equal': True,
                              'input_hashes_unchanged': True,
                              'no_candidate_checkout_or_socket': True,
                              'no_credentials_or_lifecycle_execution': True,
                              'owned_cleanup_complete': True,
                              'registry_metadata_integrity_equal': True,
                              'registry_tarballs_integrity_equal': True,
                              'workspace_security_policy_preserved': True},
                   'container_invocations': 1,
                   'exit_code': 0,
                   'generation_invocations': 1,
                   'output_lock_sha256': '3a665ed8f2b2780823664a4cac84d8c236b5e147cc21970ae667124cd1fa0ecf',
                   'proof_plan_sha256': '72e555fc811c2c242e01b9bd68a8f7fa7fb23b42a3d71ed1c30df7373849fc30',
                   'raw_log_sha256': '21c6ed822100c78609c3895525e63bb50dbeefa9059c52e8baaac9768ff24a9b',
                   'raw_receipt_sha256': '7d0f3f45b39ba8f1dcd77428309780e9c08acc831819ecc65e474e671ca18172',
                   'registry_integrities': {'argparse@3.0.3': 'sha512-Sn98ftV3KfsO8xfLPHG6oT8y+b0yvbrLgZjgPDXsharNY15tTAjqIsIju4S32nl6/iEUNNE4v+yL2Zhm8ooP3w==',
                                            'markdown-it@14.3.3': 'sha512-L//tDAkjTjJCU6pBUSBTgs3Kg4InVaZuUZog/b6V12UKhcDQ7S78877ibbCanRExwPuYP1CZD7Gd2dxSy1GXRg==',
                                            'markdown-it@15.0.3': 'sha512-+Az7Ojz3iRGu8KYMvJ6xVhvrxP3eE+vEtJX75Ow88XBpcQNV/0lGX5ZynIIBftREo4DC2jsveAMDaeltmm8QvQ=='},
                   'subject': {'base': 'b500e5ded3c4117b53516d97e385e4e8147b2ebc',
                               'head': '965a9d188af3212fa556644ac2fb54fe15a3a3ff',
                               'path': 'container/overrides/container-ee-wunder-devtools-ubi9/container-toolchain/pnpm-lock.yaml',
                               'pr': 2658,
                               'repository': 'lightning-it/shared-assets-lit',
                               'tree': 'ae6b8b7c79cc26a23f4c05c5c2a4063895d3891e'},
                   'toolchain': {'image': 'quay.io/l-it/ee-wunder-devtools-ubi9:v1.18.0@sha256:3174f45c1f8c769d9309612382758b8599cedf892e81b796d7e5b2d8cf24d4db',
                                 'lockfile_format': '9.0',
                                 'node': '24.19.0',
                                 'pnpm': '11.23.0'},
                   'unit_manifest_sha256': 'c350520f5a6d5c3b37c3e58d6d8f9ad2f9820a056f87dec2d7787cb5f74eccdb',
                   'version': 1},
 'owner_acceptance': {'scope': 'source-2658-generated-lock-only',
                      'receipt_sha256': 'c9bb5b0d12b29b09c3665b086b76f0c89791ce20af2998f463a8d674d299fea2',
                      'decision_reference': 'chat:01a16039-c39f-77f0-9331-67822ff31eb3/01a1607a-a0da-7760-978a-b49759ef467a'}}
,)
SOURCE_GENERATED_SUBJECT = {'pr': 2658,
 'head': '965a9d188af3212fa556644ac2fb54fe15a3a3ff',
 'base': 'b500e5ded3c4117b53516d97e385e4e8147b2ebc',
 'tree': 'ae6b8b7c79cc26a23f4c05c5c2a4063895d3891e',
 'repository': 'lightning-it/shared-assets-lit',
 'path': 'container/overrides/container-ee-wunder-devtools-ubi9/container-toolchain/pnpm-lock.yaml'}
SOURCE_GENERATED_UNIT = [{'path': 'container/overrides/container-ee-wunder-devtools-ubi9/container-toolchain/package.json',
  'mode': '100644',
  'git_blob': '416e941045ef461a902c20135de8844efd90ea2d',
  'bytes': 519,
  'sha256': '3d9c77719e23d8f76611009148c767a19b09debdb45fc4bfd43c36acde426ed8'},
 {'path': 'container/overrides/container-ee-wunder-devtools-ubi9/container-toolchain/pnpm-workspace.yaml',
  'mode': '100644',
  'git_blob': 'bf1bad02bf29fe25831d92672dd2c4cc39479960',
  'bytes': 798,
  'sha256': 'e0b5e7ddf01889b29f44b724d960e4c4995855b29c4f018574a238ad819a02e3'},
 {'path': 'container/overrides/container-ee-wunder-devtools-ubi9/container-toolchain/pnpm-lock.yaml',
  'mode': '100644',
  'git_blob': 'a347fcd4fe10e9a9debaefeac852fa56e2e2b033',
  'bytes': 205506,
  'sha256': '3a665ed8f2b2780823664a4cac84d8c236b5e147cc21970ae667124cd1fa0ecf'},
 {'path': 'container/overrides/container-ee-wunder-devtools-ubi9/Dockerfile',
  'mode': '100644',
  'git_blob': 'fd72d1a0346d68cea7702c39a2192d58c3c649c6',
  'bytes': 37193,
  'sha256': '0a4554e3d7f1465224a9070db82a9b0c2fd3a5b1d35139827dd511fbfeaaee21'},
 {'path': 'container/overrides/container-ee-wunder-devtools-ubi9/renovate.json',
  'mode': '100644',
  'git_blob': '9cb9d3dd6285099169921048eddebddf7650a663',
  'bytes': 16774,
  'sha256': '0500d74e92608a29e460a42a4f82ec1507d7f5840edc10d314166c167fda47b1'}]
SOURCE_GENERATED_CHANGED_PATHS = ['container/overrides/container-ee-wunder-devtools-ubi9/Dockerfile',
 'container/overrides/container-ee-wunder-devtools-ubi9/container-toolchain/pnpm-lock.yaml',
 'container/overrides/container-ee-wunder-devtools-ubi9/container-toolchain/pnpm-workspace.yaml',
 'container/overrides/container-ee-wunder-devtools-ubi9/renovate.json',
 'container/overrides/container-ee-wunder-devtools-ubi9/requirements.lock',
 'container/overrides/container-ee-wunder-devtools-ubi9/requirements.txt',
 'tests/test_container_devtools_policy.py']
SOURCE_GENERATED_REGISTRY_INTEGRITIES = {'markdown-it@14.3.3': 'sha512-L//tDAkjTjJCU6pBUSBTgs3Kg4InVaZuUZog/b6V12UKhcDQ7S78877ibbCanRExwPuYP1CZD7Gd2dxSy1GXRg==',
 'markdown-it@15.0.3': 'sha512-+Az7Ojz3iRGu8KYMvJ6xVhvrxP3eE+vEtJX75Ow88XBpcQNV/0lGX5ZynIIBftREo4DC2jsveAMDaeltmm8QvQ==',
 'argparse@3.0.3': 'sha512-Sn98ftV3KfsO8xfLPHG6oT8y+b0yvbrLgZjgPDXsharNY15tTAjqIsIju4S32nl6/iEUNNE4v+yL2Zhm8ooP3w=='}
SOURCE_GENERATED_REVIEW = {
    "id": 5606349606, "service_run": 39677277582,
    "body_sha256": "4fddbee83d801df5000924042edec0f4322d4e727b1a1b124c5ea1985f016229",
}
SOURCE_GENERATED_PLAN = "72e555fc811c2c242e01b9bd68a8f7fa7fb23b42a3d71ed1c30df7373849fc30"
SOURCE_GENERATED_TOOLCHAIN = {
    "image": "quay.io/l-it/ee-wunder-devtools-ubi9:v1.18.0@sha256:3174f45c1f8c769d9309612382758b8599cedf892e81b796d7e5b2d8cf24d4db",
    "node": "24.19.0", "pnpm": "11.23.0", "lockfile_format": "9.0",
}
SOURCE_GENERATED_CHECKS = {
    "baseline_regeneration_bytes_equal", "registry_metadata_integrity_equal",
    "registry_tarballs_integrity_equal", "workspace_security_policy_preserved",
    "input_hashes_unchanged", "owned_cleanup_complete",
    "no_candidate_checkout_or_socket", "no_credentials_or_lifecycle_execution",
}


def source_generated_qualification(receipt):
    """Validate the protected owner's projection, not candidate self-attestation.

    Raw receipts/logs remain with their authorized reader. Registration requires
    independent inspection and owner acceptance of this exact projection digest.
    """
    require(type(receipt) is dict and set(receipt) == {
        "version", "proof_plan_sha256", "subject", "unit_manifest_sha256", "toolchain",
        "baseline_lock_sha256", "registry_integrities", "checks", "exit_code",
        "generation_invocations", "container_invocations", "output_lock_sha256",
        "raw_receipt_sha256", "raw_log_sha256"}, "source-generated-receipt-shape")
    require(type(receipt["version"]) is int and receipt["version"] == 1
            and receipt["proof_plan_sha256"] == SOURCE_GENERATED_PLAN
            and receipt["subject"] == SOURCE_GENERATED_SUBJECT
            and receipt["unit_manifest_sha256"] == digest(SOURCE_GENERATED_UNIT)
            and receipt["toolchain"] == SOURCE_GENERATED_TOOLCHAIN
            and receipt["baseline_lock_sha256"] == "62ae5fc96a9740cb1f68eb1108e84a393a1652b58db16a3e7919d3ba14401848"
            and receipt["registry_integrities"] == SOURCE_GENERATED_REGISTRY_INTEGRITIES,
            "source-generated-receipt-binding")
    require(type(receipt["checks"]) is dict and set(receipt["checks"]) == SOURCE_GENERATED_CHECKS
            and all(value is True for value in receipt["checks"].values())
            and all(type(receipt[key]) is int and receipt[key] == expected for key, expected in (
                ("exit_code", 0), ("generation_invocations", 1), ("container_invocations", 1)))
            and receipt["output_lock_sha256"] == next(item["sha256"] for item in SOURCE_GENERATED_UNIT
                if item["path"] == SOURCE_GENERATED_SUBJECT["path"]), "source-generated-proof-not-successful")
    require(all(type(receipt[key]) is str and re.fullmatch(r"[0-9a-f]{64}", receipt[key])
                for key in ("raw_receipt_sha256", "raw_log_sha256"))
            and len(canonical(receipt)) <= MAX_OPERATION_BYTES, "source-generated-receipt-artifacts")
    return digest(receipt)


def source_generated_subject(repo, pull):
    subject = SOURCE_GENERATED_SUBJECT
    require(repo == subject["repository"] and type(pull.get("number")) is int
            and pull["number"] == subject["pr"] and pull.get("state") == "open"
            and pull.get("draft") is False and pull["base"].get("ref") == "develop"
            and pull["base"].get("sha") == subject["base"]
            and pull["head"].get("sha") == subject["head"]
            and pull["head"].get("ref") == "fix/devtools-security-truststores"
            and all(pull[side].get("repo", {}).get("full_name") == repo
                    and pull[side]["repo"].get("id") == 1120841013 for side in ("base", "head"))
            and identity(pull["user"]) == ("litroc", 76040632, "User"), "source-generated-subject")


def source_generated_descriptor(repo, pull):
    if repo != SOURCE_GENERATED_SUBJECT["repository"] or pull.get("number") != SOURCE_GENERATED_SUBJECT["pr"]:
        return None
    entries = SOURCE_GENERATED_LOCK_ADMISSIONS
    require(type(entries) is tuple and len(entries) <= 1, "source-generated-admission-ambiguous")
    if not entries:
        return None
    value = entries[0]
    require(type(value) is dict and set(value) == {
        "version", "id", "subject", "unit", "review", "qualification", "owner_acceptance"}
        and type(value["version"]) is int and value["version"] == 1
        and value["id"] == "source-2658-generated-lock"
        and value["subject"] == SOURCE_GENERATED_SUBJECT and value["unit"] == SOURCE_GENERATED_UNIT
        and value["review"] == SOURCE_GENERATED_REVIEW, "source-generated-admission-shape")
    source_generated_subject(repo, pull)
    receipt_sha = source_generated_qualification(value["qualification"])
    approval = value["owner_acceptance"]
    require(type(approval) is dict and set(approval) == {"scope", "receipt_sha256", "decision_reference"}
            and approval["scope"] == "source-2658-generated-lock-only"
            and approval["receipt_sha256"] == receipt_sha
            and type(approval["decision_reference"]) is str
            and re.fullmatch(r"chat:[0-9a-f-]{36}/[0-9a-f-]{36}", approval["decision_reference"]),
            "source-generated-owner-acceptance")
    return value


def source_generated_coverage(api, repo, pull, descriptor, review, producer, unreviewed):
    subject = SOURCE_GENERATED_SUBJECT
    require(unreviewed == [{"path": subject["path"], "reason": "Generated file",
                            "reviewed_by_copilot": False}], "source-generated-exclusion")
    require(review["id"] == SOURCE_GENERATED_REVIEW["id"]
            and producer["id"] == SOURCE_GENERATED_REVIEW["service_run"]
            and hashlib.sha256(review["body"].encode()).hexdigest() == SOURCE_GENERATED_REVIEW["body_sha256"],
            "source-generated-review-binding")
    files = api.pages(f"repos/{repo}/pulls/{pull['number']}/files")
    require(type(files) is list and type(pull.get("changed_files")) is int
            and len(files) == pull["changed_files"] == len(SOURCE_GENERATED_CHANGED_PATHS)
            and sorted(entry.get("filename", "") for entry in files) == SOURCE_GENERATED_CHANGED_PATHS
            and all(entry.get("status") == "modified" and not entry.get("previous_filename") for entry in files),
            "source-generated-native-files")
    commit = api.call(f"repos/{repo}/git/commits/{subject['head']}")
    require(commit.get("sha") == subject["head"] and commit.get("tree", {}).get("sha") == subject["tree"],
            "source-generated-native-tree")
    tree = api.call(f"repos/{repo}/git/trees/{subject['tree']}?recursive=1")
    require(tree.get("sha") == subject["tree"] and tree.get("truncated") is False
            and type(tree.get("tree")) is list, "source-generated-native-tree")
    for item in descriptor["unit"]:
        matches = [entry for entry in tree["tree"] if entry.get("path") == item["path"]]
        require(len(matches) == 1 and matches[0].get("type") == "blob"
                and matches[0].get("mode") == item["mode"] == "100644"
                and matches[0].get("sha") == item["git_blob"]
                and matches[0].get("size") == item["bytes"], "source-generated-native-unit")
        data = api.file(repo, item["path"], subject["head"])
        require(type(data) is bytes and len(data) == item["bytes"]
                and hashlib.sha256(data).hexdigest() == item["sha256"], "source-generated-native-unit")
    return {"version": 1, "descriptor_id": descriptor["id"], "subject": subject.copy(),
            "descriptor_sha256": digest(descriptor), "unreviewed": unreviewed,
            "qualification_sha256": digest(descriptor["qualification"]),
            "owner_acceptance_sha256": digest(descriptor["owner_acceptance"])}


def complete_generated_lock_quality(evidence, config, quality, pull):
    source_coverage = evidence.get("source_generated_artifact_coverage")
    if source_coverage is not None:
        source_generated_subject(SOURCE_GENERATED_SUBJECT["repository"], pull)
        require(source_coverage.get("subject") == SOURCE_GENERATED_SUBJECT
                and (".github/workflows/repository-quality.yml", "repository / quality")
                    in {(item["workflow"], item["job"]) for item in config["quality"]}
                and len(quality) == len(config["quality"]) > 0
                and all(item.get("base") == pull["base"]["sha"]
                        and item.get("head") == pull["head"]["sha"] for item in quality),
                "source-generated-current-quality-required")
        source_coverage["quality"] = quality
    coverage = evidence.get("generated_artifact_coverage")
    if coverage is None:
        return
    require(GENERATED_QUALITY <= {(item["workflow"], item["job"]) for item in config["quality"]}
            and len(quality) == len(config["quality"])
            and all(item.get("base") == pull["base"]["sha"] and item.get("head") == pull["head"]["sha"]
                    for item in quality), "generated-current-quality-required")
    # These records come only from successful check_quality, never candidate JSON.
    coverage["quality"] = quality


def copilot_review(api, repo, pull):
    import copilot_native_content as content
    source_descriptor = source_generated_descriptor(repo, pull)
    reviews = api.pages(f"repos/{repo}/pulls/{pull['number']}/reviews")
    current = [r for r in reviews if r.get("commit_id") == pull["head"]["sha"]
               and r.get("user", {}).get("id") == 175728472
               and r.get("user", {}).get("type") == "Bot"
               and r.get("user", {}).get("login") in {COPILOT, COPILOT.removesuffix("[bot]"), "Copilot"}]
    if not current:
        return None
    require(not any(r.get("state") == "DISMISSED" for r in current), "copilot-review-not-accepted")
    deliveries = copilot_deliveries(api, repo, pull)
    eligible = []
    for review in current:
        # Native publication is asynchronous: observed run 38705673721 ended
        # four seconds BEFORE review 5530268361 was submitted. The native App,
        # current commit, unique successful same-PR service run and complete
        # frame provide authority; run.updated_at is not a publication deadline.
        producers = [r for r in deliveries if r.get("status") == "completed" and r.get("conclusion") == "success"
                     and r.get("event") == "dynamic" and r.get("head_sha") == pull["head"]["sha"]
                     and r.get("run_started_at", "~") <= review.get("submitted_at", "")]
        if len(producers) == 1:
            eligible.append((review, producers[0]))
    if not eligible:
        return None
    require(len(eligible) == 1, "copilot-review-ambiguous")
    review, producer = eligible[0]
    require(review["state"] in {"COMMENTED", "APPROVED"}, "copilot-review-not-accepted")
    # Preserve the admitted native frame protocol, including rendered-body and
    # body-only finding checks. A native v2 frame does not assert a file count.
    # Never fabricate that metric or accept an unknown/partial text response.
    filtered = [r for r in reviews if r["commit_id"] != pull["head"]["sha"] or r["id"] == review["id"]]
    descriptor = generated_lock_descriptor(repo)
    if source_descriptor:
        require(review["id"] == SOURCE_GENERATED_REVIEW["id"]
                and producer["id"] == SOURCE_GENERATED_REVIEW["service_run"]
                and hashlib.sha256(review["body"].encode()).hexdigest() == SOURCE_GENERATED_REVIEW["body_sha256"],
                "source-generated-review-binding")
    admitted = (frozenset({SOURCE_GENERATED_SUBJECT["path"]}) if source_descriptor else
                frozenset({GENERATED_LOCK_PATH}) if descriptor else frozenset())
    try:
        content.validate_reported_file_coverage(review.get("body") or "", pull.get("changed_files"))
        frame = content.bind_copilot_review_findings([filtered], repository=repo,
                    pull_number=pull["number"], head_sha=pull["head"]["sha"],
                    admitted_unreviewed_paths=admitted)
    except content.EvidenceError as error:
        raise ControlError("copilot-native-frame-not-accepted") from error
    comments = api.pages(f"repos/{repo}/pulls/{pull['number']}/reviews/{review['id']}/comments")
    targets = frame["finding_comment_ids"]
    if targets is None:
        require(len(comments) == frame["historical_findings_count"], "copilot-native-finding-coverage")
        targets = [c["id"] for c in comments]
    needed = set(targets) | {c["id"] for c in comments}
    all_comments = api.pages(f"repos/{repo}/pulls/{pull['number']}/comments") if needed else []
    native_reviews = {r["id"]: r for r in filtered if r.get("node_id") in frame["native_reviews"]}
    linked = {c["id"]: c for c in all_comments}
    require(len(linked) == len(all_comments), "copilot-native-comment-duplicate")
    for identifier in needed:
        require(identifier in linked, "copilot-native-finding-coverage")
        comment = linked[identifier]
        owner = native_reviews.get(comment["pull_request_review_id"])
        require(owner is not None and owner["submitted_at"] <= review["submitted_at"]
                and comment.get("user", {}).get("id") == 175728472
                and comment.get("user", {}).get("type") == "Bot"
                and not comment.get("in_reply_to_id")
                and comment.get("original_commit_id") == owner.get("commit_id")
                and type(comment.get("body")) is str and bool(comment["body"].strip()), "copilot-native-finding-origin")
        require(not any(marker in content.normalized_review_text(comment.get("body") or "")
                        for marker in content.COPILOT_REVIEW_FAILURE_MARKERS), "copilot-provider-failure")
    result = {"id": review["id"], "head": review["commit_id"], "state": review["state"],
            "service_run": producer["id"], "frame": {k: v for k, v in frame.items() if k != "native_reviews"},
            "finding_comment_ids": sorted(needed)}
    if frame.get("unreviewed_files"):
        if source_descriptor:
            result["source_generated_artifact_coverage"] = source_generated_coverage(
                api, repo, pull, source_descriptor, review, producer, frame["unreviewed_files"])
        else:
            result["generated_artifact_coverage"] = generated_lock_coverage(
                api, repo, pull, descriptor, frame["unreviewed_files"])
    return result


def current_copilot_review(api, repo, pull):
    from workflow_website_transition import retained_review
    return retained_review(repo, pull, copilot_review(api, repo, pull))


def copilot_request_owner(api, repo, pull):
    # The first config-adoption base still executes the old protected request
    # job for litroc. Common must wait for that one writer's genuine delivery.
    # That old job cannot fund litdeg; Common remains its sole request writer.
    from workflow_website_transition import OWNER, adoption_subject
    if identity(pull.get("user", {})) == OWNER and adoption_subject(
            api, repo, pull.get("base", {}).get("sha"), pull):
        return "legacy"
    return "common"


def copilot_review_evidence(api, repo, pull, config):
    from workflow_website_transition import (
        adoption_subject,
        attach_evidence,
        initial_subject,
        wait_quality,
    )
    transition = initial_subject(repo, pull.get("base", {}).get("sha"), pull) or adoption_subject(
        api, repo, pull.get("base", {}).get("sha"), pull)
    expected = binding(pull)
    deadline = time.monotonic() + 2400 if transition else None
    review = current_copilot_review(api, repo, pull)
    for _ in range(160 if transition else 80):
        if transition:
            require(time.monotonic() < deadline, "website-readiness-deadline")
        live_pull(api, repo, pull["number"], expected)
        review = current_copilot_review(api, repo, pull)
        if review:
            break
        if transition:
            deliveries = copilot_deliveries(api, repo, pull)
            require(not any(run.get("status") == "completed" and run.get("conclusion") != "success"
                            for run in deliveries), "native-copilot-delivery-failed-no-automatic-retry")
        time.sleep(15 if not transition else min(15, max(0, deadline - time.monotonic())))
    require(review is not None, "current-copilot-review-missing")
    if transition:
        remaining = deadline - time.monotonic()
        require(remaining > 0, "website-readiness-deadline")
        wait_quality(api, repo, pull, config, seconds=remaining)
        review = current_copilot_review(api, repo, pull)
        require(review is not None, "current-copilot-review-missing")
    return attach_evidence(api, repo, pull, review)


def copilot_delivery_pending(api, repo, pull):
    requested = api.call(f"repos/{repo}/pulls/{pull['number']}/requested_reviewers")
    if any(user.get("id") == 175728472 for user in requested["users"]):
        return True
    deliveries = copilot_deliveries(api, repo, pull)
    require(not any(run.get("status") == "completed" and run.get("conclusion") != "success" for run in deliveries),
            "native-copilot-delivery-failed-no-automatic-retry")
    return bool(deliveries)


FUNDING_STEPS = {"Request current Copilot review", "Reserve protected Codex request"}


def request_slot_started(api, repo, run, *, attempt=None):
    version = run["run_attempt"] if attempt is None else attempt
    jobs = api.pages(f"repos/{repo}/actions/runs/{run['id']}/attempts/{version}/jobs", "jobs")
    review = [job for job in jobs if job["name"] == "Protected current revision"]
    # A verifier-only attempt does not create a new provider reservation.
    if not review:
        return None
    require(len(review) == 1 and review[0].get("run_id") == run["id"], "request-job-provenance")
    if review[0].get("status") == "completed" and review[0].get("conclusion") == "skipped" \
            and all(s.get("conclusion") == "skipped" for s in review[0].get("steps", [])):
        return False
    steps = [step for step in review[0].get("steps", []) if step["name"] in FUNDING_STEPS]
    require(steps and len({s["name"] for s in steps}) == len(steps), "request-boundary-history-unavailable")
    return any(step.get("conclusion") != "skipped" and step.get("status") != "queued" for step in steps)


def slot_consumed_before(api, repo, run, attempt):
    for previous in range(1, attempt):
        require(request_slot_started(api, repo, run, attempt=previous) is not True, "funded-effect-rerun-forbidden")


def current_native_owner(api, repo, pull, run):
    """Wait only for GitHub's exact current-run PR locator to settle.

    The pull-request event, live pull and immutable operation already bind the
    subject. This additional provider association is still required before a
    funded effect. GitHub can publish the native run before its ``pull_requests``
    locator, so retry only an empty locator on the same run/attempt/head. A
    contradictory locator, terminal run or any other drift remains terminal.
    """
    identity_fields = ("id", "head_sha", "run_attempt", "workflow_id", "workflow_url", "path", "event")
    for attempt in range(1, 13):
        current = api.call(f"repos/{repo}/actions/runs/{run['id']}")
        require(all(current.get(field) == run.get(field) for field in identity_fields)
                and native_required(current, repo)
                and current.get("head_sha") == pull["head"]["sha"]
                and current.get("status") in {"queued", "in_progress"},
                "request-current-native-generation-drift")
        associations = native_pull_locators(current, "request-native-association-malformed")
        target = (pull["number"], pull["base"]["sha"], pull["head"]["sha"])
        matches = [owner for owner in associations if owner == target]
        require(len(matches) <= 1, "request-native-association-ambiguous")
        if matches:
            require(len(associations) == 1, "request-native-association-contradictory")
            return current
        require(not associations, "request-native-association-contradictory")
        if attempt < 12:
            time.sleep(5)
    raise ControlError("request-native-association-missing")


def supplementary_inventory(rows, head):
    require(type(rows) is list and all(type(row) is dict and type(row.get("id")) is int
            and row["id"] > 0 and (head is None or row.get("head_sha") == head) for row in rows),
            "supplementary-native-inventory-malformed")
    require(len({row["id"] for row in rows}) == len(rows), "supplementary-native-inventory-duplicate-or-drift")
    return rows


def supplementary_durable_legacy(api, repo, head):
    """Custom checks can disappear. The native Legacy workflow ledger cannot
    be indexed by run.head_sha: dispatch generations put the BASE there.
    """
    rows = supplementary_inventory(api.pages(
        f"repos/{repo}/actions/workflows/332570404/runs", "workflow_runs"), None)
    for row in rows:
        title = re.fullmatch(r"(Exact-Revision Codex|Base-controlled exact-head) PR #([1-9][0-9]*) "
                             r"([0-9a-f]{40})\.\.([0-9a-f]{40})", row.get("display_title") or "")
        require(title is not None and row.get("workflow_id") == 332570404
                and row.get("path") == ".github/workflows/release-bot-exact-head-review.yml"
                and row.get("repository", {}).get("id") == 1103407173,
                "supplementary-durable-legacy-inventory-unknown")
        dispatch = title[1] == "Exact-Revision Codex"
        require(row.get("event") == ("workflow_dispatch" if dispatch else "pull_request_target")
                and row.get("head_sha") == (title[3] if dispatch else title[4]),
                "supplementary-durable-legacy-profile-unknown")
        if title[4] != head:
            continue
        native = api.call(f"repos/{repo}/actions/runs/{row['id']}")
        fields = ("id", "workflow_id", "path", "event", "head_sha", "display_title", "run_attempt", "status")
        require(all(native.get(key) == row.get(key) for key in fields)
                and native.get("repository", {}).get("id") == 1103407173
                and native.get("status") == "completed" and type(native.get("run_attempt")) is int
                and 1 <= native["run_attempt"] <= 32
                and (not dispatch or identity(native.get("actor", {})) == RELEASE
                     and identity(native.get("triggering_actor", {})) == RELEASE
                     and native.get("head_branch") in {"main", "develop"}),
                "supplementary-durable-legacy-generation-unknown")
        for attempt in range(1, native["run_attempt"] + 1):
            jobs = supplementary_inventory(api.pages(
                f"repos/{repo}/actions/runs/{row['id']}/attempts/{attempt}/jobs", "jobs"), native["head_sha"])
            model = [job for job in jobs if job.get("name") == (
                "Current revision review" if dispatch else "Base-controlled exact-head Codex review")]
            require(len(model) == 1 and all(job.get("run_id") == row["id"]
                    and job.get("run_attempt") == attempt and job.get("status") == "completed" for job in jobs),
                    "supplementary-durable-legacy-jobs-unknown")
            steps = model[0].get("steps")
            require(type(steps) is list, "supplementary-durable-legacy-steps-unknown")
            if model[0].get("conclusion") == "skipped" and all(step.get("conclusion") == "skipped" for step in steps):
                continue
            names = {"Reserve one immutable review input or reuse its protected PASS",
                     "Run protected history-free Exact-Revision Codex review"}
            funding = [step for step in steps if step.get("name") in names]
            require(dispatch and len(funding) == 2 and {step.get("name") for step in funding} == names
                    and all(step.get("conclusion") == "skipped" or step.get("status") == "queued" for step in funding),
                    "supplementary-durable-candidate-consumed-or-unknown")
        require(api.call(f"repos/{repo}/actions/runs/{row['id']}") == native,
                "supplementary-durable-legacy-generation-drift")


def supplementary_no_effect(api, repo, owner, attempt, job, source):
    """Authenticate an actual no-effect producer, never infer it from failure."""
    require(source is not None, "supplementary-no-effect-source-required")
    from workflow_supplementary_deferral import verify
    return verify(api, repo, owner, attempt, job, sha(source))


def supplementary_unfunded_common(api, repo, owner, head, *, before_attempt=None, source=None, recovery=None):
    require(owner.get("head_sha") == head and type(owner.get("run_attempt")) is int
            and 1 <= owner["run_attempt"] <= 32
            and (owner.get("status") == "completed" if before_attempt is None else
                 owner.get("status") == "in_progress" and before_attempt == owner["run_attempt"]),
            "supplementary-native-history-unknown")
    original = False
    approved_original = False
    stop = owner["run_attempt"] + 1 if before_attempt is None else before_attempt
    for attempt in range(1, stop):
        jobs = supplementary_inventory(api.pages(
            f"repos/{repo}/actions/runs/{owner['id']}/attempts/{attempt}/jobs", "jobs"), head)
        protected = [job for job in jobs if job.get("name") == "Protected current revision"]
        final = [job for job in jobs if job.get("name") == "Current revision review"]
        require(len(protected) <= 1 and len(final) == 1 and (protected or original)
                and all(job.get("run_id") == owner["id"] and job.get("run_attempt") == attempt
                        and job.get("status") == "completed" for job in jobs),
                "supplementary-native-original-or-verifier-history-required")
        if protected:
            steps = protected[0].get("steps")
            require(type(steps) is list, "supplementary-native-funding-steps-unknown")
            if recovery is not None and (owner["id"], attempt) == (
                    recovery["request"]["failed_run"], recovery["request"]["failed_attempt"]):
                require(protected[0]["id"] == recovery["failed_job"]
                        and protected[0].get("conclusion") == "failure"
                        and all(len([step for step in steps if step.get("name") == name
                                     and step.get("conclusion") == conclusion]) == 1 for name, conclusion in {
                            "Reserve protected Codex request": "success", "Request current Copilot review": "skipped",
                            "Protected exact-revision Codex review": "failure",
                            "Collect and verify the protected model receipt": "skipped",
                            "Export protected native Codex evidence": "skipped"}.items()),
                        "supplementary-recovery-exact-original-reservation-required")
                approved_original = original = True
                continue
            if protected[0].get("conclusion") == "skipped":
                require(all(step.get("conclusion") == "skipped" for step in steps),
                        "supplementary-skipped-job-step-drift")
                original = True
                continue
            funding = [step for step in steps if step.get("name") in FUNDING_STEPS]
            require(len(funding) == 2 and {step.get("name") for step in funding} == FUNDING_STEPS,
                    "supplementary-native-complete-funding-boundaries-required")
            if not all(step.get("conclusion") == "skipped" or step.get("status") == "queued" for step in funding):
                proofs = [step for step in steps if step.get("name") == "Preserve Supplementary pre-funding deferral"
                          and step.get("conclusion") == "success"]
                require(len(proofs) == 1, "supplementary-candidate-consumed-native-request")
                supplementary_no_effect(api, repo, owner, attempt, protected[0], source)
            original = True
    return approved_original


def supplementary_defer_generation(api, repo, pull, current, *, rows=None):
    """Yield before either funding boundary when a newer invocation exists.

    This grants no budget and makes no claim about a follower's defining
    source, mutex or provider outcome. Native workflow IDs are not source SHAs.
    Both funding steps must be SKIPPED and the deferred run must fail closed.
    The newer run then evaluates the complete unchanged consumption history.
    """
    if repo != "ltn-it/ansible-collection-supplementary":
        return False
    head = sha(pull["head"]["sha"])
    require(native_required(current, repo) and current.get("status") == "in_progress"
            and current.get("head_sha") == head, "supplementary-generation-origin-required")
    rows = supplementary_inventory(api.pages(
        f"repos/{repo}/actions/runs?head_sha={head}", "workflow_runs") if rows is None else rows, head)
    for row in rows:
        if row.get("path", "").split("@", 1)[0] in {
                WORKFLOW, f"{SOURCE}/{WORKFLOW}", f"lightning-it/.github/{WORKFLOW}"}:
            require(native_required(row, repo), "supplementary-common-source-unassignable")
    owners = [row for row in rows if native_required(row, repo)]
    require(any(row == current for row in owners)
            and any(pr.get("number") == pull["number"]
                    and pr.get("base", {}).get("sha") == pull["base"]["sha"]
                    and pr.get("head", {}).get("sha") == head
                    for pr in current.get("pull_requests", [])), "supplementary-generation-association-required")
    later = [row for row in owners if row["id"] > current["id"]]
    for row in later:
        require(api.call(f"repos/{repo}/actions/runs/{row['id']}") == row,
                "supplementary-generation-follower-drift")
    require(api.call(f"repos/{repo}/actions/runs/{current['id']}") == current,
            "supplementary-active-generation-drift")
    return {"current": current, "later": later} if later else None


def supplementary_legacy_consumed(api, repo, head):
    if repo != "ltn-it/ansible-collection-supplementary":
        return
    sha(head)
    checks = supplementary_inventory(api.pages(
        f"repos/{repo}/commits/{head}/check-runs?filter=all", "check_runs"), head)
    for check in checks:
        if (check.get("name") != "Protected Exact-Revision Codex result"
                or check.get("app", {}).get("id") != 15368
                or check.get("app", {}).get("slug") != "github-actions"):
            continue
        require(check.get("head_sha") == head, "supplementary-legacy-claim-head-drift")
        marker = re.fullmatch(r"mlx90-exact-revision:v5:[0-9a-f]{64}:([1-9][0-9]*)",
                              check.get("external_id") or "")
        require(marker is not None, "supplementary-legacy-claim-unknown")
        producer = api.call(f"repos/{repo}/actions/runs/{marker[1]}")
        title = re.fullmatch(r"Exact-Revision Codex PR #[1-9][0-9]* ([0-9a-f]{40})\.\." + head,
                             producer.get("display_title") or "")
        require(producer.get("id") == int(marker[1])
                and producer.get("repository", {}).get("id") == 1103407173
                and producer.get("workflow_id") == 332570404
                and producer.get("path") == ".github/workflows/release-bot-exact-head-review.yml"
                and producer.get("event") == "workflow_dispatch"
                and producer.get("head_branch") in {"main", "develop"}
                and identity(producer.get("actor", {})) == RELEASE
                and identity(producer.get("triggering_actor", {})) == RELEASE
                and title is not None and producer.get("head_sha") == title[1],
                "supplementary-legacy-claim-origin-unknown")
        raise ControlError("supplementary-candidate-consumed-legacy-outcome-not-retried")
    supplementary_durable_legacy(api, repo, head)


def supplementary_consumed_candidate(api, repo, head, current_run, *, current=None, pull=None, source=None, recovery=None):
    """A Sup legacy claim belongs to the candidate, not its PR/base/input hash.

    This read-only deny does not settle historical cost or provider outcome.
    In particular a neutral reservation is consumed even if no result arrived.
    Other independently admitted repositories keep their existing contract.
    """
    if repo != "ltn-it/ansible-collection-supplementary":
        return
    sha(head)
    if recovery is not None:
        require(recovery.get("source_sha") == source and recovery.get("current_run") == current_run
                and recovery.get("binding") == binding(pull) and recovery.get("additional_attempts") == 1
                and type(recovery.get("additional_attempts")) is int
                and recovery.get("original_provider_outcome") == "unknown"
                and recovery.get("release_authorized") is False
                and type(recovery.get("failed_job")) is int and recovery["failed_job"] > 0
                and type(recovery.get("request")) is dict
                and type(recovery["request"].get("failed_run")) is int
                and type(recovery["request"].get("failed_attempt")) is int
                and 0 < recovery["request"]["failed_run"] < current_run
                and recovery["request"]["failed_attempt"] > 0
                and type((recovery.get("approval") or {}).get("user", {}).get("id")) is int,
                "supplementary-recovery-authenticated-exact-slot-required")
    supplementary_legacy_consumed(api, repo, head)
    # Native Common run.head_sha is the candidate. A changed PR/base/source or
    # recovery locator must not discard a previously reached funding boundary.
    runs = supplementary_inventory(api.pages(
        f"repos/{repo}/actions/runs?head_sha={head}", "workflow_runs"), head)
    if current is not None:
        later = supplementary_defer_generation(api, repo, pull, current, rows=runs)
        if later:
            raise SupplementaryDeferred(later)
    approved_originals = 0
    for owner in runs:
        path = owner.get("path", "").split("@", 1)[0]
        if path in {WORKFLOW, f"{SOURCE}/{WORKFLOW}", f"lightning-it/.github/{WORKFLOW}"}:
            require(native_required(owner, repo), "supplementary-common-source-unassignable")
        if not native_required(owner, repo) or owner["id"] == current_run:
            continue
        approved_originals += bool(supplementary_unfunded_common(api, repo, owner, head, source=source, recovery=recovery))
    if recovery is not None:
        require(approved_originals == 1, "supplementary-recovery-single-preserved-original-required")


def supplementary_protected_ref(api, repo, branch):
    native = api.call(f"repos/{repo}/branches/{branch}")
    reference = api.call(f"repos/{repo}/git/ref/heads/{branch}")
    revision = sha(reference.get("object", {}).get("sha"))
    require(native.get("protected") is True and reference.get("ref") == f"refs/heads/{branch}"
            and reference.get("object", {}).get("type") == "commit"
            and native.get("commit", {}).get("sha") == revision,
            "supplementary-actual-protected-ref-required")
    return revision


def supplementary_qualification_genesis(api, repo, pull, source_sha):
    """Read Sup-native evidence before funding the single fresh qualification.

    Management's private artifact is deliberately not a budget authority here.
    The retired producer's candidate remains unknown, never its producer base.
    """
    if repo != "ltn-it/ansible-collection-supplementary":
        return
    original = json.loads(api.file(repo, ".lit/workflow-control.json", sha(pull["base"]["sha"])))
    proposed = json.loads(api.file(repo, ".lit/workflow-control.json", sha(pull["head"]["sha"])))
    require(type(original) is dict and type(proposed) is dict, "supplementary-genesis-policy-object-required")
    initial_contract = "supplementary_funding_contract" not in original and "supplementary_funding_contract" in proposed
    if not initial_contract and not pull.get("head", {}).get("ref", "").startswith("qualification/"):
        return
    require(pull["head"]["ref"] == SUPPLEMENTARY_GENESIS_BRANCH,
            "supplementary-single-canonical-genesis-branch-required")
    from workflow_ingress import instant, normal_merge_parent
    require(identity(pull.get("user", {})) == RELEASE and pull.get("base", {}).get("ref") == "develop",
            "supplementary-fresh-app-qualification-required")
    sha(source_sha)
    parent, head = sha(pull["base"]["sha"]), sha(pull["head"]["sha"])
    repository = api.call(f"repos/{repo}")
    require(repository.get("id") == 1103407173 and repository.get("full_name") == repo,
            "supplementary-genesis-repository-drift")
    for branch in ("main", "develop"):
        current = supplementary_protected_ref(api, repo, branch)
        if branch == "develop":
            require(current == parent, "supplementary-genesis-current-parent-drift")
    candidate = api.call(f"repos/{repo}/git/commits/{head}")
    require(candidate.get("sha") == head and [row.get("sha") for row in candidate.get("parents", [])] == [parent],
            "supplementary-genesis-single-current-parent-required")
    merge = normal_merge_parent(api, repo, parent, "develop", 1103407173)
    retired = api.call(f"repos/{repo}/actions/runs/30336823454")
    require(retired.get("id") == 30336823454 and retired.get("repository", {}).get("id") == 1103407173
            and retired.get("workflow_id") == 299841777 and retired.get("path") == ".github/workflows/release-prepare.yml"
            and retired.get("event") == "push" and retired.get("head_branch") == "main"
            and retired.get("head_sha") == "f43f74c6904397af7ab48bacf13e6f8519d354d5"
            and retired.get("status") == "completed" and type(retired.get("run_attempt")) is int
            and 1 <= retired["run_attempt"] <= 32, "supplementary-retired-native-generation-required")
    ended = instant(retired.get("updated_at"))
    for attempt in range(1, retired["run_attempt"] + 1):
        native = api.call(f"repos/{repo}/actions/runs/30336823454/attempts/{attempt}")
        require(native.get("id") == retired["id"] and native.get("run_attempt") == attempt
                and native.get("workflow_id") == retired["workflow_id"] and native.get("head_sha") == retired["head_sha"]
                and native.get("status") == "completed", "supplementary-retired-attempt-unknown")
        ended = max(ended, instant(native.get("updated_at")))
    require(instant(merge["merged_at"]) > ended + timedelta(seconds=1),
            "supplementary-parent-must-follow-retired-unknown")
    require(json.loads(api.file(repo, ".lit/workflow-control.json", parent)) == original,
            "supplementary-genesis-parent-policy-drift")
    require("supplementary_funding_contract" not in original, "supplementary-genesis-noop-or-budget-reuse")
    original["supplementary_funding_contract"] = {
        "version": 2, "candidate_scope": "repository-head", "legacy_claims": "consumed",
        "unknown_outcomes": "consumed_uncertain"}
    expected = (json.dumps(original, indent=2, ensure_ascii=True) + "\n").encode()
    require(api.file(repo, ".lit/workflow-control.json", head) == expected,
            "supplementary-genesis-canonical-governance-required")
    changed = api.call(f"repos/{repo}/compare/{parent}...{head}")
    files = changed.get("files")
    require(changed.get("status") == "ahead" and changed.get("total_commits") == 1
            and type(files) is list and len(files) == 1
            and files[0].get("filename") == ".lit/workflow-control.json" and files[0].get("status") == "modified"
            and files[0].get("sha") == hashlib.sha1(b"blob " + str(len(expected)).encode() + b"\0" + expected).hexdigest(),
            "supplementary-genesis-exact-governance-diff-required")
    require(api.call(f"repos/{repo}/actions/runs/30336823454") == retired,
            "supplementary-retired-generation-drift")
    require(supplementary_protected_ref(api, repo, "develop") == parent,
            "supplementary-genesis-final-parent-drift")
    return {"source_sha": source_sha, "parent": parent, "head": head, "merge": merge,
            "historical_run": retired["id"], "provider_outcome": "UNKNOWN", "candidate_sha": None,
            "disposition": "CONSUMED_UNCERTAIN"}


def supplementary_live_funding_bases(api, repo, pull):
    """Parser compatibility is not permission to fund a partial v1 cutover."""
    if repo != "ltn-it/ansible-collection-supplementary":
        return
    identity_record = api.call(f"repos/{repo}")
    require(identity_record.get("id") == 1103407173 and identity_record.get("full_name") == repo,
            "supplementary-live-funding-identity")
    observed = {}
    for branch in ("main", "develop"):
        revision = supplementary_protected_ref(api, repo, branch)
        policy = json.loads(api.file(repo, ".lit/workflow-control.json", revision))
        require(type(policy.get("version")) is int and policy["version"] == 2
                and policy.get("repository") in {repo, "lightning-it/ansible-collection-supplementary"},
                "supplementary-both-live-v2-bases-required-before-funding")
        observed[branch] = revision
    require(observed.get(pull.get("base", {}).get("ref")) == pull.get("base", {}).get("sha"),
            "supplementary-funding-live-base-drift")
    candidate = json.loads(api.file(repo, ".lit/workflow-control.json", sha(pull.get("head", {}).get("sha"))))
    require(type(candidate.get("version")) is int and candidate["version"] == 2
            and candidate.get("repository") in {repo, "lightning-it/ansible-collection-supplementary"},
            "supplementary-candidate-must-include-v2-governance-before-funding")


def reserve_request(api, repo, pull, source_sha, run_id, attempt):
    target = None
    if repo != "ltn-it/ansible-collection-supplementary":
        target = (pull["number"], pull["base"]["sha"], pull["head"]["sha"])
    run = api.call(f"repos/{repo}/actions/runs/{run_id}")
    require(run.get("id") == run_id and native_required(run, repo)
            and run["head_sha"] == pull["head"]["sha"], "request-origin")
    require(run["run_attempt"] == attempt, "request-attempt-drift")
    if repo != "ltn-it/ansible-collection-supplementary":
        require(run.get("status") in {"queued", "in_progress"}, "request-origin")
        direct_locators = native_pull_locators(run, "request-native-association-malformed")
        require(direct_locators in ([], [target]), "request-native-association-contradictory")
    if repo == "ltn-it/ansible-collection-supplementary" and attempt > 1:
        supplementary_unfunded_common(api, repo, run, pull["head"]["sha"], before_attempt=attempt, source=source_sha)
    recovery = os.environ.get("REVIEW_RECOVERY_PLAN_SHA256", "")
    receipt = None
    if recovery:
        supplementary_legacy_consumed(api, repo, pull["head"]["sha"])
        require(classify(pull, repo) == "codex", "recovery-codex-only")
        import workflow_recovery
        receipt = workflow_recovery.authorize(api, repo, pull, source_sha, run, recovery)
    supplementary_consumed_candidate(api, repo, pull["head"]["sha"], run_id, current=run, pull=pull,
                                     source=source_sha, recovery=receipt)
    supplementary_qualification_genesis(api, repo, pull, source_sha)
    supplementary_live_funding_bases(api, repo, pull)
    if recovery:
        if repo == "ltn-it/ansible-collection-supplementary":
            later = supplementary_defer_generation(api, repo, pull, run)
            if later:
                raise SupplementaryDeferred(later)
        with Path("control-recovery.json").open("xb") as stream:
            stream.write(canonical(receipt))
        return run_id
    if repo != "ltn-it/ansible-collection-supplementary":
        slot_consumed_before(api, repo, run, attempt)
    runs = api.pages(f"repos/{repo}/actions/runs?head_sha={pull['head']['sha']}", "workflow_runs")
    if repo == "ltn-it/ansible-collection-supplementary":
        later = supplementary_defer_generation(api, repo, pull, run, rows=runs)
        if later:
            raise SupplementaryDeferred(later)
    native_rows = [candidate for candidate in runs if native_required(candidate, repo)]
    associations = {}
    if repo != "ltn-it/ansible-collection-supplementary":
        native_rows, associations = request_native_inventory(native_rows, pull, run_id)
        if run_id in associations:
            require(associations[run_id] in ([], [target]),
                    "request-native-association-contradictory")
        owners = [candidate for candidate in native_rows if target in associations[candidate["id"]]]
        require(not any(identifier != run_id and not locators
                        for identifier, locators in associations.items()),
                "request-native-association-unresolved")
    else:
        owners = [candidate for candidate in native_rows
                  if any(pr.get("number") == pull["number"]
                         and pr.get("base", {}).get("sha") == pull["base"]["sha"]
                         and pr.get("head", {}).get("sha") == pull["head"]["sha"]
                         for pr in candidate.get("pull_requests", []))]
    if repo != "ltn-it/ansible-collection-supplementary" and not any(owner["id"] == run_id for owner in owners):
        current = current_native_owner(api, repo, pull, run)
        # Refresh the inventory after the exact locator settles so that a newer
        # genuine native generation cannot be hidden by the wait. Replace the
        # current row only when the listing still lags the exact endpoint.
        runs = api.pages(f"repos/{repo}/actions/runs?head_sha={pull['head']['sha']}", "workflow_runs")
        native_rows = [candidate for candidate in runs
                       if candidate.get("head_sha") == pull["head"]["sha"] and native_required(candidate, repo)]
        native_rows, associations = request_native_inventory(native_rows, pull, run_id)
        listed = [candidate for candidate in native_rows if candidate.get("id") == run_id]
        require(len(listed) == 1
                and all(listed[0].get(field) == run.get(field) for field in (
                    "id", "head_sha", "run_attempt", "workflow_id", "workflow_url", "path", "event"))
                and listed[0].get("status") in {"queued", "in_progress"},
                "request-current-native-inventory-drift")
        current_locators = associations[run_id]
        require(current_locators in ([], [target]), "request-native-association-contradictory")
        unresolved = [identifier for identifier, locators in associations.items()
                      if identifier != run_id and not locators]
        require(not unresolved, "request-native-association-unresolved")
        owners = [candidate for candidate in native_rows if target in associations[candidate["id"]]]
        if not any(owner["id"] == run_id for owner in owners):
            require(not current_locators, "request-native-association-contradictory")
            owners.append(current)
    require(any(owner["id"] == run_id for owner in owners), "request-native-association-missing")
    require(run_id == max(owner["id"] for owner in owners), "funding-current-native-generation-required")
    for owner in owners if repo != "ltn-it/ansible-collection-supplementary" else []:
        if owner["id"] == run_id:
            continue
        for version in range(1, owner["run_attempt"] + 1):
            require(request_slot_started(api, repo, owner, attempt=version) is not True, "request-slot-already-consumed")
    # The current native funding step is the reservation BEFORE the POST/model.
    # A known skipped earlier step is not a claim; unknown history blocks.
    return run_id


def operation_record(api, repo, run, source=None):
    artifacts = api.pages(f"repos/{repo}/actions/runs/{run['id']}/artifacts", "artifacts")
    candidates = []
    for artifact in artifacts:
        match = re.fullmatch(r"control-operation-([1-9][0-9]*)", artifact["name"])
        if match and not artifact["expired"] and int(match[1]) <= run["run_attempt"]:
            candidates.append((int(match[1]), artifact["name"]))
    require(candidates, "protected-operation-missing")
    _, name = max(candidates)
    record = artifact_record(api, repo, run, name, "control-operation.json")
    require(record.get("version") == 1 and (source is None or record.get("source_sha") == source), "protected-operation-source-drift")
    sha(record.get("source_sha"))
    return record


def check_renovate(api, repo, pull):
    events = api.pages(f"repos/{repo}/issues/{pull['number']}/events")
    policy_events = [e for e in events if e.get("event") in {"labeled", "unlabeled"}
                     and e.get("label", {}).get("name") in {"safe-automerge", "breaking-update"}]
    safe = [e for e in policy_events if e["label"]["name"] == "safe-automerge"]
    require(safe and safe[-1]["event"] == "labeled" and all(identity(e.get("actor", {})) == RENOVATE for e in safe)
            and not any(e["label"]["name"] == "breaking-update" and e["event"] == "labeled" for e in policy_events), "renovate-policy-provenance")
    commits = api.pages(f"repos/{repo}/pulls/{pull['number']}/commits")
    require(commits and commits[-1].get("sha") == pull["head"]["sha"], "renovate-current-head-provenance")
    for commit in commits:
        require(identity(commit.get("author") or {}) == RENOVATE
                and identity(commit.get("committer") or {}) == ("web-flow", 19864447, "User")
                and commit.get("commit", {}).get("verification", {}).get("verified") is True,
                "renovate-commit-provenance")
    return {"kind": "policy-bound-renovate", "label_events": [e["id"] for e in policy_events]}


def ingress_candidates(api, repo, pull, sources, runs, bindings, *, read_operations=True):
    """Use the same PR binding for initial selection and final generation read."""
    candidates = []
    eligible = [run for run in runs
                if native_required(run, repo) and run.get("head_sha") == pull["head"]["sha"]]
    for run in sorted(eligible, key=lambda item: (item["id"], item["run_attempt"]), reverse=True):
        associations = [p for p in run.get("pull_requests", []) if p.get("number") == pull["number"]]
        key = (run["id"], run["run_attempt"])
        if associations:
            require(len(associations) == 1, "ingress-association-ambiguous")
            associated = associations[0]
            if associated.get("base", {}).get("sha") != pull["base"]["sha"] or associated.get("head", {}).get("sha") != pull["head"]["sha"]:
                bindings[key] = False
                continue
            bindings[key] = True
        elif pull.get("merged") is True and pull.get("merge_commit_sha"):
            if run.get("pull_requests"):
                if (len(run["pull_requests"]) == 1
                        and run["pull_requests"][0].get("head", {}).get("sha") == run["head_sha"]):
                    # A foreign PR genuinely on this head is not branch reuse.
                    bindings[key] = False
                    continue
                # A later PR may replace GitHub's mutable reused-branch locator.
                # Warm its exact snapshot before the final no-I/O generation read;
                # an unknown/changed locator is never accepted from cached run ID.
                operation_key = (*key, "historical-operation")
                if operation_key not in bindings:
                    require(read_operations, "ingress-generation-binding-unavailable")
                    operation = operation_record(api, repo, run)
                    bindings[operation_key] = (operation["source_sha"] in sources
                                              and historical_binding_matches(api, repo, pull, operation["binding"], immutable=True))
                if not bindings[operation_key]:
                    bindings[key] = False
                    continue
                locator_key = (*key, "reused-branch", digest(run["pull_requests"]))
                if read_operations:
                    from workflow_ingress import reused_branch_locator
                    reused_branch_locator(api, repo, pull, run["pull_requests"])
                    bindings[locator_key] = True
                else:
                    require(bindings.get(locator_key) is True,
                            "ingress-generation-locator-unavailable")
                bindings[key] = True
            if key not in bindings:
                require(read_operations, "ingress-generation-binding-unavailable")
                operation = operation_record(api, repo, run)
                bindings[key] = (operation["source_sha"] in sources
                                 and historical_binding_matches(api, repo, pull, operation["binding"], immutable=True))
            if not bindings[key]:
                continue
        else:
            continue
        candidates.append(run)
        # Older unbound Draft runs cannot invalidate a newer bound generation.
        # Its status/proof and every newer unknown generation remain mandatory.
        break
    return candidates


def revalidate_native_generation(api, repo, pull, sources, observed, bindings):
    """Read-only final generation guard shared by ingress and Main readers.

    Call only after route-specific proof and approval authentication. This
    selector grants no route, source admission, approval or mutation authority.
    """
    require(type(sources) is list and sources, "accepted-source-lineage-missing")
    for value in sources:
        sha(value)
    warm_runs = api.pages(f"repos/{repo}/actions/runs?head_sha={pull['head']['sha']}", "workflow_runs")
    ingress_candidates(api, repo, pull, sources, warm_runs, bindings)
    fields = ("id", "run_attempt", "status", "conclusion", "head_sha",
              "workflow_id", "workflow_url", "path")
    if pull.get("merged") is True:
        current_pull = api.call(f"repos/{repo}/pulls/{pull['number']}")
        require(binding(current_pull) == binding(pull)
                and all(current_pull.get(key) == pull.get(key)
                        for key in ("state", "merged", "merged_at", "merge_commit_sha")),
                "ingress-referenced-pull-changed")
    current = api.call(f"repos/{repo}/actions/runs/{observed['id']}")
    require(native_required(current, repo)
            and all(current.get(key) == observed.get(key) for key in fields),
            "ingress-current-run-changed")
    # Final I/O: this snapshot must also contain a generation started during
    # earlier refreshes. The last selector consumes authenticated memory only.
    latest_runs = api.pages(f"repos/{repo}/actions/runs?head_sha={pull['head']['sha']}", "workflow_runs")
    generations = ingress_candidates(api, repo, pull, sources, latest_runs, bindings, read_operations=False)
    latest = max(generations, key=lambda item: (item["id"], item["run_attempt"])) if generations else None
    require(latest is not None and all(latest.get(key) == observed.get(key) for key in fields),
            "ingress-native-generation-changed")


def check_native_control(api, repo, pull, config):
    """Authenticate the entire native required run, not a caller-authored name."""
    sources = config.get("accepted_sources", [])
    require(type(sources) is list and sources, "accepted-source-lineage-missing")
    for value in sources:
        sha(value)
    runs = api.pages(f"repos/{repo}/actions/runs?head_sha={pull['head']['sha']}", "workflow_runs")
    bindings = {}
    candidates = ingress_candidates(api, repo, pull, sources, runs, bindings)
    require(candidates, "ingress-protected-run-missing")
    selected = max(candidates, key=lambda run: (run["id"], run["run_attempt"]))
    observed = selected
    after_merge = []
    if selected["status"] != "completed" or selected["conclusion"] != "success":
        from workflow_ingress import merged_attempt
        selected, after_merge = merged_attempt(api, repo, pull, selected)
    jobs = native_jobs(api, repo, selected)
    gate = [j for j in jobs if j["name"] == "Current revision review"]
    require(len(gate) == 1 and gate[0]["conclusion"] == "success", "ingress-protected-job-missing")
    record = artifact_record(api, repo, selected, f"control-proof-{selected['run_attempt']}", "control-proof.json")
    require(record.get("version") == 1 and record.get("source_sha") in sources
            and historical_binding_matches(api, repo, pull, record.get("binding"))
            and record.get("route") in {"copilot", "renovate", "ancestry", "distribution", "codex"},
            "ingress-protected-proof-binding")
    result = {"run": selected["id"], "attempt": selected["run_attempt"], "job": gate[0]["id"],
            "head": pull["head"]["sha"], "source_sha": record["source_sha"],
            "route": record.get("route"), "artifact": f"control-proof-{selected['run_attempt']}",
            "proof_sha256": digest(record)}
    revalidate_native_generation(api, repo, pull, sources, observed, bindings)
    if after_merge:
        result["post_merge_failed_attempts"] = after_merge
    return result


def promotion_ingress_pull(api, repo, commit, objects, fallback):
    """Discover a merged ingress; native proof authentication stays separate.

    A provider may omit an old merge from commit associations. Only a wholly
    empty association permits one complete bounded closed-Develop inventory.
    Neither ambiguous associations nor caller-authored locators grant fallback.
    """
    pulls = api.pages(f"repos/{repo}/commits/{commit}/pulls")
    empty = not pulls
    if empty:
        if "closed" not in fallback:
            closed = api.pages(f"repos/{repo}/pulls?state=closed&base=develop")
            require(closed, "promotion-unattributed-ingress")
            require(len(canonical(closed)) <= MAX_PROOF_BYTES, "promotion-pull-inventory-size")
            identifier = current_repository(api, repo)
            ids, numbers = set(), set()
            for item in closed:
                require(type(item) is dict and type(item.get("id")) is int and item["id"] > 0
                        and type(item.get("number")) is int and item["number"] > 0
                        and item["id"] not in ids and item["number"] not in numbers
                        and item.get("state") == "closed"
                        and item.get("base", {}).get("ref") == "develop"
                        and item.get("base", {}).get("repo", {}).get("id") == identifier
                        and item["base"]["repo"].get("full_name") == repo,
                        "promotion-pull-inventory-shape")
                ids.add(item["id"])
                numbers.add(item["number"])
            fallback.update(closed=closed, repository_id=identifier)
        pulls = fallback["closed"]
    matches = [p for p in pulls if p.get("merged_at") and p.get("merge_commit_sha") == commit
               and p.get("base", {}).get("ref") == "develop"]
    require(len(matches) == 1, "promotion-unattributed-ingress")
    selected = matches[0]
    ingress = api.call(f"repos/{repo}/pulls/{selected['number']}")
    require(ingress["merged_at"] and ingress["merge_commit_sha"] == commit, "ingress-association-drift")
    if empty:
        from workflow_subject import git
        parents = git(objects, "show", "-s", "--format=%P", commit).split()
        require(len(parents) == 2 and all(sha(parent) for parent in parents)
                and ingress.get("id") == selected["id"] and ingress.get("number") == selected["number"]
                and ingress.get("state") == "closed" and ingress.get("merged") is True
                and ingress.get("base", {}).get("ref") == "develop"
                and ingress.get("base", {}).get("repo", {}).get("id") == fallback["repository_id"]
                and ingress["base"]["repo"].get("full_name") == repo
                and ingress["base"].get("sha") == selected.get("base", {}).get("sha") == parents[0]
                and ingress.get("head", {}).get("sha") == selected.get("head", {}).get("sha") == parents[1]
                and ingress.get("head", {}).get("repo", {}).get("id") == fallback["repository_id"]
                and ingress["head"]["repo"].get("full_name") == repo,
                "promotion-fallback-parent-or-identity-drift")
    return ingress


def promotion_ingress(api, repo, pull, config):
    # Full first-parent graph avoids GitHub compare's display truncation and
    # duplicate PR attribution of feature commits. Every integration has one PR.
    import tempfile

    from workflow_devtools_bootstrap import promotion_context
    from workflow_proofs import References
    from workflow_subject import fetch_objects, git
    bootstrap = promotion_context(api, repo, pull, config)
    base, head = pull["base"]["sha"], pull["head"]["sha"]
    with tempfile.TemporaryDirectory(prefix="promotion-objects-", dir=os.environ.get("RUNNER_TEMP")) as temp:
        objects = Path(temp) / "objects.git"
        result = subprocess.run(["git", "init", "--bare", str(objects)], capture_output=True, timeout=30, check=False)
        require(result.returncode == 0, "promotion-git-init")
        fetch_objects(objects, repo, f"{base}:refs/review/base", f"{head}:refs/review/head")
        ancestor = git(objects, "merge-base", "--all", base, head)
        require(ancestor == base, "promotion-needs-main-ancestry")
        commits = git(objects, "rev-list", "--reverse", "--first-parent", f"{base}..{head}").splitlines()
        require(commits and len(commits) <= 10000, "promotion-ingress-empty-or-unbounded")
        if bootstrap is not None:
            historical = bootstrap["develop"]["sha"]
            require(commits[0] == historical
                    and git(objects, "merge-base", "--all", historical, head) == historical,
                    "devtools-first-main-new-ingress-ancestry")
            commits = commits[1:]
            require(commits, "devtools-first-main-needs-new-reviewed-ingress")
        proof = References(MAX_PROOF_BYTES)
        from workflow_validation_transition import prepare as validation_transition
        historical = validation_transition(api, repo, pull, config, objects, commits)
        from workflow_validation_restoration import applies as restoration_applies, verify as verify_restoration
        original_restoration_pull = None
        fallback = {}
        for commit in commits:
            ingress = promotion_ingress_pull(api, repo, commit, objects, fallback)
            if restoration_applies(repo, pull, commit):
                original_restoration_pull = ingress
                continue
            # Verify one native proof under fresh process/cgroup admission,
            # discard its full decoded content and retain only its digest/ref.
            from workflow_root_ancestry import control_for_ingress
            historical_control = historical.control(ingress, commit) if historical is not None else None
            proof.append({"pull": ingress["number"], "merge": commit,
                          "control": historical_control if historical_control is not None else
                          control_for_ingress(api, repo, pull, ingress, config)})
        tree = sha(git(objects, "merge-tree", "--write-tree", base, head))
        payload = git(objects, "diff", "--binary", "--full-index", "--no-ext-diff", "--no-textconv",
                      f"{base}^{{tree}}", tree, binary=True)
        restoration = None
        if original_restoration_pull is not None:
            restoration = verify_restoration(api, pull, objects, commits, original_restoration_pull, proof.items)
        if historical is not None:
            historical.finalize()
    require(payload and any(item["control"]["route"] != "ancestry" for item in proof.items), "promotion-no-reviewed-change")
    result = {"base": base, "head": head, "integration_tree": tree,
              "diff_sha256": hashlib.sha256(payload).hexdigest(), "ingress": proof.items}
    if restoration is not None:
        result[f"validation_{restoration['pull']}_restoration"] = restoration
    if bootstrap is not None:
        result["pre_admission_metadata_baseline"] = {
            "main": bootstrap["main"], "develop": bootstrap["develop"],
            "historical_graph": bootstrap["historical_metadata_graph"],
        }
    if historical is not None:
        result["validation_historical_transition"] = {
            "baseline": historical.value["baseline"],
            "descriptor_sha256": digest(historical.value),
            "scope": "historical-native-decisions-only",
        }
    return result


def ancestry_evidence(api, repo, pull, config):
    import tempfile

    from workflow_subject import fetch_objects, git
    base, head = pull["base"]["sha"], pull["head"]["sha"]
    current_main = sha(api.call(f"repos/{repo}/git/ref/heads/main")["object"]["sha"])
    component = repo.split("/", 1)[1].lstrip(".")
    require(pull["head"]["ref"] == f"backmerge/{component}-{current_main[:12]}-{base[:12]}-main"
            and pull["title"] == f"chore(governance): record main ancestry before {current_main[:12]}", "ancestry-exact-operation")
    with tempfile.TemporaryDirectory(prefix="ancestry-objects-", dir=os.environ.get("RUNNER_TEMP")) as temp:
        objects = Path(temp) / "objects.git"
        result = subprocess.run(["git", "init", "--bare", str(objects)], capture_output=True, timeout=30, check=False)
        require(result.returncode == 0, "ancestry-git-init")
        fetch_objects(objects, repo, base, head, current_main)
        require(git(objects, "show", "-s", "--format=%P", head).split() == [base, current_main], "ancestry-parent-shape")
        require(git(objects, "rev-parse", f"{head}^{{tree}}") == git(objects, "rev-parse", f"{base}^{{tree}}"), "ancestry-content-change")
    return {"main": current_main, "head": head, "unchanged_tree": True}


def distribution_evidence(api, repo, pull, config):
    # New distributor receipts are candidate data until the independently
    # accepted private source run and exact rendered file manifest agree.
    marker = "<!-- lit-distribution/v1 "
    body = pull.get("body") or ""
    require(body.count(marker) == 1, "distribution-receipt-missing")
    encoded = body.split(marker, 1)[1].split(" -->", 1)[0]
    receipt = json.loads(encoded)
    require(set(receipt) == {"source", "source_sha", "run", "files"}, "distribution-receipt-shape")
    allowed = config.get("distribution_sources", [])
    # A released v1 receipt keeps its original source string and bytes. Both
    # exact names resolve to the same fixed repository; arbitrary aliases do not.
    require(receipt["source"] in {"lightning-it/shared-assets-lit", "ltn-it/shared-assets-lit"}
            and receipt["source_sha"] in allowed, "distribution-source-not-accepted")
    run = api.call(f"repos/{receipt['source']}/actions/runs/{receipt['run']}")
    require(type(run.get("repository", {}).get("id")) is int
            and run["repository"]["id"] == RENAMED_REPOSITORIES["shared-assets-lit"]
            and type(run.get("head_repository", {}).get("id")) is int
            and run["head_repository"]["id"] == RENAMED_REPOSITORIES["shared-assets-lit"]
            and run["head_sha"] == receipt["source_sha"] and run["head_branch"] == "main"
            and run["status"] == "completed" and run["conclusion"] == "success"
            and run["path"] == ".github/workflows/sync-repository-quality-repos.yml", "distribution-native-source")
    files = api.pages(f"repos/{repo}/pulls/{pull['number']}/files")
    manifest = receipt["files"]
    require(type(pull.get("changed_files")) is int and len(files) == pull["changed_files"], "distribution-native-file-list-incomplete")
    require(type(manifest) is list and len(manifest) == len(files), "distribution-full-coverage")
    actual = []
    for file in files:
        require(file["status"] in {"added", "modified"} and not file.get("previous_filename"), "distribution-change-kind")
        content = api.file(repo, file["filename"], pull["head"]["sha"])
        actual.append({"path": file["filename"], "sha256": hashlib.sha256(content).hexdigest()})
    require(sorted(actual, key=lambda f: f["path"]) == sorted(manifest, key=lambda f: f["path"]), "distribution-manifest-drift")
    # Verify the actual source-run-produced manifest artifact, not a PR assertion.
    artifacts = api.pages(f"repos/{receipt['source']}/actions/runs/{run['id']}/artifacts", "artifacts")
    expected_name = "distribution-" + repo.split("/", 1)[1]
    artifacts = [a for a in artifacts if a["name"] == expected_name and not a["expired"]]
    require(len(artifacts) == 1, "distribution-source-manifest-missing")
    import tempfile
    with tempfile.TemporaryDirectory(prefix="distribution-manifest-") as temp:
        result = subprocess.run(["gh", "run", "download", str(run["id"]), "--repo", receipt["source"],
                                 "--name", expected_name, "--dir", temp], capture_output=True, timeout=60, check=False)
        require(result.returncode == 0, "distribution-manifest-unavailable")
        records = list(Path(temp).glob("*.json"))
        require(len(records) == 1 and json.loads(records[0].read_text()) == receipt, "distribution-source-manifest-drift")
    return {"source_run": run["id"], "source_sha": receipt["source_sha"], "manifest_sha256": digest(manifest)}


def verify_existing_route(api, repo, pull, config, route, *, signal=None):
    if route == "copilot":
        result = current_copilot_review(api, repo, pull)
        require(result is not None, "current-copilot-review-missing")
        from workflow_website_transition import attach_evidence
        return attach_evidence(api, repo, pull, result, initial_proof=signal)
    if route == "renovate":
        return check_renovate(api, repo, pull)
    if route == "promotion":
        return promotion_ingress(api, repo, pull, config)
    if route == "ancestry":
        return ancestry_evidence(api, repo, pull, config)
    if route == "distribution":
        return distribution_evidence(api, repo, pull, config)
    if route == "codex":
        import workflow_codex
        from workflow_subject import materialize
        source = source_identity(json.loads(os.environ["NATIVE_JOB"]))
        native = api.call(f"repos/{repo}/actions/runs/{os.environ['GITHUB_RUN_ID']}")
        with tempfile.TemporaryDirectory(prefix="codex-final-input-") as temp:
            metadata = materialize(api, repo, pull, source, Path(temp) / "subject")
            return workflow_codex.current_evidence(api, repo, pull, metadata, source, native)
    raise ControlError("unclassified-review-route")


def normal_approval_required(pull, repo, route, security=None):
    """Only Source determines whether an independently verified route needs approval."""
    from workflow_collection_release import normal_release
    return route == "promotion" or (route == "codex" and security is None and normal_release(pull, repo))


def output(name, value):
    require(re.fullmatch(r"[a-z_]+", name) and "\n" not in str(value), "output-shape")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as file:
        file.write(f"{name}={value}\n")


def reserve_or_defer(api, repo, pull, source, native, operation, step):
    try:
        reserve_request(api, repo, pull, source, native["id"], native["run_attempt"])
    except SupplementaryDeferred as deferred:
        from workflow_supplementary_deferral import emit
        emit(repo, pull, source, operation, native, step, deferred)
        return False
    except ControlError as error:
        # Recovery's own exact history check can encounter the same late
        # follower before the shared candidate audit. It has made no request.
        if repo != "ltn-it/ansible-collection-supplementary" or str(error) != "recovery-stale-native-generation":
            raise
        later = supplementary_defer_generation(api, repo, pull, native)
        require(later, "supplementary-recovery-follower-no-longer-assignable")
        from workflow_supplementary_deferral import emit
        emit(repo, pull, source, operation, native, step, SupplementaryDeferred(later))
        return False
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("classify", "review", "finalize", "funding-generation", "request-copilot", "prepare-codex", "reserve-codex", "verify-codex", "website-history-access"))
    args = parser.parse_args()
    if args.operation == "website-history-access":
        from workflow_website_transition import preflight_edit_history

        preflight_edit_history()
        return
    api = API()
    repo = os.environ["GITHUB_REPOSITORY"]
    require(re.fullmatch(r"ltn-it/[A-Za-z0-9_.-]+", repo), "consumer-repository")
    source_sha = source_identity(json.loads(os.environ["NATIVE_JOB"]))
    current_repository(api, repo)
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    native = api.call(f"repos/{repo}/actions/runs/{os.environ['GITHUB_RUN_ID']}")
    require(native_required(native, repo), "only-native-ruleset-workflow-may-authorize")
    number = event.get("pull_request", {}).get("number")
    require(type(number) is int and number > 0, "pull-event-required")
    pull = live_pull(api, repo, number)
    expected = binding(pull)
    record = None
    if args.operation != "classify":
        if args.operation == "finalize":
            record = operation_record(api, repo, native, source_sha)
            expected = record["binding"]
        else:
            record = json.loads(Path("control-operation.json").read_bytes())
            require(record.get("version") == 1 and record.get("source_sha") == source_sha, "operation-source-drift")
            expected = record["binding"]
        live_pull(api, repo, number, expected)
    require(pull["head"]["sha"] == event["pull_request"]["head"]["sha"]
            and pull["base"]["sha"] == event["pull_request"]["base"]["sha"], "stale-event")
    config = policy(api, repo, pull["base"]["sha"], source_sha, pull=pull)
    security = None
    if config.get("security_profile"):
        from workflow_security_profile import authorize
        security = authorize(api, repo, pull, config)
    route = classify(pull, repo, security=security)
    approval_required = normal_approval_required(pull, repo, route, security)
    normal_collection = approval_required and route == "codex"
    security_summary = security.summary() if security is not None else None
    operation = {"version": 1, "source_sha": source_sha, "binding": expected}
    if security_summary is not None:
        operation["security"] = security_summary
    if record is not None:
        require(record.get("security") == security_summary, "security-operation-proof-drift")
    snapshot = canonical(operation)
    require(len(snapshot) <= MAX_OPERATION_BYTES, "operation-snapshot-size-before-funding")
    if args.operation == "classify":
        if approval_required:
            normal_environment(api, repo)
            prior = previous_approval(api, repo, pull, source_sha, normal_collection=normal_collection)
            output("approval_needed", "false" if prior else "true")
            if normal_collection:
                from workflow_collection_release import approval_purpose
                purpose = approval_purpose(pull, repo, native["id"], native["run_attempt"])
                summary = os.environ.get("GITHUB_STEP_SUMMARY")
                if summary:
                    with open(summary, "a", encoding="utf-8") as file:
                        file.write("\nNormal Collection Main approval must use this first comment line:\n\n`"
                                   + purpose + "`\n\nA review-recovery budget decision grants no release approval.\n")
        else:
            output("approval_needed", "false")
        request_needed = False
        if route == "copilot" and identity(pull["user"]) in FUNDED_COPILOT_AUTHORS and current_copilot_review(api, repo, pull) is None:
            request_needed = (copilot_request_owner(api, repo, pull) == "common"
                              and not copilot_delivery_pending(api, repo, pull))
            if request_needed:
                import workflow_funding
                require(workflow_funding.finalized(api, repo, pull, native, event), "head-not-finalized-for-funded-review")
        output("request_needed", "true" if request_needed else "false")
        Path("control-operation.json").write_bytes(snapshot)
        output("route", route)
        output("base", pull["base"]["sha"])
        output("head", pull["head"]["sha"])
        return
    if args.operation == "funding-generation":
        deferred = route in {"copilot", "codex"} and supplementary_defer_generation(api, repo, pull, native)
        output("deferred", "true" if deferred else "false")
        return
    if args.operation == "request-copilot":
        require(route == "copilot" and identity(pull["user"]) in FUNDED_COPILOT_AUTHORS, "funded-author-not-allowed")
        require(copilot_request_owner(api, repo, pull) == "common", "website-adoption-legacy-request-owner")
        require(current_copilot_review(api, repo, pull) is None, "current-head-already-reviewed")
        if copilot_delivery_pending(api, repo, pull):
            return
        import workflow_funding
        require(workflow_funding.finalized(api, repo, pull, native, event), "head-not-finalized-for-funded-review")
        if not reserve_or_defer(api, repo, pull, source_sha, native, operation, "Request current Copilot review"):
            return
        if current_copilot_review(api, repo, pull) is not None:
            return
        if copilot_delivery_pending(api, repo, pull):
            return
        live_pull(api, repo, number, expected)
        api.call(f"repos/{repo}/pulls/{number}/requested_reviewers", method="POST", data={"reviewers": [COPILOT]})
        return
    if args.operation == "prepare-codex":
        require(route == "codex", "codex-identity-required")
        import workflow_codex
        import workflow_funding
        from workflow_proofs import read_native_json
        directory = Path("exact-revision-review")
        metadata = read_native_json(directory / "review-metadata.json", 1_000_000)
        replay = workflow_codex.prepare(api, repo, pull, metadata, source_sha, directory)
        if not replay:
            require(workflow_funding.finalized(api, repo, pull, native, event), "head-not-finalized-for-funded-review")
        output("replay", "true" if replay else "false")
        return
    if args.operation == "reserve-codex":
        require(route == "codex", "codex-identity-required")
        import workflow_funding
        require(workflow_funding.finalized(api, repo, pull, native, event), "head-not-finalized-for-funded-review")
        if not reserve_or_defer(api, repo, pull, source_sha, native, operation, "Reserve protected Codex request"):
            return
        live_pull(api, repo, number, expected)
        return
    if args.operation == "verify-codex":
        require(route == "codex", "codex-identity-required")
        import workflow_codex
        from workflow_proofs import read_native_json
        directory = Path("exact-revision-review")
        metadata = read_native_json(directory / "review-metadata.json", 1_000_000)
        require(metadata.get("base_sha") == expected["base"] and metadata.get("head_sha") == expected["head"]
                and metadata.get("repository") == repo and metadata.get("pull_request") == number,
                "codex-current-subject-binding")
        record = read_native_json(directory / "provider-native.json", MAX_PROOF_BYTES)
        path = directory / "provider-response.bin"
        import bounded_review_transport as transport
        require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= transport.MAX_RESPONSE_BYTES,
                "codex-current-wire-bound")
        workflow_codex.validate_record(record, path.read_bytes(), metadata, source_sha)
        live_pull(api, repo, number, expected)
        print("Protected actual model response and complete native request receipt verified.")
        return
    if args.operation == "review":
        require(route != "codex", "codex-job-required")
        review = None
        if route == "copilot":
            review = copilot_review_evidence(api, repo, pull, config)
        elif route == "renovate":
            review = check_renovate(api, repo, pull)
        elif route == "promotion":
            review = promotion_ingress(api, repo, pull, config)
        elif route == "ancestry":
            review = ancestry_evidence(api, repo, pull, config)
        elif route == "distribution":
            review = distribution_evidence(api, repo, pull, config)
        else:
            raise ControlError("unclassified-review-route")
        require(len(canonical(review)) <= MAX_PROOF_BYTES, "native-proof-resource-bound")
        live_pull(api, repo, number, expected)
        # Native job is the authoritative result; no synthetic successful check.
        print(f"Verified {route} for exact current revision; native evidence retained.")
        return
    require(os.environ.get("COMMON_QUALITY_RESULT") == "success", "source-common-quality-not-successful")
    if repo == "ltn-it/ansible-collection-supplementary":
        require(os.environ.get("REVIEW_DEFERRED") != "true", "deferred-invocation-cannot-produce-acceptance")
        require(os.environ.get("REVIEW_RESULT") in {"success", "skipped"}, "supplementary-review-job-not-successful")
    authorization = None
    if route == "codex":
        require(os.environ.get("REVIEW_RESULT") in {"success", "skipped"}, "codex-review-job-not-successful")
    if approval_required:
        normal_environment(api, repo)
        permitted = {"success"} if normal_collection else {"success", "skipped"}
        require(os.environ.get("APPROVAL_RESULT") in permitted,
                "normal-main-approval-rejected-or-unavailable")
        if os.environ.get("APPROVAL_RESULT") == "success":
            approval_run = int(os.environ["GITHUB_RUN_ID"])
        else:
            approval_run = previous_approval(api, repo, pull, source_sha, normal_collection=normal_collection)
            require(approval_run is not None, "native-human-approval-required")
        if normal_collection:
            from workflow_collection_release import native_approval as collection_approval
            decision = collection_approval(api, repo, pull, source_sha, approval_run,
                                           expected_attempt=int(os.environ["GITHUB_RUN_ATTEMPT"]))
        else:
            decision = native_approval(api, repo, approval_run)
        authorization = {"run": approval_run, "approval": decision}
        if route == "promotion":
            promotion_ingress(api, repo, pull, config)
    for observation in range(80):
        live_pull(api, repo, number, expected)
        try:
            check_quality(api, repo, pull, config)
            break
        except ControlError as error:
            if str(error) not in {"quality-check-missing-or-ambiguous", "quality-pending"} or observation == 79:
                raise
            time.sleep(15)
    current = live_pull(api, repo, number, expected)
    signal = validate_signal(api, repo, current)
    conversation_guard = native_conversation_guard(api, repo, current)
    evidence = verify_existing_route(api, repo, current, config, route, signal=signal)
    live_pull(api, repo, number, expected)
    if security_summary is not None:
        from workflow_security_profile import authorize
        final_security = authorize(api, repo, current, config)
        require(final_security is not None and final_security.summary() == security_summary,
                "security-current-proof-drift")
    if normal_collection:
        require(collection_approval(api, repo, current, source_sha, approval_run,
                                    expected_attempt=int(os.environ["GITHUB_RUN_ATTEMPT"])) == authorization["approval"],
                "collection-main-approval-decision-drift")
    # All signal, route, security and approval acquisition is finished. This is
    # one strict publication fence, not a second readiness/retry budget. Keep
    # subsequent work local and bind generated coverage to these fresh records.
    current = live_pull(api, repo, number, expected)
    quality_proof = check_quality(api, repo, current, config)
    if route == "copilot":
        complete_generated_lock_quality(evidence, config, quality_proof, current)
    result = {"version": 1, "source_sha": source_sha, "binding": expected, "route": route,
                       "evidence": evidence, "authorization": authorization,
                       "native_conversation_guard": conversation_guard}
    if security_summary is not None:
        result["security"] = security_summary
    proof = canonical(result)
    require(len(proof) <= MAX_PROOF_BYTES, "native-proof-resource-bound")
    Path("control-proof.json").write_bytes(proof)
    print("Protected current-revision control passed.")


if __name__ == "__main__":
    try:
        main()
    except (ControlError, KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"Protected control blocked: {type(error).__name__}: {error if isinstance(error, ControlError) else 'required evidence unavailable'}", file=sys.stderr)
        raise SystemExit(1) from None
