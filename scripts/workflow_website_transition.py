"""Source-owned initial policy for the commissioned Website transition.

This module cannot select its own Required Workflow, change protection or grant
review/merge acceptance. Native selection and the complete continuation proof
remain independent requirements. Private code and evidence are never embedded.
"""

import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from datetime import datetime
from pathlib import Path

from workflow_control import (
    API,
    AUTHORIZED_OPERATORS,
    ControlError,
    identity,
    require,
    sha,
)

REPOSITORY = "ltn-it/website"
REPOSITORY_ID = 1182126063
BASE = "75019c1b35bfd551d1e8cbbe63025adedf7b8bdb"
HEAD = "06de5f2b27cfd89e8aeb885fc9e600cb78b7a4bc"
TREE = "4adf9ac7fe65f2e9db1818c5cd89fc527bfdcb34"
REVIEW = 6509310874
SERVICE_RUN = 51819401543
OWNER = ("litroc", 76040632, "User")
FEATURE = "fix/rep60-promotion-evidence-lifecycle"
ADOPTION_BRANCH = "fix/g07-website-common-adoption"
SOURCE_REPOSITORY = "ltn-it/shared-assets-lit"
DESCRIPTOR = Path(__file__).resolve().parents[1] / ".lit/website-develop-admission.json"
IMAGE = "quay.io/l-it/ee-wunder-devtools-ubi9:v1.18.2@sha256:58955457d3410706520f34fa7ea9823d5650aa4844c562cd5c0107024d825711"
RUNTIME_FILES = frozenset({"scripts/website691_continuation.py", "scripts/website-main-review.py",
                           "scripts/website-namespace-bootstrap.py", "scripts/website-native-review.py"})
QUALITY = [
    {"workflow": ".github/workflows/repository-quality.yml", "job": "repository / quality"},
    {"workflow": ".github/workflows/astro-foundation.yml", "job": "astro / check and build"},
    {"workflow": ".github/workflows/website-delivery.yml", "job": "delivery / full quality and immutable artifact"},
]


def initial_subject(repo, base, pull):
    return repo == REPOSITORY and base == BASE


def wait_quality(api, repo, pull, config, *, seconds=2400, clock=time.monotonic, sleep=time.sleep):
    """Bound model-free pilot readiness inside the existing 55-minute job.

    Waiting here leaves the existing 25-minute final gate for its actual proof,
    without changing either deadline
    or repeating a review. A queued newer run cannot hide behind an old success.
    """
    from workflow_control import binding, check_quality, live_pull
    if not (initial_subject(repo, pull.get("base", {}).get("sha"), pull)
            or adoption_subject(api, repo, pull.get("base", {}).get("sha"), pull)):
        return
    expected, deadline = binding(pull), clock() + seconds
    while True:
        require(clock() < deadline, "website-readiness-deadline")
        live_pull(api, repo, pull["number"], expected)
        try:
            check_quality(api, repo, pull, config)
        except ControlError as error:
            if str(error) not in {"quality-check-missing-or-ambiguous", "quality-pending"}:
                raise
        else:
            require(clock() < deadline, "website-readiness-deadline")
            return True
        remaining = deadline - clock()
        require(remaining > 0, "website-readiness-deadline")
        sleep(min(15, remaining))


def adoption_subject(api, repo, base, pull):
    if repo != REPOSITORY or base == BASE:
        return False
    commit = api.call(f"repos/{REPOSITORY}/git/commits/{sha(base)}")
    require(commit.get("sha") == base and type(commit.get("parents")) is list
            and all(type(parent) is dict and type(parent.get("sha")) is str for parent in commit["parents"]),
            "website-adoption-native-base")
    if ([parent["sha"] for parent in commit["parents"]] != [BASE, HEAD]
            or commit.get("tree", {}).get("sha") != TREE):
        return False
    previous = api.call(f"repos/{REPOSITORY}/pulls/691")
    require(previous.get("number") == 691 and previous.get("state") == "closed"
            and previous.get("merged") is True and previous.get("merge_commit_sha") == base
            and previous.get("base", {}).get("sha") == BASE and previous.get("head", {}).get("sha") == HEAD
            and identity(previous.get("user", {})) == OWNER and identity(previous.get("merged_by", {})) == OWNER,
            "website-adoption-exact-accepted-predecessor")
    require(type(pull) is dict and pull.get("number") != 691
            and identity(pull.get("user", {})) in AUTHORIZED_OPERATORS
            and pull.get("base", {}).get("sha") == base and pull.get("base", {}).get("ref") == "develop"
            and pull.get("head", {}).get("ref") == ADOPTION_BRANCH,
            "website-adoption-fixed-followup")
    sha(pull.get("head", {}).get("sha"))
    return True


def retained_review(repo, pull, result):
    """The fixed pilot can reuse Review 17 but never fund Review 18.

    The normal Copilot reader must independently authenticate the delivered
    result before this additional budget/identity guard. This guard grants no
    receipt continuation, metadata signal, workflow selection or merge.
    """
    if not initial_subject(repo, pull.get("base", {}).get("sha"), pull):
        return result
    require(pull.get("number") == 691 and pull.get("head", {}).get("sha") == HEAD
            and result is not None and result.get("id") == REVIEW
            and result.get("head") == HEAD and result.get("service_run") == SERVICE_RUN,
            "website-initial-retained-review-required-no-new-request")
    return result


def descriptor():
    value = json.loads(DESCRIPTOR.read_bytes())
    require(value.get("version") == 1 and value.get("repository") == REPOSITORY
            and value.get("repository_id") == REPOSITORY_ID and value.get("branch") == "develop"
            and value.get("initial") == {"number": 691, "base": BASE, "head": HEAD},
            "website-source-descriptor-subject")
    runtime = value.get("runtime")
    require(type(runtime) is dict and set(runtime) == {"repository", "revision", "files"}
            and runtime["repository"] == SOURCE_REPOSITORY and type(runtime["files"]) is dict
            and set(runtime["files"]) == RUNTIME_FILES, "website-source-runtime-closure")
    sha(runtime["revision"])
    require(all(type(pin) is str and re.fullmatch(r"[0-9a-f]{64}", pin)
                for pin in runtime["files"].values()), "website-source-runtime-pins")
    require(value.get("normal") == {"quality": QUALITY, "signal": ".github/workflows/review-events.yml",
                                   "receiver": ".github/workflows/delivery-operations.yml"},
            "website-source-normal-contract")
    return value


class SourceRead(API):
    """The existing App token is Contents:read for this one private Source."""

    def call(self, path, *, method="GET", data=None):
        match = re.fullmatch(rf"repos/{SOURCE_REPOSITORY}/contents/(scripts/[A-Za-z0-9_.-]+\.py)\?ref=([0-9a-f]{{40}})", path)
        require(method == "GET" and data is None and match is not None and match[1] in RUNTIME_FILES,
                "website-source-read-only-scope")
        token = os.environ.get("WEBSITE_SOURCE_READ_TOKEN")
        require(bool(token), "website-source-read-token-missing")
        environment = dict(os.environ, GH_TOKEN=token)
        response = subprocess.run(["gh", "api", "--method", "GET", path], env=environment,
                                  capture_output=True, timeout=60, check=False)
        require(response.returncode == 0 and len(response.stdout) <= 1_000_000,
                "website-source-read-unavailable")
        return json.loads(response.stdout)


def consumer_environment():
    token = os.environ.get("WEBSITE_CONSUMER_READ_TOKEN")
    require(bool(token), "website-consumer-read-token-missing")
    environment = dict(os.environ, GH_TOKEN=token)
    for name in ("GITHUB_TOKEN", "WEBSITE_SOURCE_READ_TOKEN", "WEBSITE_CONSUMER_READ_TOKEN", "WEBSITE_HISTORY_READ_TOKEN"):
        environment.pop(name, None)
    return environment


def preflight_edit_history():
    """Probe one fixed private field; no acceptance, Source load or history shortcut."""
    environment = consumer_environment()
    require(os.environ.get("GITHUB_REPOSITORY") == REPOSITORY
            and os.environ.get("GITHUB_REPOSITORY_ID") == str(REPOSITORY_ID)
            and os.environ.get("GITHUB_EVENT_NAME") == "pull_request", "website-history-access-subject")
    try:
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    except (OSError, KeyError, ValueError) as error:
        raise ControlError("website-history-access-subject") from error
    pull = event.get("pull_request") if type(event) is dict else None
    require(type(pull) is dict and pull.get("number") == 691
            and type(pull.get("base")) is dict and pull["base"].get("sha") == BASE
            and type(pull.get("head")) is dict and pull["head"].get("sha") == HEAD,
            "website-history-access-subject")
    query = ('query { repository(owner:"ltn-it",name:"website") { databaseId '
             'pullRequest(number:691) { number baseRefOid headRefOid '
             'userContentEdits(first:1) { totalCount pageInfo { hasNextPage endCursor } '
             'nodes { editedAt deletedAt } } } } }')
    try:
        response = subprocess.run(["gh", "api", "--hostname", "github.com", "graphql", "--method", "POST", "-f", "query=" + query],
                                  env=environment, capture_output=True, timeout=60, check=False)
        require(type(response.stdout) is bytes and 0 < len(response.stdout) <= 65_536,
                "website-history-access-unavailable")
        value = json.loads(response.stdout)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise ControlError("website-history-access-unavailable") from error
    require(type(value) is dict, "website-history-access-unavailable")
    errors = value.get("errors", [])
    require(type(errors) is list, "website-history-access-unavailable")
    if errors:
        permission = {"FORBIDDEN", "UNAUTHORIZED", "UNAUTHENTICATED"}
        require(not any(type(error) is dict and (type(error.get("type")) is str and error["type"] in permission
                        or type(error.get("extensions")) is dict
                        and type(error["extensions"].get("code")) is str and error["extensions"]["code"] in permission)
                        for error in errors), "website-history-access-permission")
        raise ControlError("website-history-access-unavailable")
    require(response.returncode == 0, "website-history-access-unavailable")
    data = value.get("data")
    repository = data.get("repository") if type(data) is dict else None
    pull = repository.get("pullRequest") if type(repository) is dict else None
    require(type(repository) is dict and repository.get("databaseId") == REPOSITORY_ID
            and type(pull) is dict and pull.get("number") == 691
            and pull.get("baseRefOid") == BASE and pull.get("headRefOid") == HEAD,
            "website-history-access-unavailable")
    history = pull.get("userContentEdits")
    require(type(history) is dict and type(history.get("totalCount")) is int and history["totalCount"] >= 0
            and type(history.get("nodes")) is list
            and len(history["nodes"]) == min(1, history["totalCount"])
            and all(type(node) is dict and type(node.get("editedAt")) is str
                    and (node.get("deletedAt") is None or type(node["deletedAt"]) is str) for node in history["nodes"])
            and type(history.get("pageInfo")) is dict
            and history["pageInfo"].get("hasNextPage") is (history["totalCount"] > 1),
            "website-history-access-unavailable")
    print("Fixed Website edit-history field readable; no acceptance or proof generated.")


def evidence(api, repo, pull, *, additional_quality, command_transform=None,
             delivery_failure_plan=False):
    """Read the pinned private result; a failure plan never grants acceptance."""
    if not initial_subject(repo, pull.get("base", {}).get("sha"), pull):
        return None
    require(type(delivery_failure_plan) is bool and (not delivery_failure_plan or additional_quality is False),
            "website-failure-plan-mode")
    environment = consumer_environment()
    require(bool(os.environ.get("WEBSITE_HISTORY_READ_TOKEN")), "website-history-read-token-missing")
    policy(api, repo, BASE, None, pull)
    value = descriptor()
    source = value["runtime"]
    reader = SourceRead()
    with tempfile.TemporaryDirectory(prefix="website-private-source-") as temporary:
        directory = Path(temporary)
        (directory / "scripts").mkdir(mode=0o700)
        for path, pin in source["files"].items():
            raw = reader.file(SOURCE_REPOSITORY, path, source["revision"])
            require(0 < len(raw) <= 250_000 and hashlib.sha256(raw).hexdigest() == pin,
                    "website-private-source-bytes")
            (directory / path).write_bytes(raw)
        root = Path(__file__).resolve().parents[1]
        cidfile = directory / "worker.cid"
        command = ["docker", "run", "-i", "--cidfile", str(cidfile), "--rm", "--read-only", "--network=bridge", "--cap-drop=ALL",
                   "--security-opt=no-new-privileges", "--cpus=2", "--memory=768m", "--pids-limit=64",
                   "--user", f"{os.getuid()}:{os.getgid()}", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777",
                   "--env", "GH_TOKEN", "--env", "GH_CONFIG_DIR=/tmp/gh", "--env", "PYTHONDONTWRITEBYTECODE=1",
                   "--mount", f"type=bind,src={directory},dst=/private,readonly",
                   "--mount", f"type=bind,src={root}/scripts,dst=/common/scripts,readonly",
                   "--entrypoint", "python3", IMAGE, "-I", "-B", "/common/scripts/workflow_website_runtime.py",
                   "--runtime", "/private", "--repository", REPOSITORY, "--number", "691", "--history-relay"]
        if additional_quality:
            command.append("--additional-quality")
        elif delivery_failure_plan:
            command.append("--delivery-failure-plan")
        # The provider issues this bearer with read-only Website permissions.
        # Never inherit the host funding/source bearers into this process boundary.
        from workflow_website_runtime import (
            failure_summary,
            run_private,
            transformed_command,
        )
        try:
            result = run_private(transformed_command(command, command_transform), environment, cidfile)
        except (OSError, ValueError, TypeError, subprocess.SubprocessError):
            raise ControlError("website-private-native-continuation-unavailable") from None
        if result.returncode != 0 or not 0 < len(result.stdout) <= 100_000:
            error = ControlError("website-private-native-continuation-unavailable")
            error.private_diagnostic = failure_summary(result)
            print(json.dumps(error.private_diagnostic, sort_keys=True), flush=True)
            raise error
        try:
            proof = json.loads(result.stdout)
        except ValueError as error:
            raise ControlError("website-private-native-result-malformed") from error
    kind = "website691-product-quality-resume-plan" if delivery_failure_plan else "website691-native-continuation"
    require(proof.get("version") == 1 and proof.get("kind") == kind
            and proof.get("repository_id") == REPOSITORY_ID and proof.get("base") == BASE
            and proof.get("head") == HEAD and proof.get("review_id") == REVIEW,
            "website-private-native-result-subject")
    if delivery_failure_plan:
        previous = proof.get("prior_continuation")
        require(type(proof.get("version")) is int
                and proof.get("authorizes_native_execution") is False
                and proof.get("quality_accepted") is False
                and type(previous) is dict
                and type(previous.get("version")) is int
                and all(previous.get(key) == value for key, value in {
                    "version": 1, "kind": "website691-native-continuation", "repository_id": REPOSITORY_ID,
                    "base": BASE, "head": HEAD, "review_id": REVIEW}.items())
                and type(proof.get("delivery_failure")) is dict and proof["delivery_failure"],
                "website-failure-plan-not-acceptance")
    return {**proof, "runtime_revision": source["revision"], "runtime_files": source["files"]}


def attach_evidence(api, repo, pull, result, *, initial_proof=None):
    if not initial_subject(repo, pull.get("base", {}).get("sha"), pull):
        return result
    proof = initial_proof if initial_proof is not None else evidence(api, repo, pull, additional_quality=False)
    require(type(proof) is dict and proof.get("kind") == "website691-native-continuation"
            and proof.get("base") == BASE and proof.get("head") == HEAD,
            "website-protected-native-continuation-required")
    return {**retained_review(repo, pull, result), "website691_continuation": proof}


def selected_source(api):
    rules = api.call(f"repos/{REPOSITORY}/rules/branches/develop")
    require(type(rules) is list, "website-common-native-rule-shape")
    sources = []
    for rule in rules:
        require(type(rule) is dict, "website-common-native-rule-shape")
        if rule.get("type") != "workflows":
            continue
        if (rule.get("ruleset_source_type"), rule.get("ruleset_source")) != ("Organization", "ltn-it"):
            continue
        parameters = rule.get("parameters")
        require(type(parameters) is dict and type(parameters.get("workflows")) is list
                and all(type(item) is dict for item in parameters["workflows"]),
                "website-common-native-workflow-shape")
        for item in parameters["workflows"]:
            if (item.get("repository_id") == 1112629689
                    and item.get("path") == ".github/workflows/change-control-required.yml"):
                require(item.get("ref") == "refs/heads/main", "website-common-native-source-ref")
                sources.append(sha(item.get("sha")))
    require(len(sources) == 1, "website-common-native-source-missing-or-ambiguous")
    return sources[0]


def completed_core_jobs(api, pull, run, native, source_sha):
    """Resolve the Website pilot's real pre-merge jobs, including carried jobs.

    The public native checker owns historical closure exceptions. Its selected
    successful attempt is the cutoff; later qualified failures remain failures.
    No locator, old Ready flag or overall conclusion substitutes for a job.
    """
    from workflow_control import digest, native_jobs, native_required, source_identity
    names = ("Source common quality", "Protected current revision", "Current revision review")
    fields = ("id", "run_id", "run_attempt", "name", "head_sha", "status", "conclusion",
              "check_run_url", "completed_at")
    association_fields = tuple(field for field in fields if field != "run_attempt")
    endpoint = f"repos/{REPOSITORY}/actions/runs/{native['run']}"
    attempt = native["attempt"]
    def before_merge(value):
        require(type(value) is str and value.endswith("Z"), "website-common-native-timestamp")
        return datetime.fromisoformat(value.replace("Z", "+00:00")) <= datetime.fromisoformat(pull["merged_at"].replace("Z", "+00:00"))
    def origin(value, number):
        require(value.get("id") == native["run"] and value.get("run_attempt") == number
                and value.get("head_sha") == HEAD and value.get("event") == "pull_request"
                and value.get("status") == "completed" and value.get("workflow_id") == run.get("workflow_id")
                and value.get("repository", {}).get("id") == REPOSITORY_ID
                and native_required(value, REPOSITORY), "website-common-core-attempt-origin")
        rows = value.get("pull_requests")
        require(type(rows) is list, "website-common-core-pull-association")
        if rows:
            associations = [item for item in rows if item.get("number") == 691]
            require(len(associations) == 1 and associations[0].get("head", {}).get("sha") == HEAD
                    and associations[0].get("base", {}).get("sha") == BASE,
                    "website-common-core-pull-association")
        else:
            # The public checker has already authenticated the merged pull's
            # operation/proof binding. GitHub may omit closed associations;
            # the same exact native run/attempt is still mandatory here.
            require(pull.get("merged") is True and pull.get("state") == "closed",
                    "website-common-core-pull-association")
    require(type(attempt) is int and attempt > 0 and native.get("source_sha") == sha(source_sha),
            "website-common-core-native-reference")
    origin(run, attempt)
    require(run.get("conclusion") == "success" and before_merge(run.get("updated_at")),
            "website-common-premerge-complete-native-jobs")
    current = native_jobs(api, REPOSITORY, run)
    latest = api.call(endpoint)
    require(type(latest.get("run_attempt")) is int and latest["run_attempt"] >= attempt,
            "website-common-core-latest-attempt")
    origin(latest, latest["run_attempt"])
    if latest["run_attempt"] == attempt:
        require(latest.get("conclusion") == "success" and before_merge(latest.get("updated_at")),
                "website-common-core-latest-attempt")
    locator_path = endpoint + "/jobs?filter=latest"
    if latest["run_attempt"] > attempt:
        ignored = native.get("post_merge_failed_attempts")
        require(type(ignored) is list and ignored
                and {item.get("attempt") for item in ignored} == set(range(attempt + 1, latest["run_attempt"] + 1)),
                "website-common-core-unqualified-later-attempt")
        # A global latest view includes the real later closure failure, which
        # the public checker has separately authenticated. Locate the selected
        # attempt's predecessors in the complete native history instead.
        locator_path = endpoint + "/jobs?filter=all"
    located = api.pages(locator_path, "jobs")
    actual_jobs = {}

    def resolve(rows, ceiling, reason):
        require(type(rows) is list and all(type(item) is dict and type(item.get("id")) is int and item["id"] > 0
                and item.get("run_id") == run["id"] and type(item.get("run_attempt")) is int
                and 0 < item["run_attempt"] <= ceiling and item.get("head_sha") == HEAD
                and item.get("status") == "completed" for item in rows)
                and len({item["id"] for item in rows}) == len(rows), reason)
        resolved = []
        for item in rows:
            if item.get("name") not in names:
                continue
            if item["id"] not in actual_jobs:
                actual_jobs[item["id"]] = api.call(f"repos/{REPOSITORY}/actions/jobs/{item['id']}")
            actual = actual_jobs[item["id"]]
            # Native LISTs can tag carried jobs with the association's attempt.
            # Only the actual job endpoint defines the execution's origin.
            require(all(actual.get(field) == item.get(field) for field in association_fields)
                    and type(actual.get("run_attempt")) is int
                    and 0 < actual["run_attempt"] <= item["run_attempt"], reason)
            resolved.append(actual)
        return resolved

    resolved_located = resolve(located, latest["run_attempt"], "website-common-core-locator-origin")
    resolved_current = resolve(current, attempt, "website-common-core-current-membership")
    observations, core, origins = [], [], {}
    for name in names:
        candidates = [item for item in resolved_located if item.get("name") == name and item["run_attempt"] <= attempt]
        require(candidates, "website-common-core-job-missing")
        newest = max(item["run_attempt"] for item in candidates)
        matches = [item for item in candidates if item["run_attempt"] == newest]
        require(len(matches) == 1, "website-common-core-job-ambiguous")
        actual = matches[0]
        require(actual.get("status") == "completed" and actual.get("conclusion") == "success"
                and before_merge(actual.get("completed_at")), "website-common-core-job-not-successful-before-merge")
        members = [item for item in resolved_current if item.get("name") == name]
        require(len(members) <= 1 and (newest != attempt or len(members) == 1)
                and (not members or all(members[0].get(key) == actual.get(key) for key in fields)),
                "website-common-core-current-association")
        if name == "Current revision review":
            require(newest == attempt and actual["id"] == native["job"], "website-common-core-current-gate")
        if newest not in origins:
            original = api.call(endpoint + f"/attempts/{newest}")
            origin(original, newest)
            originals = native_jobs(api, REPOSITORY, original)
            canonical_originals = resolve(originals, newest, "website-common-core-original-membership")
            origins[newest] = {"run": original, "jobs": originals, "resolved": canonical_originals}
        original_members = [item for item in origins[newest]["resolved"]
                            if item.get("name") == name and item["run_attempt"] == newest]
        require(len(original_members) == 1 and all(original_members[0].get(key) == actual.get(key) for key in fields),
                "website-common-core-original-job-missing")
        match = re.fullmatch(r"https://api\.github\.com/repos/ltn-it/website/check-runs/([1-9][0-9]*)",
                             actual.get("check_run_url", ""))
        require(match is not None, "website-common-core-check-locator")
        check_id = int(match[1])
        check = api.call(f"repos/{REPOSITORY}/check-runs/{check_id}")
        require(check.get("id") == check_id and check.get("head_sha") == HEAD
                and check.get("name") == name and check.get("app", {}).get("id") == 15368
                and check.get("status") == "completed" and check.get("conclusion") == "success"
                and check.get("details_url") == f"https://github.com/{REPOSITORY}/actions/runs/{run['id']}/job/{actual['id']}",
                "website-common-core-native-check")
        # Use the public Source identity contract on every provider-emitted
        # NATIVE_JOB environment record, bound to this actual check-run ID.
        log = api.native_job_log(REPOSITORY, actual["id"])
        clean = re.sub(r"(?m)^\ufeff?\d{4}-\d\d-\d\dT[^ ]+Z ", "", log)
        headers = list(re.finditer(r"(?m)^[ \t]+NATIVE_JOB: ", clean))
        require(headers, "website-common-core-native-source-missing")
        contexts = []
        for header in headers:
            try:
                context, _ = json.JSONDecoder().raw_decode(clean[header.end():])
            except ValueError as error:
                raise ControlError("website-common-core-native-source-malformed") from error
            require(type(context) is dict and context.get("check_run_id") == check_id
                    and source_identity(context) == source_sha, "website-common-core-native-source")
            contexts.append(context)
        core.append(actual)
        observations.append({"job": actual, "check": check, "source_context_sha256": digest(contexts)})
    return core, {"current": current, "latest": latest, "locator_path": locator_path, "located": located,
                  "origins": [origins[key] for key in sorted(origins)], "observations": observations}


def completed_premerge(api, repo, pull, *, source_sha, continuation):
    """The public Common definition owns its completed native proof schema.

    A trusted private Main loader selects this immutable public code from the
    actual external native rule. The consumer cannot nominate this source or
    turn the returned reference into a new review, approval or release.
    """
    from workflow_control import (
        artifact_record,
        binding,
        check_native_control,
        digest,
        native_conversation_guard,
    )
    require(repo == REPOSITORY and pull.get("number") == 691 and pull.get("merged") is True
            and pull.get("state") == "closed" and pull.get("base", {}).get("sha") == BASE
            and pull.get("head", {}).get("sha") == HEAD and identity(pull.get("merged_by", {})) == OWNER,
            "website-common-premerge-exact-merged-pilot")
    require(selected_source(api) == sha(source_sha), "website-common-premerge-external-source")
    current = api.call(f"repos/{REPOSITORY}/pulls/691")
    require(binding(current) == binding(pull) and current.get("merged") is True
            and current.get("merge_commit_sha") == pull.get("merge_commit_sha")
            and current.get("merged_at") == pull.get("merged_at")
            and identity(current.get("merged_by", {})) == OWNER, "website-common-premerge-live-merge")
    native = check_native_control(api, REPOSITORY, current, {"accepted_sources": [source_sha]})
    run = api.call(f"repos/{REPOSITORY}/actions/runs/{native['run']}/attempts/{native['attempt']}")
    jobs, core_observation = completed_core_jobs(api, current, run, native, source_sha)
    required = {"Source common quality", "Protected current revision", "Current revision review"}
    core = [job for job in jobs if job.get("name") in required]
    def instant(value):
        require(type(value) is str and value.endswith("Z"), "website-common-native-timestamp")
        return datetime.fromisoformat(value.replace("Z", "+00:00"))

    require(len(core) == len(required) and {job["name"] for job in core} == required
            and all(job.get("status") == "completed" and job.get("conclusion") == "success"
                    and instant(job.get("completed_at")) <= instant(current["merged_at"]) for job in core)
            and instant(run.get("updated_at")) <= instant(current["merged_at"]),
            "website-common-premerge-complete-native-jobs")
    proof = artifact_record(api, REPOSITORY, run, f"control-proof-{native['attempt']}", "control-proof.json")
    require(digest(proof) == native["proof_sha256"] and proof.get("route") == "copilot"
            and proof.get("source_sha") == source_sha and proof.get("authorization") is None,
            "website-common-premerge-proof-source-or-route")
    require(proof.get("native_conversation_guard") == native_conversation_guard(api, REPOSITORY, current),
            "website-common-premerge-conversation-guard")
    review = proof.get("evidence") or {}
    require(review.get("id") == REVIEW and review.get("service_run") == SERVICE_RUN
            and review.get("head") == HEAD, "website-common-premerge-retained-review")
    recorded = review.get("website691_continuation") or {}
    runtime = descriptor()["runtime"]
    require(recorded.get("runtime_revision") == runtime["revision"]
            and recorded.get("runtime_files") == runtime["files"], "website-common-premerge-private-runtime")
    original_keys = {"version", "repository_id", "base", "head", "tree", "review_id", "activation_run",
                     "activation_job", "historical_producer", "historical_policy_job", "artifact",
                     "original_history_sha256", "historical_source_revision"}
    require(type(continuation) is dict and recorded.get("kind") == "website691-native-continuation"
            and original_keys <= recorded.keys() and original_keys <= continuation.keys()
            and all(recorded[key] is not None and recorded[key] == continuation[key] for key in original_keys),
            "website-common-premerge-original-continuation")
    current_receipt, old_receipt = continuation.get("receipt") or {}, recorded.get("receipt") or {}
    receipt_keys = {"receipt", "producer", "attempt", "policy_job", "summary_sha256", "action"}
    require(receipt_keys <= current_receipt.keys() and receipt_keys <= old_receipt.keys()
            and all(old_receipt[key] is not None and old_receipt[key] == current_receipt[key] for key in receipt_keys),
            "website-common-premerge-current-publisher")
    _, final_core = completed_core_jobs(api, current, run, native, source_sha)
    require(final_core == core_observation, "website-common-premerge-core-drift")
    require(check_native_control(api, REPOSITORY, current, {"accepted_sources": [source_sha]}) == native,
            "website-common-premerge-native-generation-drift")
    require(selected_source(api) == source_sha, "website-common-premerge-selection-drift")
    return {"run": native["run"], "attempt": native["attempt"], "job": native["job"],
            "source_sha": source_sha, "proof_sha256": native["proof_sha256"],
            "head": HEAD, "route": "copilot", "completed_before_merge": True}


def policy(api, repo, base, source_sha, pull):
    """Return only a fixed Source-owned policy, never a candidate-supplied flag."""
    initial = initial_subject(repo, base, pull)
    adoption = adoption_subject(api, repo, base, pull) if not initial else False
    if not initial and not adoption:
        return None
    if initial:
        require(type(pull) is dict and pull.get("number") == 691
                and identity(pull.get("user", {})) == OWNER
                and pull.get("base", {}).get("ref") == "develop"
                and pull["base"].get("sha") == BASE
                and pull.get("head", {}).get("sha") == HEAD
                and pull["head"].get("ref") == FEATURE,
                "website-initial-policy-exact-subject")
    for side in ("base", "head"):
        subject_repo = pull[side].get("repo") or {}
        require(subject_repo.get("id") == REPOSITORY_ID
                and subject_repo.get("full_name") == REPOSITORY,
                "website-initial-policy-same-repository")
    current = api.call(f"repos/{REPOSITORY}")
    require(current.get("id") == REPOSITORY_ID and current.get("full_name") == REPOSITORY
            and current.get("private") is True and current.get("archived") is False
            and current.get("disabled") is False and current.get("default_branch") == "develop",
            "website-initial-policy-live-identity")
    branch = api.call(f"repos/{REPOSITORY}/branches/develop")
    require(branch.get("protected") is True and branch.get("commit", {}).get("sha") == base,
            "website-initial-policy-live-base")
    return {"version": 1, "repository": REPOSITORY, "mode": "enforce",
            "quality": [dict(item) for item in QUALITY], "accepted_sources": [],
            "distribution_sources": [], "artifact_publication": False}
