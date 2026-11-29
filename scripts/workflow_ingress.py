"""Historical ingress acceptance; never an open-change or failed-review fallback."""
from __future__ import annotations

import re
from datetime import datetime, timedelta

from workflow_control import (
    artifact_record,
    digest,
    identity,
    historical_binding_matches,
    native_jobs,
    native_required,
    operation_record,
    require,
    sha,
)

FINAL_STEP = "Enforce native review and quality on the still-current tuple"
CLASSIFY_STEP = "Classify protected current revision"
CLOSED = "Protected control blocked: ControlError: pull-not-reviewable"


def instant(value):
    require(type(value) is str and value.endswith("Z"), "ingress-timestamp-unavailable")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def reused_branch_locator(api, repo, pull, associations):
    """Authenticate a later branch alias; it never authenticates the old run.

    GitHub can replace a merged run's PR locator when Renovate reuses a branch.
    Only the original native operation and proof may bind that historical run.
    """
    require(pull.get("state") == "closed" and pull.get("merged") is True
            and pull.get("merge_commit_sha") and len(associations) == 1,
            "ingress-reused-branch-history-required")
    locator = associations[0]
    number = locator.get("number")
    require(type(number) is int and number > pull["number"],
            "ingress-reused-branch-locator")
    later = api.call(f"repos/{repo}/pulls/{number}")
    require(later.get("number") == number
            and identity(later.get("user", {})) == identity(pull["user"])
            and instant(later.get("created_at")) > instant(pull.get("merged_at")) + timedelta(seconds=1),
            "ingress-reused-branch-origin")
    for side in ("base", "head"):
        original, current, associated = pull[side], later.get(side, {}), locator.get(side, {})
        repository = current.get("repo") or {}
        sha(current.get("sha"))
        require((original.get("repo") or {}).get("full_name") == repo
                and repository.get("full_name") == repo
                and type(repository.get("id")) is int and repository["id"] > 0
                and (associated.get("repo") or {}).get("id") == repository["id"]
                and type(current.get("ref")) is str and current["ref"]
                and current["ref"] == original.get("ref") == associated.get("ref")
                and current.get("sha") == associated.get("sha"),
                "ingress-reused-branch-tuple")
    require(later["head"]["sha"] != pull["head"]["sha"],
            "ingress-reused-branch-distinct-head")


def merged_lifecycle(api, repo, pull, attempt):
    """Rule out draft/manual-closure errors without trusting runner clock skew."""
    started = instant(attempt.get("run_started_at"))
    events = api.pages(f"repos/{repo}/issues/{pull['number']}/events")
    merges = [event for event in events if event.get("event") == "merged"]
    require(len(merges) == 1 and merges[0].get("commit_id") == pull["merge_commit_sha"]
            and merges[0].get("created_at") == pull["merged_at"]
            and type(merges[0].get("id")) is int, "ingress-native-merge-event-required")
    merge = merges[0]
    closed = []
    for event in events:
        kind = event.get("event")
        if kind not in {"convert_to_draft", "converted_to_draft", "reopened", "closed"}:
            continue
        if instant(event.get("created_at")) < started:
            continue
        require(kind == "closed" and event.get("created_at") == pull["merged_at"]
                and type(event.get("id")) is int and event["id"] > merge["id"],
                "ingress-ambiguous-reviewability-history")
        closed.append(event["id"])
    require(len(closed) == 1, "ingress-native-merge-closure-required")
    return {"merge_event": merge["id"], "closed_event": closed[0]}


def normal_merge_parent(api, repo, revision, branch, repository_id):
    """Authenticate a two-parent native integration; dates never create lineage."""
    commit = api.call(f"repos/{repo}/git/commits/{sha(revision)}")
    require(commit.get("sha") == revision, "native-parent-commit-required")
    parents = [sha(parent.get("sha")) for parent in commit.get("parents", [])]
    require(len(parents) == 2 and len(set(parents)) == 2, "native-normal-merge-parents-required")
    associations = api.pages(f"repos/{repo}/commits/{revision}/pulls")
    matches = [item for item in associations if item.get("merge_commit_sha") == revision
               and item.get("base", {}).get("ref") == branch and item.get("merged_at")]
    require(len(matches) == 1, "native-parent-merge-association-required")
    number = matches[0].get("number")
    require(type(number) is int and number > 0, "native-parent-pull-required")
    pull = api.call(f"repos/{repo}/pulls/{number}")
    require(pull.get("number") == number and pull.get("state") == "closed" and pull.get("merged") is True
            and pull.get("merge_commit_sha") == revision and pull.get("base", {}).get("ref") == branch
            and [pull.get("base", {}).get("sha"), pull.get("head", {}).get("sha")] == parents
            and all(pull.get(side, {}).get("repo", {}).get("id") == repository_id for side in ("base", "head"))
            and pull.get("merged_at") == matches[0].get("merged_at"), "native-parent-base-head-drift")
    merged_by = pull.get("merged_by") or {}
    actor = identity(merged_by)
    require(type(actor[0]) is str and actor[0] and type(actor[1]) is int and actor[1] > 0
            and actor[2] in {"User", "Bot"}, "native-parent-merge-identity-required")
    events = api.pages(f"repos/{repo}/issues/{number}/events")
    merges = [event for event in events if event.get("event") == "merged"]
    require(len(merges) == 1 and identity(merges[0].get("actor", {})) == actor
            and merges[0].get("commit_id") == revision and merges[0].get("created_at") == pull.get("merged_at"),
            "native-parent-merge-actor-drift")
    # Reuse the established native merge/closure binding. This timestamp scopes
    # only that closure observation; it is not a fabricated review execution.
    lifecycle = merged_lifecycle(api, repo, pull, {"run_started_at": pull["merged_at"]})
    return {"commit": commit, "pull": pull, "lifecycle": lifecycle, "merged_at": pull["merged_at"]}


def paired_closure_jobs(jobs):
    """Admit only the observed classifier/finalizer closure topology."""
    expected = {"Protected current revision": "failure", "Source common quality": "success",
                "Current revision review": "failure", "Approve exact main promotion": "skipped"}
    require(len(jobs) == len(expected)
            and {job.get("name"): job.get("conclusion") for job in jobs} == expected,
            "ingress-failure-topology")
    protected = next(job for job in jobs if job["name"] == "Protected current revision")
    steps = protected.get("steps", [])
    names = [step.get("name") for step in steps]
    require(len(names) == len(set(names)) and names.count(CLASSIFY_STEP) == 1,
            "ingress-closure-classification-unavailable")
    following = steps[names.index(CLASSIFY_STEP) + 1:]
    required = {"Persist protected operation binding", "Request current Copilot review",
                "Reserve protected Codex request", "Protected exact-revision Codex review"}
    require(required <= {step.get("name") for step in following}
            and all(step.get("status") == "completed"
                    and (step.get("conclusion") in {"success", "skipped"}
                         if step.get("name") in {"Post Load immutable common source", "Complete job"}
                         else step.get("conclusion") == "skipped") for step in following),
            "ingress-closure-classification-effects")


def validation_534_copilot_closure(api, repo, pull, attempt, gate):
    """Recognize the single observed locator loss without accepting a failed review."""
    if (repo, pull.get("id"), pull.get("number"), pull.get("merge_commit_sha"), pull.get("merged_at")) != (
            "ltn-it/modulix-validation", 5548951640, 534, "73a1032f942fea69f14deb9c5185d6120d7c3201",
            "2026-11-29T08:26:44Z"):
        return False
    if (attempt["id"], attempt["run_attempt"], attempt["head_sha"], attempt["workflow_id"],
            gate["id"], gate["name"]) != (
            46242006479, 2, "a6353c76a2f8b46499af18a5eb48a9151aa7929d", 388059047,
            141282604500, "Current revision review"):
        return False
    origin = 1269461997
    if ((pull["base"]["ref"], pull["base"]["sha"], pull["base"]["repo"]["id"],
         pull["head"]["sha"], pull["head"]["repo"]["id"]) != (
            "develop", "e3c1042877bdce796e4b94dd98862e70402a94fa", origin, attempt["head_sha"], origin)
            or instant(attempt["run_started_at"]) >= instant(pull["merged_at"])):
        return False
    copilot = api.call(f"repos/{repo}/actions/runs/46242128043")
    return (
        (copilot.get("id"), copilot.get("workflow_id"), copilot.get("event"), copilot.get("path"),
         copilot.get("head_sha"), copilot.get("run_attempt"), copilot.get("status"), copilot.get("conclusion")) ==
        (46242128043, 314416134, "dynamic", "dynamic/agents/copilot-pull-request-reviewer",
         attempt["head_sha"], 1, "completed", "success")
        and identity(copilot["actor"]) == ("Copilot", 175728472, "Bot")
        and copilot["repository"]["id"] == copilot["head_repository"]["id"] == origin
        and copilot.get("pull_requests") == []
    )


def merged_attempt(api, repo, pull, latest):
    """Distinguish a real pre-merge pass from a later closure-only invalidation.

    No failed attempt is reclassified. Return the genuine native successful
    attempt and retain every excluded failed attempt as a failed audit record.
    All metadata snapshots must be byte-equivalent to the accepted operation.
    """
    require(pull.get("merged") is True and pull.get("state") == "closed"
            and pull.get("merge_commit_sha"), "ingress-protected-run-not-successful")
    merged = instant(pull.get("merged_at"))
    # GitHub truncates merged_at to seconds. The entire reported second is
    # ambiguous: a draft rejection could precede a merge within that second.
    after_merge = merged + timedelta(seconds=1)
    require(latest.get("status") == "completed" and latest.get("conclusion") == "failure"
            and type(latest.get("run_attempt")) is int and 1 < latest["run_attempt"] <= 100,
            "ingress-protected-run-not-successful")
    ignored, operations = [], []
    for version in range(latest["run_attempt"], 0, -1):
        attempt = api.call(f"repos/{repo}/actions/runs/{latest['id']}/attempts/{version}")
        require(attempt.get("id") == latest["id"] and attempt.get("run_attempt") == version
                and attempt.get("head_sha") == latest["head_sha"]
                and attempt.get("workflow_id") == latest["workflow_id"] and native_required(attempt, repo),
                "ingress-attempt-origin")
        require(attempt.get("status") == "completed", "ingress-attempt-still-pending")
        if attempt.get("conclusion") == "success":
            require(instant(attempt.get("updated_at")) < merged and ignored,
                    "ingress-success-not-before-merge")
            operation = operation_record(api, repo, attempt)
            require(historical_binding_matches(api, repo, pull, operation.get("binding")),
                    "ingress-current-metadata-drift")
            accepted = digest(operation)
            require(all(item == accepted for item in operations),
                    "ingress-metadata-changed-before-merge")
            if any(item["reason"] == "copilot-pr-association-unavailable-after-merge" for item in ignored):
                proof = artifact_record(api, repo, attempt, "control-proof-1", "control-proof.json")
                require(version == 1 and digest(proof) ==
                        "327503a684b1cffc5ac49c799d86df28debf8f613ce8c9a3725f142c09378483"
                        and proof.get("binding") == operation["binding"], "ingress-validation-534-original-proof")
            lifecycle = merged_lifecycle(api, repo, pull, attempt)
            for item in ignored:
                item.update(lifecycle)
            return attempt, ignored
        require(attempt.get("conclusion") == "failure" and instant(attempt.get("updated_at")) >= merged,
                "ingress-semantic-failure-before-merge")
        jobs = native_jobs(api, repo, attempt)
        failures = [job for job in jobs if job.get("conclusion") == "failure"]
        if len(failures) == 2:
            paired_closure_jobs(jobs)
        else:
            require(len(failures) == 1 and failures[0].get("name") == "Current revision review",
                    "ingress-failure-topology")
        require(all(job.get("status") == "completed"
                    and job.get("conclusion") in {"success", "skipped", "failure"} for job in jobs),
                "ingress-failure-topology")
        for gate in failures:
            expected_step = CLASSIFY_STEP if gate["name"] == "Protected current revision" else FINAL_STEP
            bad_steps = [step for step in gate.get("steps", []) if step.get("conclusion") == "failure"]
            require(gate.get("run_id") == attempt["id"] and gate.get("run_attempt") == version
                    and len(bad_steps) == 1 and bad_steps[0].get("name") == expected_step
                    and instant(gate.get("completed_at")) >= merged, "ingress-failure-step")
            log = api.native_job_log(repo, gate["id"])
            errors = [line for line in log.splitlines() if "Protected control blocked:" in line]
            require(len(errors) == 1, "ingress-closure-error-unavailable")
            match = re.fullmatch(r"(\S+Z) Protected control blocked: ControlError: ([a-z0-9-]+)", errors[0])
            require(match is not None and instant(match[1]) >= after_merge, "ingress-not-closure-only")
            code = match[2]
            require(code == "pull-not-reviewable"
                    or (code == "native-copilot-pr-association-unavailable" and len(failures) == 1
                        and latest["run_attempt"] == 2 and validation_534_copilot_closure(api, repo, pull, attempt, gate)),
                    "ingress-not-closure-only")
            ignored.append({"attempt": version, "job": gate["id"], "conclusion": "failure",
                            "reason": code.removeprefix("native-") + "-after-merge", "completed_at": gate["completed_at"]})
        operations.append(digest(operation_record(api, repo, attempt)))
    raise ValueError("ingress-successful-native-attempt-missing")
