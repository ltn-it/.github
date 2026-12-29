"""Pinned private consumer and fixed, live Parent-only history relay."""

import argparse
import copy
import hashlib
import json
import os
import re
import runpy
import selectors
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from workflow_control import API, canonical, require

PREFIX = "repos/ltn-it/website"
SELECTIONS = {
    "timeline-graphql": "timelineItems(first:100,after:$after){totalCount filteredCount "
        "pageInfo{hasNextPage endCursor} nodes{__typename ... on Node{id} "
        "... on IssueComment{databaseId} ... on PullRequestReview{databaseId}}}",
    "edits-graphql": "lastEditedAt userContentEdits(first:100,after:$after){totalCount "
        "pageInfo{hasNextPage endCursor} nodes{editedAt deletedAt}}",
}
QUERIES = {kind: "query($owner:String!,$name:String!,$number:Int!,$after:String){"
    "repository(owner:$owner,name:$name){databaseId nameWithOwner "
    "pullRequest(number:$number){number " + selection + "}}}" for kind, selection in SELECTIONS.items()}
REQUEST_MAX = 8192
RESPONSE_MAX = 4_000_000
TOTAL_MAX = 64_000_000
REQUESTS_MAX = 256
DELIVERY_LOG_MAX = 2_000_000


def delivery_log_scope(row, repository, job, kernel):
    """Use a previously read native job, never a caller's log-size override."""
    run, head = kernel.get("DELIVERY_RESUME_RUN"), kernel.get("HEAD")
    return (repository == "ltn-it/website" and type(run) is int and run > 0
            and type(head) is str and re.fullmatch(r"[0-9a-f]{40}", head) is not None
            and type(row) is dict and type(row.get("id")) is int and row["id"] == job
            and type(row.get("run_id")) is int and row["run_id"] == run
            and type(row.get("run_attempt")) is int and row["run_attempt"] in {1, 2}
            and row.get("head_sha") == head and row.get("status") == "completed"
            and row.get("name") == "delivery / full quality and immutable artifact"
            and row.get("workflow_name") == "Website delivery"
            and row.get("run_url") == f"https://api.github.com/repos/{repository}/actions/runs/{run}"
            and type(row.get("check_run_url")) is str and re.fullmatch(
                r"https://api\.github\.com/repos/ltn-it/website/check-runs/[1-9][0-9]*",
                row["check_run_url"]) is not None)


def delivery_job_log(repository, job):
    """The Source delivery-log contract is 2 MB; general operation limits stay unchanged."""
    require(repository == "ltn-it/website" and type(job) is int and job > 0,
            "website-delivery-log-locator")
    with tempfile.TemporaryFile() as stream:
        result = subprocess.run(["gh", "api", "--allow-escape-sequences",
                                 f"repos/{repository}/actions/jobs/{job}/logs"],
                                stdout=stream, stderr=subprocess.PIPE, timeout=60, check=False)
        require(result.returncode == 0, "website-delivery-log-unavailable")
        stream.seek(0)
        payload = stream.read(DELIVERY_LOG_MAX + 1)
    require(0 < len(payload) <= DELIVERY_LOG_MAX, "website-delivery-log-size")
    return payload


def history_response(request, deadline):
    """Construct only the three fixed read operations; bearer never enters worker."""
    kind = request.get("operation")
    require(kind in {"timeline-rest", *QUERIES}, "website-history-operation")
    if kind == "timeline-rest":
        require(set(request) == {"kind", "id", "operation", "page"}
                and type(request["page"]) is int and 1 <= request["page"] <= 32,
                "website-history-page")
        command = ["gh", "api", "--hostname", "github.com", "--method", "GET",
                   f"{PREFIX}/issues/691/timeline?per_page=100&page={request['page']}"]
        payload = None
    else:
        require(set(request) == {"kind", "id", "operation", "cursor"}
                and (request["cursor"] is None or type(request["cursor"]) is str
                     and 0 < len(request["cursor"]) <= 2048), "website-history-cursor")
        command = ["gh", "api", "--hostname", "github.com", "graphql", "--method", "POST", "--input", "-"]
        payload = canonical({"query": QUERIES[kind], "variables": {
            "owner": "ltn-it", "name": "website", "number": 691, "after": request["cursor"]}})
    token = os.environ.get("WEBSITE_HISTORY_READ_TOKEN")
    require(bool(token), "website-history-read-token-missing")
    environment = {key: value for key, value in os.environ.items()
                   if key in {"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR"}}
    environment.update(GH_TOKEN=token, GH_CONFIG_DIR="/tmp/website-history-gh")
    remaining = deadline - time.monotonic()
    require(remaining > 0, "website-history-timeout")
    result = subprocess.run(command, input=payload, env=environment,
                            capture_output=True, timeout=min(60, remaining), check=False)
    require(result.returncode == 0 and 0 < len(result.stdout) <= RESPONSE_MAX,
            "website-history-read-unavailable")
    return json.loads(result.stdout)


class HistoryClient:
    """Child has fixed operation capabilities, never the Parent history bearer."""

    def __init__(self, source=None, sink=None):
        self.source = source if source is not None else sys.stdin.buffer
        self.sink = sink if sink is not None else sys.stdout.buffer
        self.sequence = 0

    def request(self, operation, **arguments):
        self.sequence += 1
        require(self.sequence <= REQUESTS_MAX, "website-history-request-limit")
        wire = canonical({"kind": "history", "id": self.sequence, "operation": operation, **arguments}) + b"\n"
        require(len(wire) <= REQUEST_MAX, "website-history-request-size")
        self.sink.write(wire)
        self.sink.flush()
        raw = self.source.readline(RESPONSE_MAX + 1)
        require(raw.endswith(b"\n") and len(raw) <= RESPONSE_MAX, "website-history-reply-size")
        value = json.loads(raw)
        require(type(value) is dict and set(value) == {"kind", "id", "data"}
                and value["kind"] == "history-reply" and type(value["id"]) is int and value["id"] == self.sequence,
                "website-history-reply")
        return canonical(value["data"])


def transformed_command(command, transform):
    """Only source paths of the two immutable bind mounts may be translated."""
    if transform is None:
        return command
    changed = transform(list(command))
    require(type(changed) is list and len(changed) == len(command), "website-private-command-transform")
    mounts = [index + 1 for index, value in enumerate(command) if value == "--mount"]
    require(len(mounts) == 2, "website-private-command-transform")
    for index, original in enumerate(command):
        if index not in mounts:
            require(changed[index] == original, "website-private-command-transform")
            continue
        expected = re.fullmatch(r"type=bind,src=/[^,]+,dst=(/private|/common/scripts),readonly", original)
        actual = re.fullmatch(r"type=bind,src=(/[^,\x00]+),dst=(/private|/common/scripts),readonly", changed[index])
        require(expected is not None and actual is not None and actual[2] == expected[1]
                and ".." not in Path(actual[1]).parts, "website-private-command-transform")
    return changed


def _cleanup(process, cidfile, environment, deadline):
    was_running = process.poll() is None
    if was_running:
        process.kill()  # This is only the Popen process created by this invocation.
        process.wait(timeout=max(0.01, min(5, deadline - time.monotonic())))
    if cidfile.is_file() and not cidfile.is_symlink():
        require(cidfile.stat().st_size <= 65 and cidfile.stat().st_uid == os.getuid(), "website-private-cidfile")
        raw = cidfile.read_bytes()
        require(re.fullmatch(rb"[0-9a-f]{64}\n?", raw) is not None, "website-private-cidfile")
        removed = subprocess.run(["docker", "rm", "--force", raw.decode().strip()], env=environment,
                                 capture_output=True, timeout=max(0.01, min(5, deadline - time.monotonic())), check=False)
        require(not was_running or removed.returncode == 0, "website-private-own-cleanup-unavailable")


def failure_summary(result):
    """Only fixed frame locations/class and fingerprints leave the private worker."""
    allowed = {"/common/scripts/workflow_website_runtime.py", "/common/scripts/workflow_control.py",
               "/private/scripts/website691_continuation.py", "/private/scripts/website-main-review.py",
               "/private/scripts/website-native-review.py", "/private/scripts/website-namespace-bootstrap.py"}
    frames = []
    lines = result.stderr[-16384:].decode("utf-8", errors="replace").splitlines()
    for line in lines:
        match = re.fullmatch(r'  File "([^"\r\n]+)", line ([1-9][0-9]{0,5}), in (?:[A-Za-z_][A-Za-z_0-9]*|<(?:module|lambda|listcomp|dictcomp|setcomp|genexpr)>)', line)
        if match and match[1] in allowed:
            frames.append({"file": Path(match[1]).name, "line": int(match[2])})
    exception = None
    if lines:
        match = re.fullmatch(r"(?:[A-Za-z0-9_.-]+\.)?(AuditError|ControlError|ValueError|KeyError|TypeError|TimeoutExpired|PermissionError|FileNotFoundError):.*", lines[-1])
        if match:
            exception = match[1]
    return {"kind": "website-private-worker-failure/v1", "returncode": result.returncode,
            "stderr_tail_bytes": len(result.stderr), "stderr_tail_sha256": hashlib.sha256(result.stderr).hexdigest(),
            "frames": frames[-3:], "exception": exception}


def run_private(command, environment, cidfile, *, reader=history_response, timeout=600):
    """Bounded one-worker protocol with fresh Parent reads and own-child cleanup."""
    require(not cidfile.exists() and not cidfile.is_symlink(), "website-private-cidfile")
    deadline = time.monotonic() + timeout
    operation_deadline = deadline - min(5, timeout / 4)
    process = subprocess.Popen(command, env=environment, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, bufsize=0)
    buffers, tail, pending, sequence, total, proof = {"stdout": b""}, b"", b"", 0, 0, None
    selector = selectors.DefaultSelector()
    try:
        for stream, name in ((process.stdout, "stdout"), (process.stderr, "stderr")):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, name)
        os.set_blocking(process.stdin.fileno(), False)
        while selector.get_map():
            remaining = operation_deadline - time.monotonic()
            require(remaining > 0, "website-private-relay-timeout")
            for key, _mask in selector.select(min(remaining, 0.1)):
                if key.data == "stdin":
                    written = os.write(key.fd, pending[:65536])
                    pending = pending[written:]
                    if not pending:
                        selector.unregister(key.fileobj)
                    continue
                chunk = os.read(key.fd, 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                if key.data == "stderr":
                    tail = (tail + chunk)[-16384:]
                    continue
                buffers["stdout"] += chunk
                require(len(buffers["stdout"]) <= RESPONSE_MAX, "website-private-relay-line")
                while b"\n" in buffers["stdout"]:
                    line, buffers["stdout"] = buffers["stdout"].split(b"\n", 1)
                    require(proof is None and not pending, "website-private-relay-order")
                    message = json.loads(line)
                    require(type(message) is dict, "website-private-relay-message")
                    if message.get("kind") == "proof":
                        require(set(message) == {"kind", "data"} and type(message["data"]) is dict,
                                "website-private-relay-proof")
                        proof = canonical(message["data"])
                        require(0 < len(proof) <= 100000, "website-private-relay-proof")
                    else:
                        sequence += 1
                        require(len(line) <= REQUEST_MAX and sequence <= REQUESTS_MAX
                                and message.get("kind") == "history" and type(message.get("id")) is int
                                and message["id"] == sequence, "website-private-relay-request")
                        data = reader(message, operation_deadline)
                        pending = canonical({"kind": "history-reply", "id": sequence, "data": data}) + b"\n"
                        total += len(pending)
                        require(len(pending) <= RESPONSE_MAX and total <= TOTAL_MAX, "website-private-relay-response")
                        selector.register(process.stdin, selectors.EVENT_WRITE, "stdin")
        require(not buffers["stdout"] and not pending, "website-private-relay-eof")
        returncode = process.wait(timeout=max(0.01, operation_deadline - time.monotonic()))
        require(returncode != 0 or proof is not None, "website-private-relay-eof")
        if command[0] == "docker" and returncode == 0:
            require(cidfile.is_file() and not cidfile.is_symlink() and cidfile.stat().st_size <= 65
                    and cidfile.stat().st_uid == os.getuid()
                    and re.fullmatch(rb"[0-9a-f]{64}\n?", cidfile.read_bytes()) is not None,
                    "website-private-cidfile")
        return subprocess.CompletedProcess(command, returncode, proof or b"", tail)
    finally:
        selector.close()
        try:
            _cleanup(process, cidfile, environment, deadline)
        finally:
            for stream in (process.stdin, process.stdout, process.stderr):
                stream.close()


def collect(directory, repository, number, *, additional_quality, history=None,
            delivery_failure_plan=False):
    """Select only the normal collector or its fixed, non-accepting failure plan."""
    require(repository == "ltn-it/website" and number == 691 and history is not None, "website-history-relay-required")
    require(type(delivery_failure_plan) is bool and (not delivery_failure_plan or additional_quality is False),
            "website-failure-plan-mode")
    api = API()
    kernel = runpy.run_path(str(directory / "scripts/website691_continuation.py"))
    prefix = f"repos/{repository}"
    job_sources = {}

    def read(path):
        timeline = re.fullmatch(r"issues/691/timeline\?per_page=100&page=([1-9][0-9]*)", path)
        if timeline:
            return history.request("timeline-rest", page=int(timeline[1]))
        require(path == "" or re.fullmatch(r"[A-Za-z0-9_./?=&-]+", path), "website-read-path")
        require(".." not in path and not path.startswith(("/", "http")), "website-read-scope")
        job = re.fullmatch(r"actions/jobs/([1-9][0-9]*)/logs", path)
        archive = re.fullmatch(r"actions/runs/([1-9][0-9]*)/attempts/([1-9][0-9]*)/logs", path)
        if job:
            identifier = int(job[1])
            if delivery_log_scope(job_sources.get(identifier), repository, identifier, kernel):
                return delivery_job_log(repository, identifier)
            return api.native_job_log(repository, identifier).encode()
        if archive:
            return api.native_run_log_archive(repository, int(archive[1]), int(archive[2]))
        value = api.call(prefix + ("/" + path if path else ""))
        detail = re.fullmatch(r"actions/jobs/([1-9][0-9]*)", path)
        if detail:
            job_sources[int(detail[1])] = copy.deepcopy(value)
        return canonical(value)

    def graphql(query, variables):
        kinds = [kind for kind, expected in QUERIES.items() if query == expected]
        require(len(kinds) == 1 and type(variables) is dict and set(variables) == {"owner", "name", "number", "after"}
                and variables["owner"] == "ltn-it" and variables["name"] == "website" and variables["number"] == 691,
                "website-history-graphql-scope")
        return history.request(kinds[0], cursor=variables["after"])

    metadata = kernel["ns"].module("website-native-review").bootstrap_metadata
    cutoff = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    if delivery_failure_plan:
        return kernel["collect_delivery_failure_plan"](read, graphql, metadata, cutoff=cutoff)
    return kernel["collect"](read, graphql, metadata, cutoff=cutoff, additional_quality=additional_quality)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--number", required=True, type=int)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--additional-quality", action="store_true")
    mode.add_argument("--delivery-failure-plan", action="store_true")
    parser.add_argument("--history-relay", action="store_true")
    args = parser.parse_args()
    require(args.history_relay, "website-history-relay-required")
    result = collect(args.runtime, args.repository, args.number,
                     additional_quality=args.additional_quality, history=HistoryClient(),
                     delivery_failure_plan=args.delivery_failure_plan)
    sys.stdout.buffer.write(canonical({"kind": "proof", "data": result}) + b"\n")
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
