"""Private consumer transport for a separately authenticated immutable runtime.

No candidate checkout, source credential, funding or write operation is exposed
to the runtime. Its code was downloaded and hashed by the defining Common Source.
Only its small result leaves this private, pinned consumer container.
"""

import argparse
import json
import re
import runpy
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from workflow_control import API, canonical, require


def collect(directory, repository, number, *, additional_quality):
    api = API()
    kernel = runpy.run_path(str(directory / "scripts/website691_continuation.py"))
    prefix = f"repos/{repository}"

    def read(path):
        require(path == "" or re.fullmatch(r"[A-Za-z0-9_./?=&-]+", path), "website-read-path")
        require(".." not in path and not path.startswith(("/", "http")), "website-read-scope")
        job = re.fullmatch(r"actions/jobs/([1-9][0-9]*)/logs", path)
        archive = re.fullmatch(r"actions/runs/([1-9][0-9]*)/attempts/([1-9][0-9]*)/logs", path)
        if job:
            return api.native_job_log(repository, int(job[1])).encode()
        if archive:
            return api.native_run_log_archive(repository, int(archive[1]), int(archive[2]))
        return canonical(api.call(prefix + ("/" + path if path else "")))

    def graphql(query, variables):
        require(query.startswith("query(") and "mutation" not in query,
                "website-read-only-graphql")
        require(variables.get("owner") + "/" + variables.get("name") == repository
                and variables.get("number") == number, "website-graphql-subject")
        return canonical(api.call("graphql", method="POST", data={"query": query, "variables": variables}))

    metadata = kernel["ns"].module("website-native-review").bootstrap_metadata
    cutoff = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    return kernel["collect"](read, graphql, metadata, cutoff=cutoff, additional_quality=additional_quality)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--number", required=True, type=int)
    parser.add_argument("--additional-quality", action="store_true")
    args = parser.parse_args()
    result = collect(args.runtime, args.repository, args.number, additional_quality=args.additional_quality)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
