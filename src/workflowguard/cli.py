"""Static configuration review, no shell execution, network or autofix."""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import sys

import yaml

MAX_FILES = 10
MAX_BYTES = 512 * 1024
MAX_DEPTH = 48
MAX_NODES = 20_000
MAX_FINDINGS = 100


class GuardError(ValueError):
    """Unsupported or unprocessable workflow input."""


class WorkflowLoader(yaml.BaseLoader):
    """String scalars preserve GitHub's 'on' key; reject aliases and tags."""
    def __init__(self, stream: str):
        super().__init__(stream)
        self.depth = 0
        self.nodes = 0

    def compose_node(self, parent, index):
        event = self.peek_event()
        if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None) is not None:
            raise GuardError("YAML aliases and anchors are not supported")
        if getattr(event, "tag", None) is not None:
            raise GuardError("explicit YAML tags are not supported")
        self.depth += 1
        self.nodes += 1
        try:
            if self.depth > MAX_DEPTH or self.nodes > MAX_NODES:
                raise GuardError("YAML nesting or node limit exceeded")
            return super().compose_node(parent, index)
        finally:
            self.depth -= 1

    def construct_mapping(self, node, deep=False):
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key == "<<":
                raise GuardError("non-string or merge mapping keys are not supported")
            if key in mapping:
                raise GuardError("duplicate YAML mapping key")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def parse(text: str) -> dict:
    """BaseLoader constructs only dictionaries, lists and strings, no Python objects."""
    loader = None
    try:
        loader = WorkflowLoader(text)
        workflow = loader.get_single_data()
    except GuardError:
        raise
    except (yaml.YAMLError, RecursionError) as exc:
        raise GuardError("invalid or unsupported workflow YAML") from exc
    finally:
        if loader is not None:
            loader.dispose()
    if not isinstance(workflow, dict) or not isinstance(workflow.get("jobs"), dict):
        raise GuardError("workflow must be a mapping with a jobs mapping")
    return workflow


def read_file(path: Path) -> str:
    if path.suffix.lower() not in (".yaml", ".yml"):
        raise GuardError("select an explicit .yaml or .yml file")
    try:
        if not path.is_file():
            raise GuardError("input must be a regular local file")
        with path.open("rb") as source:
            data = source.read(MAX_BYTES + 1)
    except OSError as exc:
        raise GuardError("could not read the input file") from exc
    if len(data) > MAX_BYTES:
        raise GuardError("input exceeds the 512 KiB size limit")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise GuardError("input is not valid UTF-8") from exc


@dataclass(frozen=True)
class Finding:
    code: str
    message: str
    job: int | None = None
    step: int | None = None
    severity: str = "review"


def _events(value: object) -> list:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return list(value)
    if isinstance(value, list) and all(isinstance(x, str) for x in value):
        return value
    raise GuardError("workflow event declaration is not supported")


def _is_pinned(ref: str) -> bool:
    """Conservative checks of syntactic immutable references only."""
    if ref.startswith("./"):
        # Local actions/workflows are outside this tool's review scope.
        return True
    if ref.startswith("docker://"):
        return bool(re.fullmatch(r"docker://[^\s@]+@sha256:[0-9a-fA-F]{64}", ref))
    return bool(re.fullmatch(r"[^\s/@]+/[^\s/@]+(?:/[^\s@]+)?@[0-9a-fA-F]{40}", ref))


def audit(workflow: dict) -> dict:
    findings: list[Finding] = []
    count = 0

    def add(code: str, message: str, job: int | None = None, step: int | None = None) -> None:
        nonlocal count
        count += 1
        if len(findings) < MAX_FINDINGS:
            findings.append(Finding(code, message, job, step))

    def permissions(value: object, job: int | None = None) -> None:
        if isinstance(value, str):
            if value == "write-all":
                add("WRITE_ALL_PERMISSIONS", "Review write-all token permissions and use least privilege.", job)
            elif value != "read-all":
                raise GuardError("permissions must be read-all, write-all or a mapping")
        elif isinstance(value, dict):
            if any(level not in ("read", "write", "none") for level in value.values()):
                raise GuardError("unrecognized permissions access level")
            if "write" in value.values():
                add("WRITE_PERMISSION", "Review explicit write permissions; ensure each scope is necessary.", job)
        else:
            raise GuardError("permissions declaration is not supported")

    def uses(value: object, job: int, step: int | None = None) -> None:
        if not isinstance(value, str) or not value:
            raise GuardError("uses references must be nonempty strings")
        if not _is_pinned(value):
            add("UNPINNED_REFERENCE", "Review external reference; prefer a reviewed full commit SHA or image SHA-256 digest.", job, step)

    if "on" not in workflow:
        raise GuardError("workflow is missing the on event declaration")
    if "pull_request_target" in _events(workflow["on"]):
        add("PULL_REQUEST_TARGET", "Review privileged pull_request_target workflows; avoid executing untrusted pull-request code.")
    if "permissions" in workflow:
        permissions(workflow["permissions"])

    for job_number, job in enumerate(workflow["jobs"].values(), 1):
        if not isinstance(job, dict):
            raise GuardError("each job must be a mapping")
        if "permissions" in job:
            permissions(job["permissions"], job_number)
        if "uses" in job:
            uses(job["uses"], job_number)
        if "steps" not in job:
            continue
        if not isinstance(job["steps"], list):
            raise GuardError("job steps must be a sequence")
        for step_number, step in enumerate(job["steps"], 1):
            if not isinstance(step, dict):
                raise GuardError("each step must be a mapping")
            if "uses" in step:
                uses(step["uses"], job_number, step_number)
    return {"finding_count": count, "findings_truncated": count > len(findings),
            "findings": [asdict(item) for item in findings]}


def main(argv: list[str] | None = None) -> int:
    from . import __version__
    parser = argparse.ArgumentParser(prog="workflowguard", description="Review explicitly selected local GitHub Actions YAML configurations")
    parser.add_argument("--version", action="version", version=f"workflowguard {__version__}")
    parser.add_argument("files", type=Path, nargs="+")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if len(args.files) > MAX_FILES:
        message = f"select at most {MAX_FILES} workflow files"
        print(json.dumps({"complete": False, "error": message}) if args.json else message,
              file=sys.stdout if args.json else sys.stderr)
        return 2
    reports = []
    for index, file in enumerate(args.files, 1):
        try:
            report = audit(parse(read_file(file)))
            reports.append({"input": index, "complete": True, **report})
        except GuardError as exc:
            reports.append({"input": index, "complete": False, "error": str(exc)})
    complete = all(item["complete"] for item in reports)
    total = sum(item.get("finding_count", 0) for item in reports)
    report = {"complete": complete, "finding_count": total, "files": reports}
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for item in reports:
            if not item["complete"]:
                print(f"Input {item['input']}: incomplete ({item['error']})")
                continue
            print(f"Input {item['input']}: {item['finding_count']} review finding(s)")
            for finding in item["findings"]:
                location = "workflow"
                if finding["job"] is not None:
                    location = f"job {finding['job']}"
                if finding["step"] is not None:
                    location += f", step {finding['step']}"
                print(f"  [{finding['code']}] {location}: {finding['message']}")
            if item["findings_truncated"]:
                print(f"  Only the first {MAX_FINDINGS} findings are displayed.")
        print(f"{total} review finding(s). No files changed." + ("" if complete else " Some inputs could not be reviewed."))
    if not complete:
        return 2
    return 1 if total else 0
