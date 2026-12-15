#!/usr/bin/env python3
"""Validates the staged draft-first release workflow and its local CI prerequisite.

Checks:
  1. Every job in ci.yml must report success and the tagged checkout commit
     before build-and-validate can prepare the bundle for stage-release.
  2. Exact DAG dependency edges (`needs`) and prerelease guard (`if:`) on
     `promote-floating-tags`.
  3. Floating-tag isolation: no job other than `promote-floating-tags`
     references `:latest`, `:${MINOR_TAG}`, or `:${major}.${minor}` / `:major.minor`.
  4. Immutable-digest promotion: `promote-floating-tags` consumes verified
     `ghcr_digest` / `dockerhub_digest` outputs, re-verifies with
     `tools/release/check-manifest.py`, and promotes from `@$GHCR_DIGEST` /
     `@$DOCKERHUB_DIGEST` rather than mutable `:$version`.
  5. Draft-first lifecycle: `stage-release` uses `--draft` and refuses already
     published releases (`isDraft != "true"`), while `finalize-release`
     publishes idempotently with `--draft=false`.
  6. Cross-ref serialized, non-regressing promotion: `promote-floating-tags`
     uses a cross-ref concurrency group (`cancel-in-progress: false`,
     `queue: max`), queries published stable GitHub Releases via
     `tools/release/select-floating-tags.py`, and gates `:X.Y` and `:latest`
     updates independently per alias.

Usage:
    python3 tools/release/check-release-flow.py
    python3 tools/release/check-release-flow.py --workflow PATH
    python3 tools/release/check-release-flow.py --require-ci
    python3 tools/release/check-release-flow.py --self-test
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile

EXPECTED_JOBS = (
    "ci",
    "build-and-validate",
    "stage-release",
    "publish-versioned-images",
    "finalize-release",
    "promote-floating-tags",
)

EXPECTED_NEEDS: dict[str, tuple[str, ...]] = {
    "ci": (),
    "build-and-validate": ("ci",),
    "stage-release": ("ci", "build-and-validate"),
    "publish-versioned-images": ("build-and-validate", "stage-release"),
    "finalize-release": ("stage-release", "publish-versioned-images"),
    "promote-floating-tags": ("publish-versioned-images", "finalize-release"),
}

EXPECTED_PUBLISH_OUTPUTS = {
    "ghcr_repo": "${{ steps.ghcr.outputs.repo }}",
    "ghcr_digest": "${{ steps.ghcr.outputs.digest }}",
    "dockerhub_repo": "${{ steps.dockerhub.outputs.repo }}",
    "dockerhub_digest": "${{ steps.dockerhub.outputs.digest }}",
}

PRERELEASE_GUARD = "!contains(github.ref_name, '-')"

FLOATING_TAG_RE = re.compile(
    r":latest(?![A-Za-z0-9_.-])|:\$\{?major\}?\.\$\{?minor\}?|:\$\{?MINOR_TAG\}?|:major\.minor\b"
)
MUTABLE_VERSION_TAG_RE = re.compile(r":\$\{?version\}?(?![A-Za-z0-9_.-])")
JOB_HEADER_RE = re.compile(r"^(\s*)([A-Za-z0-9_-]+)\s*:\s*(?:#.*)?$")
KEY_VALUE_RE = re.compile(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$")
PER_REF_EXPR_RE = re.compile(r"github\.(ref|ref_name|sha)\b")


@dataclass
class StepSpec:
    step_id: str | None = None
    name: str | None = None
    if_expr: str | None = None
    uses: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    with_args: dict[str, str] = field(default_factory=dict)
    run_lines: list[str] = field(default_factory=list)


@dataclass
class JobSpec:
    name: str
    needs: list[str] = field(default_factory=list)
    if_expr: str | None = None
    permissions: dict[str, str] | None = None
    concurrency: dict[str, str] = field(default_factory=dict)
    outputs: dict[str, str] = field(default_factory=dict)
    steps: list[StepSpec] = field(default_factory=list)
    code_lines: list[str] = field(default_factory=list)


def _strip_yaml_comment(line: str) -> str:
    """Remove trailing `# ...` YAML comment outside single/double quotes."""
    in_single = False
    in_double = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            if ch == '"' and i > 0 and line[i - 1] == "\\":
                pass
            else:
                in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1].isspace():
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        inner = value[1:-1]
        if value[0] == "'":
            return inner.replace("''", "'")
        return inner
    return value


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _parse_block_scalar(
    lines: list[str], start_idx: int, parent_indent: int
) -> tuple[list[str], int]:
    """Consume a YAML `|` or `>` block scalar starting after the header line."""
    raw_lines: list[str] = []
    block_indent: int | None = None
    i = start_idx
    while i < len(lines):
        raw = lines[i]
        if not raw.strip():
            raw_lines.append("")
            i += 1
            continue
        indent = _indent_of(raw)
        if indent <= parent_indent:
            break
        if block_indent is None:
            block_indent = indent
        raw_lines.append(raw[block_indent:] if len(raw) >= block_indent else raw.lstrip(" "))
        i += 1
    return raw_lines, i


def _parse_kv_mapping(
    lines: list[str], start_idx: int, parent_indent: int
) -> tuple[dict[str, str], int]:
    """Parse a flat YAML mapping (`key: val` or block scalar) below parent_indent."""
    result: dict[str, str] = {}
    i = start_idx
    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent = _indent_of(raw)
        if indent <= parent_indent:
            break
        clean = _strip_yaml_comment(raw).strip()
        m = KEY_VALUE_RE.match(clean)
        if not m:
            i += 1
            continue
        key, val = m.group(1), m.group(2).strip()
        if val in ("|", "|-", "|+", ">", ">-", ">+"):
            block, i = _parse_block_scalar(lines, i + 1, indent)
            result[key] = "\n".join(block)
        else:
            result[key] = _unquote(val)
            i += 1
    return result, i


def _parse_needs(
    lines: list[str], start_idx: int, key_indent: int, inline_val: str
) -> tuple[list[str], int]:
    """Parse `needs:` as scalar, inline list, or multiline YAML sequence."""
    if inline_val:
        if inline_val.startswith("[") and inline_val.endswith("]"):
            items = [
                _unquote(part)
                for part in inline_val[1:-1].split(",")
                if part.strip()
            ]
            return items, start_idx + 1
        return [_unquote(inline_val)], start_idx + 1

    items: list[str] = []
    i = start_idx + 1
    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent = _indent_of(raw)
        if indent <= key_indent:
            break
        clean = _strip_yaml_comment(raw).strip()
        if clean.startswith("- "):
            items.append(_unquote(clean[2:].strip()))
        i += 1
    return items, i


def _parse_steps(
    lines: list[str], start_idx: int, steps_indent: int
) -> tuple[list[StepSpec], list[str], int]:
    """Parse `steps:` list into StepSpecs and non-comment code lines."""
    steps: list[StepSpec] = []
    code_lines: list[str] = []
    i = start_idx

    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent = _indent_of(raw)
        if indent <= steps_indent:
            break
        if not stripped.startswith("- "):
            i += 1
            continue

        step_indent = indent
        step = StepSpec()
        first_line = raw[:step_indent] + "  " + raw[step_indent + 2 :]
        step_lines = [first_line]
        j = i + 1
        while j < len(lines):
            sraw = lines[j]
            sstripped = sraw.strip()
            if not sstripped or sstripped.startswith("#"):
                step_lines.append(sraw)
                j += 1
                continue
            sindent = _indent_of(sraw)
            if sindent < step_indent:
                break
            if sindent == step_indent and sstripped.startswith("- "):
                break
            step_lines.append(sraw)
            j += 1

        k = 0
        while k < len(step_lines):
            sraw = step_lines[k]
            sstripped = sraw.strip()
            if not sstripped or sstripped.startswith("#"):
                k += 1
                continue
            sindent = _indent_of(sraw)
            clean = _strip_yaml_comment(sraw).strip()
            m = KEY_VALUE_RE.match(clean)
            if not m:
                code_lines.append(clean)
                k += 1
                continue
            key, val = m.group(1), m.group(2).strip()
            if key == "id":
                step.step_id = _unquote(val)
                code_lines.append(clean)
                k += 1
            elif key == "name":
                step.name = _unquote(val)
                code_lines.append(clean)
                k += 1
            elif key == "if":
                step.if_expr = _unquote(val)
                code_lines.append(clean)
                k += 1
            elif key == "uses":
                step.uses = _unquote(val)
                code_lines.append(clean)
                k += 1
            elif key == "env":
                step.env, k = _parse_kv_mapping(step_lines, k + 1, sindent)
                for ek, ev in step.env.items():
                    code_lines.append(f"{ek}: {ev}")
            elif key == "with":
                step.with_args, k = _parse_kv_mapping(step_lines, k + 1, sindent)
                for wk, wv in step.with_args.items():
                    code_lines.append(f"{wk}: {wv}")
            elif key == "run":
                if val in ("|", "|-", "|+", ">", ">-", ">+"):
                    block, k = _parse_block_scalar(step_lines, k + 1, sindent)
                    for bline in block:
                        if bline.lstrip().startswith("#"):
                            continue
                        step.run_lines.append(bline)
                        if bline.strip():
                            code_lines.append(bline)
                else:
                    unq = _unquote(val)
                    step.run_lines.append(unq)
                    code_lines.append(unq)
                    k += 1
            else:
                code_lines.append(clean)
                k += 1

        steps.append(step)
        i = j

    return steps, code_lines, i


def parse_workflow_jobs(text: str) -> dict[str, JobSpec]:
    """Parse top-level `jobs:` definitions from a GitHub Actions workflow."""
    for lineno, raw in enumerate(text.splitlines(), start=1):
        if "\t" in raw:
            raise ValueError(f"workflow contains forbidden tab character on line {lineno}")

    lines = text.splitlines()
    jobs_start: int | None = None
    for idx, raw in enumerate(lines):
        if _indent_of(raw) == 0 and _strip_yaml_comment(raw).strip() == "jobs:":
            jobs_start = idx + 1
            break
    if jobs_start is None:
        raise ValueError("workflow is missing top-level `jobs:` section")

    jobs_lines: list[str] = []
    for raw in lines[jobs_start:]:
        stripped = raw.strip()
        if stripped and not stripped.startswith("#") and _indent_of(raw) == 0:
            break
        jobs_lines.append(raw)

    job_indent: int | None = None
    for raw in jobs_lines:
        stripped = raw.strip()
        if stripped and not stripped.startswith("#"):
            job_indent = _indent_of(raw)
            break
    if job_indent is None or job_indent == 0:
        raise ValueError("workflow `jobs:` section defines no jobs")

    raw_jobs: dict[str, list[str]] = {}
    current_job: str | None = None
    for raw in jobs_lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            if current_job is not None:
                raw_jobs[current_job].append(raw)
            continue
        indent = _indent_of(raw)
        if indent == job_indent:
            jm = JOB_HEADER_RE.match(raw)
            if not jm:
                raise ValueError(f"invalid job header in `jobs:`: {raw!r}")
            current_job = jm.group(2)
            if current_job in raw_jobs:
                raise ValueError(f"duplicate job definition: {current_job}")
            raw_jobs[current_job] = []
        elif indent > job_indent:
            if current_job is None:
                raise ValueError(f"unexpected indented line before first job: {raw!r}")
            raw_jobs[current_job].append(raw)
        else:
            raise ValueError(f"unexpected indentation in `jobs:` block: {raw!r}")

    parsed: dict[str, JobSpec] = {}
    for job_name, body in raw_jobs.items():
        spec = JobSpec(name=job_name)
        prop_indent: int | None = None
        for raw in body:
            stripped = raw.strip()
            if stripped and not stripped.startswith("#"):
                prop_indent = _indent_of(raw)
                break
        if prop_indent is None:
            parsed[job_name] = spec
            continue

        i = 0
        while i < len(body):
            raw = body[i]
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                i += 1
                continue
            indent = _indent_of(raw)
            if indent != prop_indent:
                i += 1
                continue
            clean = _strip_yaml_comment(raw).strip()
            m = KEY_VALUE_RE.match(clean)
            if not m:
                i += 1
                continue
            key, val = m.group(1), m.group(2).strip()
            if key == "needs":
                spec.needs, i = _parse_needs(body, i, indent, val)
            elif key == "if":
                spec.if_expr = _unquote(val)
                spec.code_lines.append(clean)
                i += 1
            elif key == "permissions":
                if val:
                    spec.permissions = {"all": _unquote(val)}
                    i += 1
                else:
                    spec.permissions, i = _parse_kv_mapping(body, i + 1, indent)
            elif key == "concurrency":
                if val:
                    spec.concurrency = {"group": _unquote(val)}
                    spec.code_lines.append(clean)
                    i += 1
                else:
                    spec.concurrency, i = _parse_kv_mapping(body, i + 1, indent)
                    for ck, cv in spec.concurrency.items():
                        spec.code_lines.append(f"{ck}: {cv}")
            elif key == "outputs":
                spec.outputs, i = _parse_kv_mapping(body, i + 1, indent)
                for ok, ov in spec.outputs.items():
                    spec.code_lines.append(f"{ok}: {ov}")
            elif key == "steps":
                steps, step_code_lines, i = _parse_steps(body, i + 1, indent)
                spec.steps = steps
                spec.code_lines.extend(step_code_lines)
            else:
                spec.code_lines.append(clean)
                i += 1
        parsed[job_name] = spec

    return parsed


def _check_promote_registry_step(
    step: StepSpec,
    registry_label: str,
    repo_var: str,
    digest_var: str,
    expected_repo_expr: str,
    expected_digest_expr: str,
    errors: list[str],
) -> None:
    if step.env.get(repo_var) != expected_repo_expr:
        errors.append(
            f"promote-floating-tags ({registry_label}): env.{repo_var} must be "
            f"{expected_repo_expr!r}, got {step.env.get(repo_var)!r}"
        )
    if step.env.get(digest_var) != expected_digest_expr:
        errors.append(
            f"promote-floating-tags ({registry_label}): env.{digest_var} must be "
            f"{expected_digest_expr!r}, got {step.env.get(digest_var)!r}"
        )
    expected_elig_env = {
        "MINOR_TAG": "${{ steps.eligibility.outputs.minor_tag }}",
        "PROMOTE_MINOR": "${{ steps.eligibility.outputs.promote_minor }}",
        "PROMOTE_LATEST": "${{ steps.eligibility.outputs.promote_latest }}",
    }
    for env_key, expected_val in expected_elig_env.items():
        if step.env.get(env_key) != expected_val:
            errors.append(
                f"promote-floating-tags ({registry_label}): env.{env_key} must be "
                f"{expected_val!r}, got {step.env.get(env_key)!r}"
            )

    script = "\n".join(step.run_lines)
    if "^sha256:[0-9a-f]{64}$" not in script:
        errors.append(
            f"promote-floating-tags ({registry_label}): must validate {digest_var} "
            "against ^sha256:[0-9a-f]{64}$"
        )
    expected_ref = f"${repo_var}@${digest_var}"
    if expected_ref not in script:
        errors.append(
            f"promote-floating-tags ({registry_label}): must inspect and promote from "
            f"{expected_ref}"
        )
    if f'imagetools inspect --raw "{expected_ref}"' not in script:
        errors.append(
            f"promote-floating-tags ({registry_label}): must re-inspect raw manifest "
            f"from {expected_ref}"
        )
    if "tools/release/check-manifest.py" not in script:
        errors.append(
            f"promote-floating-tags ({registry_label}): must re-verify manifest via "
            "tools/release/check-manifest.py"
        )
    if f'"$verified" != "${digest_var}"' not in script and f'"$verified" = "${digest_var}"' not in script:
        errors.append(
            f"promote-floating-tags ({registry_label}): must confirm verified digest "
            f"matches ${digest_var}"
        )
    if not re.search(
        rf'if \[ "\$PROMOTE_MINOR" = "true" \]; then\s+tag_args\+=\(-t "\${repo_var}:\$\{{MINOR_TAG\}}"\)\s+fi',
        script,
    ):
        errors.append(
            f"promote-floating-tags ({registry_label}): must gate -t \"${repo_var}:${{MINOR_TAG}}\" "
            "on PROMOTE_MINOR=true"
        )
    if not re.search(
        rf'if \[ "\$PROMOTE_LATEST" = "true" \]; then\s+tag_args\+=\(-t "\${repo_var}:latest"\)\s+fi',
        script,
    ):
        errors.append(
            f"promote-floating-tags ({registry_label}): must gate -t \"${repo_var}:latest\" "
            "on PROMOTE_LATEST=true"
        )
    if 'if [ "${#tag_args[@]}" -eq 0 ]; then' not in script:
        errors.append(
            f"promote-floating-tags ({registry_label}): must skip `imagetools create` "
            "cleanly when no floating aliases are eligible"
        )
    if not re.search(
        rf'docker buildx imagetools create\s+\\\s+"\$\{{tag_args\[@\]\}}"\s+\\\s+"\${repo_var}@\${digest_var}"',
        script,
    ):
        errors.append(
            f"promote-floating-tags ({registry_label}): `docker buildx imagetools create` "
            f"must use gated \"${{tag_args[@]}}\" and immutable {expected_ref}"
        )
    if MUTABLE_VERSION_TAG_RE.search(script):
        errors.append(
            f"promote-floating-tags ({registry_label}): must not reference mutable :$version tag"
        )


def _workflow_fields(text: str, *path: str) -> dict[str, str]:
    """Read direct keys under a block mapping such as on.workflow_call.outputs."""
    lines = [_strip_yaml_comment(line) for line in text.splitlines()]
    lines = [line for line in lines if line.strip()]
    for key in path:
        if f"{key}:" not in lines:
            return {}
        lines, _ = _parse_block_scalar(lines, lines.index(f"{key}:") + 1, 0)
    return {
        m.group(1): _unquote(m.group(2))
        for line in lines
        if (m := KEY_VALUE_RE.match(line))
    }


def _check_ci_gate(
    text: str, ci_text: str, jobs: dict[str, JobSpec], errors: list[str]
) -> None:
    read_only = {"contents": "read"}
    for name, workflow in (("ci", ci_text), ("release", text)):
        if _workflow_fields(workflow, "permissions") != read_only:
            errors.append(f"{name}.yml: default permissions must be contents: read")
        group = _workflow_fields(workflow, "concurrency").get("group")
        if group != name + "-${{ github.ref }}":
            errors.append(f"{name}.yml: use a distinct per-ref concurrency group")

    tags = _workflow_fields(text, "on", "push").get("tags")
    ci_push = _workflow_fields(ci_text, "on", "push")
    if (
        tags != '["v*.*.*"]'
        or ci_push != {"branches": '["**"]', "tags-ignore": tags}
        or "pull_request" not in _workflow_fields(ci_text, "on")
    ):
        errors.append("ci.yml: run on PRs, all branches and all non-release tags")
    output = _workflow_fields(ci_text, "on", "workflow_call", "outputs", "results")
    if output.get("value") != "${{ toJSON(jobs) }}":
        errors.append("ci.yml: workflow_call must return all job results and checkout commits")
    if _workflow_fields(text, "jobs", "ci") != {"uses": "./.github/workflows/ci.yml"}:
        errors.append("ci: call the local ci.yml at the same commit without extra secrets or inputs")

    ci_jobs = parse_workflow_jobs(ci_text)
    for name, job in ci_jobs.items():
        if job.outputs != {"commit": "${{ steps.checkout.outputs.commit }}"}:
            errors.append(f"ci.yml: {name} must export only the checkout commit")
        if job.if_expr or any(step.if_expr for step in job.steps):
            errors.append(f"ci.yml: {name} and all its steps must be unconditional")
    required = list(ci_jobs.values())
    if "build-and-validate" in jobs:
        build = jobs["build-and-validate"]
        required.append(build)
        gate = build.steps[1] if len(build.steps) > 1 else None
        if (
            not gate
            or gate.if_expr
            or gate.env.get("CI_RESULTS") != "${{ needs.ci.outputs.results }}"
            or gate.env.get("RELEASE_COMMIT") != "${{ steps.checkout.outputs.commit }}"
            or gate.run_lines != ["python3 tools/release/check-release-flow.py --require-ci"]
        ):
            errors.append("build-and-validate: require CI results immediately after checkout")
    for job in required:
        if job.permissions is not None and job.permissions != read_only:
            errors.append(f"{job.name}: only contents: read is required")
        checkout = job.steps[0] if job.steps else None
        if (
            not checkout
            or checkout.step_id != "checkout"
            or not (checkout.uses or "").startswith("actions/checkout@")
            or checkout.if_expr
            or "ref" in checkout.with_args
            or "repository" in checkout.with_args
        ):
            errors.append(f"{job.name}: must check out the triggering commit")
        if any(line.startswith("continue-on-error:") for line in job.code_lines):
            errors.append(f"{job.name}: must propagate failures")


def check_ci_results(ci_text: str, raw: str, sha: str, release_commit: str) -> None:
    """Require one success per actual CI job, all on the same release checkout."""
    if not re.fullmatch(r"[a-f0-9]{40}", sha) or release_commit != sha:
        raise ValueError("release checkout does not match the tagged commit")
    if not raw:
        raise ValueError("the CI workflow returned no results")
    results = json.loads(raw)
    required = parse_workflow_jobs(ci_text)
    if not isinstance(results, dict) or set(results) != set(required):
        raise ValueError("CI results must cover exactly the jobs defined in ci.yml")
    for name in required:
        job = results[name]
        if not isinstance(job, dict) or job.get("result") != "success":
            raise ValueError(f"CI job {name} did not report success")
        outputs = job.get("outputs")
        if not isinstance(outputs, dict) or outputs.get("commit") != sha:
            raise ValueError(f"CI job {name} did not report the tagged commit")


def check_workflow(text: str, ci_text: str) -> dict[str, JobSpec]:
    """Validate release workflow structure and invariants. Returns parsed jobs."""
    jobs = parse_workflow_jobs(text)
    errors: list[str] = []
    _check_ci_gate(text, ci_text, jobs, errors)

    actual_names = set(jobs.keys())
    expected_names = set(EXPECTED_JOBS)
    missing_jobs = [name for name in EXPECTED_JOBS if name not in actual_names]
    extra_jobs = sorted(actual_names - expected_names)
    if missing_jobs:
        errors.append("missing required job(s): " + ", ".join(missing_jobs))
    if extra_jobs:
        errors.append("unexpected job(s): " + ", ".join(extra_jobs))

    for name, expected_deps in EXPECTED_NEEDS.items():
        if name not in jobs:
            continue
        if name != "promote-floating-tags" and jobs[name].if_expr is not None:
            errors.append(f"job `{name}` must require successful dependencies unconditionally")
        actual_deps = jobs[name].needs
        if len(actual_deps) != len(set(actual_deps)):
            errors.append(f"job `{name}` has duplicate entries in `needs`")
        if set(actual_deps) != set(expected_deps):
            errors.append(
                f"job `{name}` needs {actual_deps!r}, expected {list(expected_deps)!r}"
            )

    # Floating-tag isolation across every job except `promote-floating-tags`.
    for name, job in jobs.items():
        if name == "promote-floating-tags":
            continue
        for line in job.code_lines:
            if FLOATING_TAG_RE.search(line):
                errors.append(
                    f"job `{name}` must not reference floating tags (:latest or :major.minor): "
                    f"{line.strip()}"
                )

    if "build-and-validate" in jobs:
        bv_script = "\n".join(
            line for step in jobs["build-and-validate"].steps for line in step.run_lines
        )
        if "tools/release/select-floating-tags.py --self-test" not in bv_script:
            errors.append(
                "build-and-validate: must run `tools/release/select-floating-tags.py --self-test`"
            )
        if "tools/release/check-release-flow.py --self-test" not in bv_script:
            errors.append(
                "build-and-validate: must run `tools/release/check-release-flow.py --self-test`"
            )
        if not re.search(r"tools/release/check-release-flow\.py(?:\s|$)", bv_script):
            errors.append(
                "build-and-validate: must run `tools/release/check-release-flow.py`"
            )

    if "stage-release" in jobs:
        stage_script = "\n".join(
            line for step in jobs["stage-release"].steps for line in step.run_lines
        )
        if "--draft" not in stage_script or "--draft=false" in stage_script:
            errors.append(
                "stage-release: must stage GitHub Release with `--draft` (and never `--draft=false`)"
            )
        if "--verify-tag" not in stage_script:
            errors.append("stage-release: must pass `--verify-tag` to `gh release`")
        if "isDraft" not in stage_script or 'is_draft" != "true"' not in stage_script:
            errors.append(
                "stage-release: must refuse to overwrite an already-published release (isDraft != true)"
            )
        if not any(
            step.uses and step.uses.startswith("actions/attest-build-provenance@")
            for step in jobs["stage-release"].steps
        ):
            errors.append("stage-release: missing `actions/attest-build-provenance` step")

    if "publish-versioned-images" in jobs:
        pub = jobs["publish-versioned-images"]
        if pub.outputs != EXPECTED_PUBLISH_OUTPUTS:
            errors.append(
                f"publish-versioned-images: outputs {pub.outputs!r} != {EXPECTED_PUBLISH_OUTPUTS!r}"
            )
        steps_by_id = {s.step_id: s for s in pub.steps if s.step_id}
        for sid in ("ghcr", "dockerhub"):
            if sid not in steps_by_id:
                errors.append(f"publish-versioned-images: missing step with `id: {sid}`")
                continue
            s_script = "\n".join(steps_by_id[sid].run_lines)
            if "tools/release/check-manifest.py" not in s_script:
                errors.append(
                    f"publish-versioned-images ({sid}): must verify manifest with check-manifest.py"
                )
            if "repo=" not in s_script or "digest=" not in s_script:
                errors.append(
                    f"publish-versioned-images ({sid}): must export repo and digest outputs"
                )
        if not any(
            step.uses
            and step.uses.startswith("actions/attest-build-provenance@")
            and step.with_args.get("subject-name") == "${{ steps.ghcr.outputs.repo }}"
            and step.with_args.get("subject-digest") == "${{ steps.ghcr.outputs.digest }}"
            for step in pub.steps
        ):
            errors.append(
                "publish-versioned-images: missing GHCR `actions/attest-build-provenance` step "
                "for steps.ghcr.outputs.{repo,digest}"
            )

    if "finalize-release" in jobs:
        fin_script = "\n".join(
            line for step in jobs["finalize-release"].steps for line in step.run_lines
        )
        if "--draft=false" not in fin_script:
            errors.append("finalize-release: must publish release with `--draft=false`")
        if "--verify-tag" not in fin_script:
            errors.append("finalize-release: must pass `--verify-tag` to `gh release edit`")
        if "isDraft" not in fin_script or 'is_draft" = "true"' not in fin_script:
            errors.append(
                "finalize-release: must inspect `isDraft` and only edit when `is_draft = true`"
            )

    if "promote-floating-tags" in jobs:
        promo = jobs["promote-floating-tags"]
        if promo.if_expr != PRERELEASE_GUARD:
            errors.append(
                "promote-floating-tags: must guard against prereleases with "
                f"`if: \"{PRERELEASE_GUARD}\"`"
            )
        conc_group = promo.concurrency.get("group", "")
        conc_cancel = promo.concurrency.get("cancel-in-progress", "")
        conc_queue = promo.concurrency.get("queue", "")
        if not conc_group:
            errors.append(
                "promote-floating-tags: must define a cross-ref `concurrency.group` "
                "to serialize floating-tag promotion across releases"
            )
        elif PER_REF_EXPR_RE.search(conc_group):
            errors.append(
                "promote-floating-tags: `concurrency.group` must serialize across all "
                f"release refs (must not depend on github.ref/ref_name/sha): {conc_group!r}"
            )
        if conc_cancel != "false":
            errors.append(
                "promote-floating-tags: `concurrency.cancel-in-progress` must be `false`, "
                f"got {conc_cancel!r}"
            )
        if conc_queue != "max":
            errors.append(
                "promote-floating-tags: `concurrency.queue` must be `max` so competing "
                f"release promotions queue sequentially instead of canceling pending runs, got {conc_queue!r}"
            )

        elig_steps = [
            (idx, s) for idx, s in enumerate(promo.steps) if s.step_id == "eligibility"
        ]
        if len(elig_steps) != 1:
            errors.append(
                "promote-floating-tags: expected exactly 1 step with `id: eligibility`"
            )
            elig_idx = -1
        else:
            elig_idx, elig = elig_steps[0]
            if elig.env.get("GH_TOKEN") != "${{ github.token }}":
                errors.append(
                    "promote-floating-tags (eligibility): env.GH_TOKEN must be "
                    "'${{ github.token }}'"
                )
            if elig.env.get("GITHUB_REPO") != "${{ github.repository }}":
                errors.append(
                    "promote-floating-tags (eligibility): env.GITHUB_REPO must be "
                    "'${{ github.repository }}'"
                )
            elig_script = "\n".join(elig.run_lines)
            if 'gh api --paginate --slurp "repos/$GITHUB_REPO/releases?per_page=100"' not in elig_script:
                errors.append(
                    "promote-floating-tags (eligibility): must query published releases with "
                    '`gh api --paginate --slurp "repos/$GITHUB_REPO/releases?per_page=100"`'
                )
            if "tools/release/select-floating-tags.py" not in elig_script:
                errors.append(
                    "promote-floating-tags (eligibility): must invoke "
                    "tools/release/select-floating-tags.py"
                )
            if '"$GITHUB_OUTPUT"' not in elig_script:
                errors.append(
                    "promote-floating-tags (eligibility): must write eligibility outputs "
                    'to "$GITHUB_OUTPUT"'
                )

        promo_script = "\n".join(line for step in promo.steps for line in step.run_lines)
        if MUTABLE_VERSION_TAG_RE.search(promo_script):
            errors.append(
                "promote-floating-tags: must promote from immutable @digest, not mutable :$version"
            )

        ghcr_steps = [(idx, s) for idx, s in enumerate(promo.steps) if "GHCR_DIGEST" in s.env]
        dh_steps = [(idx, s) for idx, s in enumerate(promo.steps) if "DOCKERHUB_DIGEST" in s.env]
        if len(ghcr_steps) != 1:
            errors.append(
                "promote-floating-tags: expected exactly 1 GHCR promotion step with env.GHCR_DIGEST"
            )
        else:
            ghcr_idx, ghcr_step = ghcr_steps[0]
            if elig_idx >= 0 and ghcr_idx <= elig_idx:
                errors.append(
                    "promote-floating-tags: eligibility step must run before GHCR promotion"
                )
            _check_promote_registry_step(
                ghcr_step,
                "ghcr",
                "GHCR_REPO",
                "GHCR_DIGEST",
                "${{ needs.publish-versioned-images.outputs.ghcr_repo }}",
                "${{ needs.publish-versioned-images.outputs.ghcr_digest }}",
                errors,
            )

        if len(dh_steps) != 1:
            errors.append(
                "promote-floating-tags: expected exactly 1 Docker Hub promotion step with env.DOCKERHUB_DIGEST"
            )
        else:
            dh_idx, dh_step = dh_steps[0]
            if elig_idx >= 0 and dh_idx <= elig_idx:
                errors.append(
                    "promote-floating-tags: eligibility step must run before Docker Hub promotion"
                )
            if dh_step.if_expr != "vars.DOCKERHUB_REPOSITORY != ''":
                errors.append(
                    "promote-floating-tags (dockerhub): must guard optional step with "
                    "`if: vars.DOCKERHUB_REPOSITORY != ''`"
                )
            _check_promote_registry_step(
                dh_step,
                "dockerhub",
                "DOCKERHUB_REPO",
                "DOCKERHUB_DIGEST",
                "${{ needs.publish-versioned-images.outputs.dockerhub_repo }}",
                "${{ needs.publish-versioned-images.outputs.dockerhub_digest }}",
                errors,
            )

    if errors:
        raise ValueError("release flow check failed:\n  - " + "\n  - ".join(errors))
    return jobs


@dataclass
class SimState:
    release_exists: bool = False
    release_draft: bool = True
    release_prerelease: bool = False
    ghcr_tags: dict[str, str] = field(default_factory=dict)
    dockerhub_tags: dict[str, str] = field(default_factory=dict)
    job_status: dict[str, str] = field(default_factory=dict)
    job_outputs: dict[str, dict[str, str]] = field(default_factory=dict)


def _eval_if_expr(if_expr: str | None, ref_name: str) -> bool:
    if not if_expr:
        return True
    if if_expr == PRERELEASE_GUARD:
        return "-" not in ref_name
    raise ValueError(f"unsupported job-level if expression in simulator: {if_expr!r}")


def _simulate_dag(
    jobs: dict[str, JobSpec],
    ref_name: str,
    *,
    fail_at: str | None = None,
    initial_state: SimState | None = None,
    only_jobs: set[str] | None = None,
) -> SimState:
    """Execute the parsed job DAG deterministically against a simulated release/registry."""
    version = ref_name.removeprefix("v")
    parts = version.split("-")[0].split(".")
    minor_tag = f"{parts[0]}.{parts[1]}"
    prev_digest = "sha256:" + "a" * 64
    new_ghcr_digest = "sha256:" + "b" * 64
    new_dh_digest = "sha256:" + "c" * 64

    if initial_state is None:
        state = SimState(
            ghcr_tags={"0.1.2": prev_digest, "0.1": prev_digest, "latest": prev_digest},
            dockerhub_tags={"0.1.2": prev_digest, "0.1": prev_digest, "latest": prev_digest},
        )
    else:
        state = initial_state

    remaining = set(only_jobs) if only_jobs is not None else set(jobs.keys())
    for name in remaining:
        state.job_status.pop(name, None)

    while remaining:
        progressed = False
        for name in [n for n in jobs if n in remaining]:
            job = jobs[name]
            if not all(dep in state.job_status for dep in job.needs):
                continue
            remaining.remove(name)
            progressed = True

            if any(state.job_status[dep] != "success" for dep in job.needs):
                state.job_status[name] = "skipped"
                continue
            if not _eval_if_expr(job.if_expr, ref_name):
                state.job_status[name] = "skipped"
                continue

            if name in ("ci", "build-and-validate"):
                state.job_status[name] = "failed" if fail_at == name else "success"

            elif name == "stage-release":
                stage_script = "\n".join(line for step in job.steps for line in step.run_lines)
                if state.release_exists and not state.release_draft:
                    state.job_status[name] = "failed"
                    continue
                if fail_at == "stage-release":
                    state.job_status[name] = "failed"
                    continue
                state.release_exists = True
                state.release_draft = "--draft=false" not in stage_script
                state.release_prerelease = "-" in version
                state.job_status[name] = "success"

            elif name == "publish-versioned-images":
                if fail_at == "publish-versioned-images:ghcr":
                    state.job_status[name] = "failed"
                    continue
                state.ghcr_tags[version] = new_ghcr_digest
                if any(FLOATING_TAG_RE.search(line) for line in job.code_lines):
                    state.ghcr_tags["latest"] = new_ghcr_digest
                    state.ghcr_tags[minor_tag] = new_ghcr_digest
                if fail_at == "publish-versioned-images:dockerhub":
                    state.job_status[name] = "failed"
                    continue
                state.dockerhub_tags[version] = new_dh_digest
                state.job_outputs[name] = {
                    "ghcr_repo": "ghcr.io/br0adcast/amnezia-rs",
                    "ghcr_digest": new_ghcr_digest,
                    "dockerhub_repo": "example/amnezia-rs",
                    "dockerhub_digest": new_dh_digest,
                }
                state.job_status[name] = "success"

            elif name == "finalize-release":
                fin_script = "\n".join(line for step in job.steps for line in step.run_lines)
                if fail_at == "finalize-release":
                    state.job_status[name] = "failed"
                    continue
                if state.release_exists and state.release_draft and "--draft=false" in fin_script:
                    state.release_draft = False
                state.job_status[name] = "success"

            elif name == "promote-floating-tags":
                if fail_at == "promote-floating-tags":
                    state.job_status[name] = "failed"
                    continue
                pub_out = state.job_outputs["publish-versioned-images"]
                state.ghcr_tags[minor_tag] = pub_out["ghcr_digest"]
                state.ghcr_tags["latest"] = pub_out["ghcr_digest"]
                state.dockerhub_tags[minor_tag] = pub_out["dockerhub_digest"]
                state.dockerhub_tags["latest"] = pub_out["dockerhub_digest"]
                state.job_status[name] = "success"

        if not progressed:
            raise AssertionError(f"cycle or unresolved needs in workflow DAG: {remaining}")

    return state


def _run_promote_shell_case(
    jobs: dict[str, JobSpec],
    repo_root: pathlib.Path,
    *,
    ref_name: str,
    releases_payload: list,
    ghcr_tags: dict[str, str],
    dockerhub_tags: dict[str, str],
    expect_eligibility_error: bool = False,
) -> tuple[list[str], dict[str, str], dict[str, str]]:
    """Execute the real promote-floating-tags step scripts with stubbed gh/docker."""
    promo = jobs["promote-floating-tags"]
    elig_step = next(s for s in promo.steps if s.step_id == "eligibility")
    ghcr_step = next(s for s in promo.steps if "GHCR_DIGEST" in s.env)
    dh_step = next(s for s in promo.steps if "DOCKERHUB_DIGEST" in s.env)

    manifest_raw = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {"digest": "sha256:" + "1" * 64, "platform": {"os": "linux", "architecture": "amd64"}},
                {"digest": "sha256:" + "2" * 64, "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}},
                {"digest": "sha256:" + "3" * 64, "platform": {"os": "linux", "architecture": "arm", "variant": "v7"}},
            ],
        },
        separators=(",", ":"),
    ).encode("utf-8")
    manifest_digest = f"sha256:{hashlib.sha256(manifest_raw).hexdigest()}"

    ghcr_repo = "ghcr.io/br0adcast/amnezia-rs"
    dh_repo = "example/amnezia-rs"
    updated_ghcr = dict(ghcr_tags)
    updated_dh = dict(dockerhub_tags)

    with tempfile.TemporaryDirectory(prefix="amnezia-release-flow-") as tmp:
        tmp_path = pathlib.Path(tmp)
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        releases_json = tmp_path / "releases.json"
        releases_json.write_text(json.dumps(releases_payload), encoding="utf-8")
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_bytes(manifest_raw)
        docker_log = tmp_path / "docker.log"
        gh_output = tmp_path / "github_output"
        gh_output.write_text("", encoding="utf-8")

        gh_stub = bin_dir / "gh"
        gh_stub.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'if [ "$1" = "api" ] && [ "$2" = "--paginate" ] && [ "$3" = "--slurp" ]; then\n'
            f'  cat "{releases_json}"\n'
            "  exit 0\n"
            "fi\n"
            'echo "unexpected gh invocation: $*" >&2\n'
            "exit 1\n",
            encoding="utf-8",
        )
        gh_stub.chmod(gh_stub.stat().st_mode | stat.S_IXUSR)

        docker_stub = bin_dir / "docker"
        docker_stub.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'if [ "${1:-}" = "buildx" ] && [ "${2:-}" = "imagetools" ] && [ "${3:-}" = "inspect" ] && [ "${4:-}" = "--raw" ]; then\n'
            f'  cat "{manifest_path}"\n'
            "  exit 0\n"
            "fi\n"
            'if [ "${1:-}" = "buildx" ] && [ "${2:-}" = "imagetools" ] && [ "${3:-}" = "create" ]; then\n'
            f'  printf "%s\\n" "$*" >> "{docker_log}"\n'
            "  exit 0\n"
            "fi\n"
            'echo "unexpected docker invocation: $*" >&2\n'
            "exit 1\n",
            encoding="utf-8",
        )
        docker_stub.chmod(docker_stub.stat().st_mode | stat.S_IXUSR)

        base_env = os.environ.copy()
        base_env["PATH"] = f"{bin_dir}:{base_env.get('PATH', '')}"
        base_env["GITHUB_REF_NAME"] = ref_name
        base_env["GITHUB_REPO"] = "br0adcast/amnezia-rs"
        base_env["GH_TOKEN"] = "stub-token"
        base_env["GITHUB_OUTPUT"] = str(gh_output)

        elig_res = subprocess.run(
            ["bash", "-euo", "pipefail", "-c", "\n".join(elig_step.run_lines)],
            cwd=repo_root,
            env=base_env,
            capture_output=True,
            text=True,
        )
        if expect_eligibility_error:
            assert elig_res.returncode != 0, (
                f"expected eligibility step to fail for {ref_name}, got rc=0"
            )
            return ([], updated_ghcr, updated_dh)

        assert elig_res.returncode == 0, (
            f"eligibility step failed for {ref_name}: {elig_res.stderr}"
        )
        outputs: dict[str, str] = {}
        for line in gh_output.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                outputs[k] = v

        for step, repo_key, digest_key, repo_val in (
            (ghcr_step, "GHCR_REPO", "GHCR_DIGEST", ghcr_repo),
            (dh_step, "DOCKERHUB_REPO", "DOCKERHUB_DIGEST", dh_repo),
        ):
            step_env = base_env.copy()
            step_env[repo_key] = repo_val
            step_env[digest_key] = manifest_digest
            step_env["MINOR_TAG"] = outputs["minor_tag"]
            step_env["PROMOTE_MINOR"] = outputs["promote_minor"]
            step_env["PROMOTE_LATEST"] = outputs["promote_latest"]
            res = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", "\n".join(step.run_lines)],
                cwd=repo_root,
                env=step_env,
                capture_output=True,
                text=True,
            )
            assert res.returncode == 0, (
                f"promote step {step.name!r} failed for {ref_name}: {res.stderr}"
            )

        calls = (
            docker_log.read_text(encoding="utf-8").splitlines()
            if docker_log.exists()
            else []
        )
        for line in calls:
            toks = line.split()
            src = toks[-1]
            assert src.endswith(f"@{manifest_digest}")
            idx = 0
            while idx < len(toks):
                if toks[idx] == "-t":
                    target = toks[idx + 1]
                    repo, tag = target.rsplit(":", 1)
                    if repo == ghcr_repo:
                        updated_ghcr[tag] = ref_name
                    elif repo == dh_repo:
                        updated_dh[tag] = ref_name
                    idx += 2
                else:
                    idx += 1

        return (calls, updated_ghcr, updated_dh)


def _test_ci_gate(
    repo_root: pathlib.Path, jobs: dict[str, JobSpec], ci_jobs: dict[str, JobSpec]
) -> None:
    """Run the read-only verification step with synthetic workflow_call results."""
    sha = "1" * 40
    other_sha = "2" * 40
    passed = {"result": "success", "outputs": {"commit": sha}}
    complete = {name: passed for name in ci_jobs}
    gate = jobs["build-and-validate"].steps[1]

    def verify(raw: str, *, checkout: str = sha, allowed: bool = False) -> None:
        check = subprocess.run(
            ["bash", "-eu", "-c", "\n".join(gate.run_lines)],
            cwd=repo_root,
            env={**os.environ, "GITHUB_SHA": sha, "RELEASE_COMMIT": checkout, "CI_RESULTS": raw},
            capture_output=True,
            text=True,
        )
        assert check.returncode == (0 if allowed else 1), (check.stderr, raw)
        state = _simulate_dag(
            jobs, "v0.2.0", fail_at="build-and-validate" if check.returncode else None
        )
        assert state.job_status["stage-release"] == ("success" if allowed else "skipped")
        assert state.release_exists == allowed

    verify(json.dumps(complete), allowed=True)
    with_metadata = {name: {**passed, "metadata": {}} for name in ci_jobs}
    verify(json.dumps(with_metadata), allowed=True)
    verify(json.dumps({**complete, "unexpected-job": passed}))
    verify(json.dumps(complete), checkout=other_sha)
    for raw in ("", "{}", "null", "malformed"):
        verify(raw)
    for name in ci_jobs:
        missing = dict(complete)
        del missing[name]
        verify(json.dumps(missing))
        for bad in (
            None,
            {**passed, "result": "failure"},
            {**passed, "result": "skipped"},
            {**passed, "result": "cancelled"},
            {"outputs": {"commit": sha}},
            {"result": "success", "outputs": None},
            {"result": "success", "outputs": {}},
            {"result": "success", "outputs": {"commit": other_sha}},
        ):
            verify(json.dumps({**complete, name: bad}))


def run_self_test(repo_workflow_path: pathlib.Path) -> None:
    repo_root = repo_workflow_path.resolve().parents[2]
    real_text = repo_workflow_path.read_text(encoding="utf-8")
    ci_text = repo_workflow_path.with_name("ci.yml").read_text(encoding="utf-8")
    jobs = check_workflow(real_text, ci_text)
    _test_ci_gate(repo_root, jobs, parse_workflow_jobs(ci_text))

    prev_digest = "sha256:" + "a" * 64
    new_ghcr_digest = "sha256:" + "b" * 64
    new_dh_digest = "sha256:" + "c" * 64

    # A failed prerequisite must leave both the release and registries untouched.
    for prerequisite in ("ci", "build-and-validate"):
        blocked = _simulate_dag(jobs, "v0.2.0", fail_at=prerequisite)
        assert blocked.job_status["stage-release"] == "skipped", prerequisite
        assert not blocked.release_exists
        assert "0.2.0" not in blocked.ghcr_tags and "0.2.0" not in blocked.dockerhub_tags

    # 1. Failure in stage-release -> release not published; floating tags untouched.
    s1 = _simulate_dag(jobs, "v0.2.0", fail_at="stage-release")
    assert s1.job_status["stage-release"] == "failed"
    assert not s1.release_exists
    assert s1.ghcr_tags == {"0.1.2": prev_digest, "0.1": prev_digest, "latest": prev_digest}
    assert s1.dockerhub_tags == {"0.1.2": prev_digest, "0.1": prev_digest, "latest": prev_digest}

    # 2a. Failure in publish-versioned-images (GHCR) -> release remains draft; floating tags untouched.
    s2a = _simulate_dag(jobs, "v0.2.0", fail_at="publish-versioned-images:ghcr")
    assert s2a.job_status["publish-versioned-images"] == "failed"
    assert s2a.job_status["finalize-release"] == "skipped"
    assert s2a.job_status["promote-floating-tags"] == "skipped"
    assert s2a.release_exists and s2a.release_draft
    assert s2a.ghcr_tags["latest"] == prev_digest and s2a.ghcr_tags["0.1"] == prev_digest
    assert s2a.dockerhub_tags["latest"] == prev_digest and s2a.dockerhub_tags["0.1"] == prev_digest

    # 2b. Failure in publish-versioned-images (Docker Hub after GHCR :0.2.0 push) ->
    # release remains draft AND floating tags remain untouched on both registries.
    s2b = _simulate_dag(jobs, "v0.2.0", fail_at="publish-versioned-images:dockerhub")
    assert s2b.job_status["publish-versioned-images"] == "failed"
    assert s2b.job_status["finalize-release"] == "skipped"
    assert s2b.job_status["promote-floating-tags"] == "skipped"
    assert s2b.release_exists and s2b.release_draft
    assert s2b.ghcr_tags["0.2.0"] == new_ghcr_digest
    assert s2b.ghcr_tags["latest"] == prev_digest and s2b.ghcr_tags["0.1"] == prev_digest
    assert "0.2" not in s2b.ghcr_tags
    assert s2b.dockerhub_tags["latest"] == prev_digest and s2b.dockerhub_tags["0.1"] == prev_digest
    assert "0.2" not in s2b.dockerhub_tags

    # 3. Failure in finalize-release -> release remains draft; floating tags untouched.
    s3 = _simulate_dag(jobs, "v0.2.0", fail_at="finalize-release")
    assert s3.job_status["finalize-release"] == "failed"
    assert s3.job_status["promote-floating-tags"] == "skipped"
    assert s3.release_exists and s3.release_draft
    assert s3.ghcr_tags["latest"] == prev_digest and s3.ghcr_tags["0.1"] == prev_digest
    assert "0.2" not in s3.ghcr_tags
    assert s3.dockerhub_tags["latest"] == prev_digest and s3.dockerhub_tags["0.1"] == prev_digest
    assert "0.2" not in s3.dockerhub_tags

    # 4. Transient failure in promote-floating-tags -> release IS published;
    # retrying promote-floating-tags succeeds idempotently and updates :0.2 and :latest.
    s4 = _simulate_dag(jobs, "v0.2.0", fail_at="promote-floating-tags")
    assert s4.job_status["finalize-release"] == "success"
    assert s4.job_status["promote-floating-tags"] == "failed"
    assert s4.release_exists and not s4.release_draft
    assert s4.ghcr_tags["latest"] == prev_digest and s4.dockerhub_tags["latest"] == prev_digest

    s4_retry = _simulate_dag(
        jobs, "v0.2.0", initial_state=s4, only_jobs={"promote-floating-tags"}
    )
    assert s4_retry.job_status["promote-floating-tags"] == "success"
    assert s4_retry.ghcr_tags["0.2"] == new_ghcr_digest
    assert s4_retry.ghcr_tags["latest"] == new_ghcr_digest
    assert s4_retry.ghcr_tags["0.1"] == prev_digest
    assert s4_retry.dockerhub_tags["0.2"] == new_dh_digest
    assert s4_retry.dockerhub_tags["latest"] == new_dh_digest
    assert s4_retry.dockerhub_tags["0.1"] == prev_digest

    # Idempotent re-run of both finalize-release and promote-floating-tags succeeds cleanly.
    s4_idempotent = _simulate_dag(
        jobs,
        "v0.2.0",
        initial_state=s4_retry,
        only_jobs={"finalize-release", "promote-floating-tags"},
    )
    assert s4_idempotent.job_status["finalize-release"] == "success"
    assert s4_idempotent.job_status["promote-floating-tags"] == "success"
    assert not s4_idempotent.release_draft

    # 5. Prerelease v0.2.0-rc.1 -> finalize-release publishes prerelease;
    # promote-floating-tags skipped; floating tags untouched.
    s5 = _simulate_dag(jobs, "v0.2.0-rc.1")
    assert s5.job_status["finalize-release"] == "success"
    assert s5.job_status["promote-floating-tags"] == "skipped"
    assert s5.release_exists and not s5.release_draft and s5.release_prerelease
    assert s5.ghcr_tags["0.2.0-rc.1"] == new_ghcr_digest
    assert s5.ghcr_tags["latest"] == prev_digest and s5.ghcr_tags["0.1"] == prev_digest
    assert "0.2" not in s5.ghcr_tags
    assert s5.dockerhub_tags["latest"] == prev_digest and s5.dockerhub_tags["0.1"] == prev_digest
    assert "0.2" not in s5.dockerhub_tags

    # 6. Real shell execution of promote-floating-tags steps for retry/backport safety.
    def _rel(tag: str, *, draft: bool = False, prerelease: bool = False) -> dict:
        return {"tag_name": tag, "draft": draft, "prerelease": prerelease}

    # 6a. Newest release v0.2.0 updates both :0.2 and :latest on both registries.
    calls_new, ghcr_new, dh_new = _run_promote_shell_case(
        jobs,
        repo_root,
        ref_name="v0.2.0",
        releases_payload=[[_rel("v0.1.2"), _rel("v0.2.0")]],
        ghcr_tags={"0.1": "v0.1.2", "latest": "v0.1.2"},
        dockerhub_tags={"0.1": "v0.1.2", "latest": "v0.1.2"},
    )
    assert len(calls_new) == 2
    assert ghcr_new == {"0.1": "v0.1.2", "0.2": "v0.2.0", "latest": "v0.2.0"}
    assert dh_new == {"0.1": "v0.1.2", "0.2": "v0.2.0", "latest": "v0.2.0"}

    # 6b. Retrying older patch v0.1.3 after v0.1.4 was promoted performs ZERO
    # imagetools writes and preserves both :0.1 and :latest on v0.1.4.
    calls_old_patch, ghcr_old_patch, dh_old_patch = _run_promote_shell_case(
        jobs,
        repo_root,
        ref_name="v0.1.3",
        releases_payload=[[_rel("v0.1.2"), _rel("v0.1.3")], [_rel("v0.1.4")]],
        ghcr_tags={"0.1": "v0.1.4", "latest": "v0.1.4"},
        dockerhub_tags={"0.1": "v0.1.4", "latest": "v0.1.4"},
    )
    assert calls_old_patch == [], f"expected zero registry mutations, got {calls_old_patch}"
    assert ghcr_old_patch == {"0.1": "v0.1.4", "latest": "v0.1.4"}
    assert dh_old_patch == {"0.1": "v0.1.4", "latest": "v0.1.4"}

    # 6c. Maintenance backport v0.1.3 after v0.2.0 updates ONLY :0.1 and leaves
    # :latest pointing at v0.2.0.
    calls_backport, ghcr_backport, dh_backport = _run_promote_shell_case(
        jobs,
        repo_root,
        ref_name="v0.1.3",
        releases_payload=[[_rel("v0.1.2"), _rel("v0.1.3"), _rel("v0.2.0")]],
        ghcr_tags={"0.1": "v0.1.2", "0.2": "v0.2.0", "latest": "v0.2.0"},
        dockerhub_tags={"0.1": "v0.1.2", "0.2": "v0.2.0", "latest": "v0.2.0"},
    )
    assert len(calls_backport) == 2
    assert all(":latest" not in c for c in calls_backport)
    assert ghcr_backport == {"0.1": "v0.1.3", "0.2": "v0.2.0", "latest": "v0.2.0"}
    assert dh_backport == {"0.1": "v0.1.3", "0.2": "v0.2.0", "latest": "v0.2.0"}

    # 6d. Retrying v0.1.2 after v0.1.3 backport and v0.2.0 performs ZERO writes.
    calls_stale, ghcr_stale, dh_stale = _run_promote_shell_case(
        jobs,
        repo_root,
        ref_name="v0.1.2",
        releases_payload=[[_rel("v0.1.2"), _rel("v0.1.3"), _rel("v0.2.0")]],
        ghcr_tags={"0.1": "v0.1.3", "0.2": "v0.2.0", "latest": "v0.2.0"},
        dockerhub_tags={"0.1": "v0.1.3", "0.2": "v0.2.0", "latest": "v0.2.0"},
    )
    assert calls_stale == []
    assert ghcr_stale == {"0.1": "v0.1.3", "0.2": "v0.2.0", "latest": "v0.2.0"}
    assert dh_stale == {"0.1": "v0.1.3", "0.2": "v0.2.0", "latest": "v0.2.0"}

    # 6e. Unpublished draft target fails closed with zero registry writes.
    calls_draft, _, _ = _run_promote_shell_case(
        jobs,
        repo_root,
        ref_name="v0.2.0",
        releases_payload=[[_rel("v0.1.2"), _rel("v0.2.0", draft=True)]],
        ghcr_tags={"0.1": "v0.1.2", "latest": "v0.1.2"},
        dockerhub_tags={"0.1": "v0.1.2", "latest": "v0.1.2"},
        expect_eligibility_error=True,
    )
    assert calls_draft == []

    # Negative parser tests on mutations of the real workflow.
    def _expect_reject(workflow_text: str, desc: str, ci: str = ci_text) -> None:
        try:
            check_workflow(workflow_text, ci)
        except ValueError:
            return
        raise AssertionError(f"expected check_workflow to reject: {desc}")

    for old, new in (
        ("uses: ./.github/workflows/ci.yml", "uses: example/other/.github/workflows/ci.yml@main"),
        ("release-${{ github.ref }}", "ci-${{ github.ref }}"),
        ("      contents: read", "      contents: write"),
        ("needs: [ci, build-and-validate]", "needs: build-and-validate"),
        ("needs: [ci, build-and-validate]", "needs: ci"),
        ("needs: ci", "needs: []"),
        ("  stage-release:\n", "  stage-release:\n    if: always()\n"),
        ("  ci:\n", "  ci:\n    secrets: inherit\n"),
        ("needs.ci.outputs.results", "github.sha"),
        ("steps.checkout.outputs.commit", "github.sha"),
        ("check-release-flow.py --require-ci", "check-release-flow.py"),
        (
            "        env:\n          CI_RESULTS:",
            "        continue-on-error: true\n        env:\n          CI_RESULTS:",
        ),
    ):
        changed = real_text.replace(old, new, 1)
        assert changed != real_text, old
        _expect_reject(changed, f"release mutation: {old} -> {new}")

    for old, new in (
        ("  workflow_call:", "  workflow_dispatch:"),
        ("toJSON(jobs)", "toJSON(github)"),
        ("      contents: read", "      contents: write"),
        ('tags-ignore: ["v*.*.*"]', 'tags-ignore: ["*"]'),
        ('    branches: ["**"]', '    branches: ["main"]'),
        ("  pull_request:\n", ""),
        ("ci-${{ github.ref }}", "${{ github.workflow }}-${{ github.ref }}"),
        ("steps.checkout.outputs.commit", "github.sha"),
        ("          fetch-depth: 0", "          ref: main"),
        ("  secret-scan:\n", "  secret-scan:\n    if: false\n"),
        ("  docker-source-build:\n", "  docker-source-build:\n    continue-on-error: true\n"),
        ("- name: Privileged network namespace tests", "- if: false"),
        ("- name: Unprivileged subprocess tests", "- if: false"),
        ("- name: Execute aarch64 and armv7 unit and golden tests (QEMU)", "- if: false"),
    ):
        changed = ci_text.replace(old, new, 1)
        assert changed != ci_text, old
        _expect_reject(real_text, f"CI mutation: {old} -> {new}", changed)

    bad_floating_in_publish = real_text.replace(
        '          echo "digest=$digest" >> "$GITHUB_OUTPUT"\n',
        '          echo "digest=$digest" >> "$GITHUB_OUTPUT"\n'
        '          docker buildx imagetools create -t "$ghcr_repo:latest" "$ghcr_repo@$digest"\n',
        1,
    )
    assert bad_floating_in_publish != real_text
    _expect_reject(bad_floating_in_publish, "publish-versioned-images touching :latest")

    bad_missing_finalize_need = real_text.replace(
        "  promote-floating-tags:\n    needs: [publish-versioned-images, finalize-release]",
        "  promote-floating-tags:\n    needs: [publish-versioned-images]",
        1,
    )
    assert bad_missing_finalize_need != real_text
    _expect_reject(
        bad_missing_finalize_need, "promote-floating-tags omitting finalize-release from needs"
    )

    bad_missing_prerelease_guard = real_text.replace(
        "    if: \"!contains(github.ref_name, '-')\"\n",
        "",
        1,
    )
    assert bad_missing_prerelease_guard != real_text
    _expect_reject(
        bad_missing_prerelease_guard, "promote-floating-tags omitting prerelease if guard"
    )

    bad_missing_concurrency = real_text.replace(
        "    concurrency:\n      group: release-promote-floating-tags\n      cancel-in-progress: false\n      queue: max\n",
        "",
        1,
    )
    assert bad_missing_concurrency != real_text
    _expect_reject(
        bad_missing_concurrency, "promote-floating-tags omitting cross-ref concurrency"
    )

    bad_per_ref_concurrency = real_text.replace(
        "      group: release-promote-floating-tags\n",
        "      group: release-promote-${{ github.ref }}\n",
        1,
    )
    assert bad_per_ref_concurrency != real_text
    _expect_reject(
        bad_per_ref_concurrency, "promote-floating-tags using per-ref concurrency group"
    )

    bad_cancel_in_progress = real_text.replace(
        "    concurrency:\n      group: release-promote-floating-tags\n      cancel-in-progress: false\n      queue: max\n",
        "    concurrency:\n      group: release-promote-floating-tags\n      cancel-in-progress: true\n      queue: max\n",
        1,
    )
    assert bad_cancel_in_progress != real_text
    _expect_reject(
        bad_cancel_in_progress, "promote-floating-tags setting cancel-in-progress: true"
    )

    bad_missing_queue_max = real_text.replace(
        "      cancel-in-progress: false\n      queue: max\n",
        "      cancel-in-progress: false\n",
        1,
    )
    assert bad_missing_queue_max != real_text
    _expect_reject(
        bad_missing_queue_max, "promote-floating-tags omitting concurrency queue: max"
    )

    bad_queue_single = real_text.replace(
        "      queue: max\n",
        "      queue: single\n",
        1,
    )
    assert bad_queue_single != real_text
    _expect_reject(
        bad_queue_single, "promote-floating-tags using concurrency queue: single"
    )

    bad_missing_eligibility = real_text.replace("id: eligibility", "id: other", 1)
    assert bad_missing_eligibility != real_text
    _expect_reject(
        bad_missing_eligibility, "promote-floating-tags missing eligibility step"
    )

    bad_unconditional_latest = real_text.replace(
        '            "${tag_args[@]}" \\\n'
        '            "$GHCR_REPO@$GHCR_DIGEST"',
        '            -t "$GHCR_REPO:latest" \\\n'
        '            "$GHCR_REPO@$GHCR_DIGEST"',
        1,
    )
    assert bad_unconditional_latest != real_text
    _expect_reject(
        bad_unconditional_latest, "promote-floating-tags updating :latest unconditionally"
    )

    bad_mutable_tag_promote = real_text.replace(
        '            "$GHCR_REPO@$GHCR_DIGEST"',
        '            "$GHCR_REPO:$version"',
        1,
    )
    assert bad_mutable_tag_promote != real_text
    _expect_reject(
        bad_mutable_tag_promote, "promote-floating-tags promoting from :$version instead of @digest"
    )

    bad_missing_draft = real_text.replace("              --draft \\\n", "", 2)
    assert bad_missing_draft != real_text
    _expect_reject(bad_missing_draft, "stage-release missing --draft")

    print("check-release-flow.py: self-test ok")


def main() -> None:
    default_workflow = pathlib.Path(__file__).resolve().parents[2] / ".github/workflows/release.yml"
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--workflow",
        type=pathlib.Path,
        default=default_workflow,
        help="Path to release workflow YAML beside ci.yml (default: .github/workflows/release.yml)",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument(
        "--require-ci", action="store_true",
        help="Verify CI_RESULTS and RELEASE_COMMIT against GITHUB_SHA before building",
    )
    args = parser.parse_args()

    if args.self_test:
        run_self_test(args.workflow)
        return

    try:
        text = args.workflow.read_text(encoding="utf-8")
        ci_text = args.workflow.with_name("ci.yml").read_text(encoding="utf-8")
        check_workflow(text, ci_text)
        if args.require_ci:
            check_ci_results(
                ci_text, os.environ.get("CI_RESULTS", ""),
                os.environ.get("GITHUB_SHA", ""), os.environ.get("RELEASE_COMMIT", ""),
            )
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)

    print(
        f"ok: {args.workflow} requires tagged CI before staged draft-first release and serialized, "
        "eligibility-gated floating-tag promotion"
    )


if __name__ == "__main__":
    main()
