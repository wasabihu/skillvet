"""GitHub Composite Action entrypoint for skillvet (pure Python 3.9+ stdlib).

Reads all action inputs exclusively from environment variables (preventing
shell command injection), invokes `python -m skillvet scan` with an explicit
argument list, emits escaped GitHub Actions PR annotations, writes a Markdown
report to `$GITHUB_STEP_SUMMARY`, records structured outputs to
`$GITHUB_OUTPUT`, and exits with the underlying scan exit code.
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, TextIO

if __package__ in (None, ""):
    _repo_root = str(Path(__file__).resolve().parent.parent)
    if _repo_root not in sys.path:
        sys.path.insert(0, _repo_root)

from skillvet import __version__

VALID_FAIL_ON = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"})
VALID_MIN_SEVERITY = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"})
SEV_ORDER: dict[str, int] = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
GRADE_ORDER: dict[str, int] = {"BLOCK": 3, "HIGH_RISK": 2, "REVIEW": 1, "PASS": 0}
GRADE_BADGE: dict[str, str] = {
    "PASS": "✅ PASS",
    "REVIEW": "⚠️ REVIEW",
    "HIGH_RISK": "🟠 HIGH_RISK",
    "BLOCK": "🛑 BLOCK",
    "ERROR": "❌ ERROR",
}
SEVERITY_TO_ANNOTATION: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "notice",
    "INFO": "notice",
}
MAX_ANNOTATIONS = 50
MAX_SUMMARY_FINDINGS = 50


class ConfigError(ValueError):
    """Raised when a GitHub Action input fails strict allowlist validation."""


@dataclass(frozen=True)
class ActionConfig:
    targets: tuple[str, ...]
    fail_on: str
    min_severity: str
    discover_skills: bool
    include_tests: bool
    write_summary: bool
    annotate: bool
    sarif_file: str


def _parse_bool(raw: str | None, *, name: str, default: bool) -> bool:
    if raw is None or not raw.strip():
        return default
    norm = raw.strip().lower()
    if norm in ("true", "1", "yes"):
        return True
    if norm in ("false", "0", "no"):
        return False
    raise ConfigError(f"Invalid boolean value for '{name}': {raw!r} (expected 'true' or 'false').")


def _parse_choice(raw: str | None, *, name: str, valid: frozenset[str], default: str) -> str:
    if raw is None or not raw.strip():
        return default
    norm = raw.strip().upper()
    if norm not in valid:
        allowed = ", ".join(sorted(valid))
        raise ConfigError(f"Invalid value for '{name}': {raw!r} (expected one of: {allowed}).")
    return norm


def _parse_targets(raw: str | None) -> tuple[str, ...]:
    if raw is None or not raw.strip():
        return (".",)
    targets: list[str] = []
    for line in raw.replace("\r\n", "\n").split("\n"):
        item = line.strip()
        if not item:
            continue
        if "\x00" in item:
            raise ConfigError("Input 'path' contains an invalid NUL byte.")
        targets.append(item)
    return tuple(targets) if targets else (".",)


def _parse_optional_path(raw: str | None, *, name: str) -> str:
    if raw is None:
        return ""
    val = raw.strip()
    if not val:
        return ""
    if any(ch in val for ch in ("\x00", "\n", "\r")):
        raise ConfigError(f"Input '{name}' contains invalid control characters.")
    return val


def parse_config(env: Mapping[str, str]) -> ActionConfig:
    """Parse and strictly validate GitHub Action inputs from environment variables."""
    return ActionConfig(
        targets=_parse_targets(env.get("INPUT_PATH")),
        fail_on=_parse_choice(env.get("INPUT_FAIL_ON"), name="fail-on", valid=VALID_FAIL_ON, default="HIGH"),
        min_severity=_parse_choice(
            env.get("INPUT_MIN_SEVERITY"),
            name="min-severity",
            valid=VALID_MIN_SEVERITY,
            default="MEDIUM",
        ),
        discover_skills=_parse_bool(env.get("INPUT_DISCOVER_SKILLS"), name="discover-skills", default=True),
        include_tests=_parse_bool(env.get("INPUT_INCLUDE_TESTS"), name="include-tests", default=False),
        write_summary=_parse_bool(env.get("INPUT_WRITE_SUMMARY"), name="write-summary", default=True),
        annotate=_parse_bool(env.get("INPUT_ANNOTATE"), name="annotate", default=True),
        sarif_file=_parse_optional_path(env.get("INPUT_SARIF_FILE"), name="sarif-file"),
    )


def escape_command_data(value: str) -> str:
    """Escape message text for GitHub Actions workflow commands (`::error::...`)."""
    return (
        str(value)
        .replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
    )


def escape_command_property(value: str) -> str:
    """Escape property values (`file=`, `line=`, `title=`) in workflow commands."""
    return (
        escape_command_data(value)
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def format_annotation(
    *,
    level: str,
    file_path: str | None,
    line: int | None,
    title: str,
    message: str,
) -> str:
    """Build a single escaped GitHub Actions annotation command."""
    props: list[str] = []
    if file_path:
        props.append(f"file={escape_command_property(file_path)}")
    if line is not None and int(line) > 0:
        props.append(f"line={int(line)}")
    if title:
        props.append(f"title={escape_command_property(title)}")
    prop_str = (" " + ",".join(props)) if props else ""
    return f"::{level}{prop_str}::{escape_command_data(message)}"


def _strip_dot_slash(path_str: str) -> str:
    s = path_str.replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def resolve_annotation_file(
    result: Mapping[str, Any],
    finding: Mapping[str, Any],
    workspace: Path,
) -> str:
    """Resolve a finding's file path relative to the repository workspace."""
    raw_file = _strip_dot_slash(str(finding.get("file") or "").strip())
    raw_result_path = str(result.get("path") or "").strip()

    if raw_result_path:
        try:
            res_path = Path(raw_result_path)
            ws_real = workspace.resolve()
            if res_path.is_file():
                try:
                    parent_rel = res_path.parent.resolve().relative_to(ws_real)
                    cand = (parent_rel / res_path.name).as_posix() if parent_rel != Path(".") else res_path.name
                    return _strip_dot_slash(cand)
                except ValueError:
                    pass
            else:
                rel_root = res_path.resolve().relative_to(ws_real)
                if raw_file and raw_file != ".":
                    cand = (rel_root / raw_file).as_posix() if rel_root != Path(".") else raw_file
                else:
                    cand = rel_root.as_posix()
                return _strip_dot_slash(cand)
        except (OSError, ValueError):
            pass

    return raw_file or _strip_dot_slash(str(result.get("label") or "SKILL.md"))


def collect_annotations(
    results: list[dict[str, Any]],
    *,
    min_severity: str,
    workspace: Path,
    max_annotations: int = MAX_ANNOTATIONS,
) -> list[str]:
    """Convert scan findings into sorted, escaped GitHub Actions annotation lines."""
    min_rank = SEV_ORDER.get(min_severity, 0)
    ranked: list[tuple[int, str, int, str, dict[str, Any], dict[str, Any]]] = []

    for res in results:
        for finding in res.get("findings") or ():
            sev = str(finding.get("severity") or "INFO").upper()
            rank = SEV_ORDER.get(sev, 0)
            if rank < min_rank:
                continue
            rel_file = resolve_annotation_file(res, finding, workspace)
            try:
                line_no = max(1, int(finding.get("line") or 1))
            except (TypeError, ValueError):
                line_no = 1
            rule_id = str(finding.get("rule_id") or "FINDING")
            ranked.append((-rank, rel_file, line_no, rule_id, res, finding))

    ranked.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
    lines: list[str] = []
    for _, rel_file, line_no, rule_id, _, finding in ranked[:max_annotations]:
        sev = str(finding.get("severity") or "INFO").upper()
        level = SEVERITY_TO_ANNOTATION.get(sev, "notice")
        reason = str(finding.get("reason") or "").strip()
        snippet = str(finding.get("snippet") or "").strip()
        msg = f"[{sev}] {reason}" if reason else f"[{sev}] {rule_id}"
        if snippet:
            msg = f"{msg} | snippet: {snippet[:200]}"
        lines.append(
            format_annotation(
                level=level,
                file_path=rel_file,
                line=line_no,
                title=f"skillvet {sev} {rule_id}",
                message=msg,
            )
        )
    return lines


def _md_escape_text(value: str) -> str:
    return (
        str(value)
        .replace("\r\n", " ")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("|", "\\|")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _md_inline_code(value: str) -> str:
    clean = str(value).replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("|", "\\|")
    ticks = "`"
    while ticks in clean:
        ticks += "`"
    if clean.startswith("`") or clean.endswith("`"):
        return f"{ticks} {clean} {ticks}"
    return f"{ticks}{clean}{ticks}"


def summarize_results(results: list[dict[str, Any]], exit_code: int) -> tuple[str, dict[str, int]]:
    """Compute overall verdict and aggregate severity counts."""
    counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    worst_grade = "PASS"
    for res in results:
        grade = str(res.get("grade") or "PASS")
        if GRADE_ORDER.get(grade, -1) > GRADE_ORDER.get(worst_grade, 0):
            worst_grade = grade
        res_counts = res.get("counts") or {}
        for sev in counts:
            counts[sev] += int(res_counts.get(sev, 0))

    if exit_code not in (0, 2):
        verdict = "ERROR"
    elif not results:
        verdict = "PASS" if exit_code == 0 else "ERROR"
    else:
        verdict = worst_grade
    return verdict, counts


def render_step_summary(
    results: list[dict[str, Any]],
    *,
    verdict: str,
    counts: Mapping[str, int],
    config: ActionConfig,
    workspace: Path,
) -> str:
    """Render a concise, injection-safe GitHub Job Summary Markdown report."""
    total_files = sum(int(r.get("files_scanned") or 0) for r in results)
    total_scripts = sum(int(r.get("scripts_scanned") or 0) for r in results)
    badge = GRADE_BADGE.get(verdict, verdict)

    lines = [
        f"## {badge} — skillvet Security Check (`v{__version__}`)",
        "",
        (
            f"- **Gate (`fail-on`)**: `{config.fail_on}` | "
            f"**Skills scanned**: **{len(results)}** ({total_files} files, {total_scripts} scripts)"
        ),
        (
            f"- **Findings**: CRITICAL `{counts['CRITICAL']}` · HIGH `{counts['HIGH']}` · "
            f"MEDIUM `{counts['MEDIUM']}` · LOW `{counts['LOW']}` · INFO `{counts['INFO']}`"
        ),
    ]
    if config.sarif_file:
        lines.append(f"- **SARIF report**: {_md_inline_code(config.sarif_file)}")

    if results:
        lines.extend(
            [
                "",
                "| Verdict | Skill | Files / Scripts | External Domains | Capabilities | Findings (C/H/M/L) |",
                "|---|---|---:|---:|---|---|",
            ]
        )
        sorted_results = sorted(
            results,
            key=lambda r: (-GRADE_ORDER.get(str(r.get("grade") or "PASS"), 0), str(r.get("label") or "")),
        )
        for res in sorted_results:
            grade = str(res.get("grade") or "PASS")
            perms = res.get("permissions") or {}
            tags: list[str] = []
            if perms.get("reads_credentials"):
                tags.append("credentials")
            if perms.get("modifies_persistence_or_agents"):
                tags.append("persistence")
            if perms.get("remote_install_or_binary"):
                tags.append("remote-install/binary")
            if perms.get("dynamic_code_or_shell"):
                tags.append("dynamic-exec")
            if perms.get("telemetry_or_fingerprinting"):
                tags.append("telemetry")
            tag_str = ", ".join(tags) if tags else "—"
            rc = res.get("counts") or {}
            lines.append(
                f"| **{GRADE_BADGE.get(grade, _md_escape_text(grade))}** "
                f"| {_md_inline_code(str(res.get('label') or ''))} "
                f"| {int(res.get('files_scanned') or 0)}/{int(res.get('scripts_scanned') or 0)} "
                f"| {int(perms.get('external_domains_count') or 0)} "
                f"| {tag_str} "
                f"| {int(rc.get('CRITICAL') or 0)}/{int(rc.get('HIGH') or 0)}/{int(rc.get('MEDIUM') or 0)}/{int(rc.get('LOW') or 0)} |"
            )

    min_rank = SEV_ORDER.get(config.min_severity, 0)
    flat_findings: list[tuple[int, str, int, str, dict[str, Any]]] = []
    for res in results:
        for finding in res.get("findings") or ():
            sev = str(finding.get("severity") or "INFO").upper()
            rank = SEV_ORDER.get(sev, 0)
            if rank < min_rank:
                continue
            rel_file = resolve_annotation_file(res, finding, workspace)
            try:
                line_no = max(1, int(finding.get("line") or 1))
            except (TypeError, ValueError):
                line_no = 1
            flat_findings.append((-rank, rel_file, line_no, str(finding.get("rule_id") or ""), finding))

    flat_findings.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
    lines.append("")
    if not flat_findings:
        lines.append(f"No findings at or above `{config.min_severity}`.")
    else:
        lines.extend(
            [
                f"### Findings (`>= {config.min_severity}`)",
                "",
                "| Severity | Rule | Location | Details |",
                "|---|---|---|---|",
            ]
        )
        for _, rel_file, line_no, rule_id, finding in flat_findings[:MAX_SUMMARY_FINDINGS]:
            sev = str(finding.get("severity") or "INFO").upper()
            reason = _md_escape_text(str(finding.get("reason") or ""))
            snippet = str(finding.get("snippet") or "").strip()
            detail = reason
            if snippet:
                detail = f"{reason}<br>Snippet: {_md_inline_code(snippet[:160])}"
            lines.append(
                f"| `{sev}` | {_md_inline_code(rule_id)} "
                f"| {_md_inline_code(f'{rel_file}:{line_no}')} | {detail} |"
            )
        if len(flat_findings) > MAX_SUMMARY_FINDINGS:
            lines.append("")
            lines.append(
                f"_… {len(flat_findings) - MAX_SUMMARY_FINDINGS} additional finding(s) omitted; "
                "inspect the `report-json` output for the complete list._"
            )

    return "\n".join(lines) + "\n"


def write_github_outputs(output_path: Path, values: Mapping[str, str]) -> None:
    """Append key-value outputs to `$GITHUB_OUTPUT` safely (handling multiline values)."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    chunks: list[str] = []
    for key, raw_val in values.items():
        val = str(raw_val)
        if "\n" in val or "\r" in val:
            delim = f"__SKILLVET_EOF_{secrets.token_hex(8)}__"
            while delim in val:
                delim = f"__SKILLVET_EOF_{secrets.token_hex(8)}__"
            chunks.append(f"{key}<<{delim}\n{val}\n{delim}\n")
        else:
            chunks.append(f"{key}={val}\n")
    with output_path.open("a", encoding="utf-8") as fh:
        fh.writelines(chunks)


def _create_report_json_path(env: Mapping[str, str]) -> Path:
    runner_temp = (env.get("RUNNER_TEMP") or "").strip()
    temp_dir = Path(runner_temp) if runner_temp else Path(tempfile.gettempdir())
    temp_dir.mkdir(parents=True, exist_ok=True)
    fd, path_str = tempfile.mkstemp(prefix="skillvet-report-", suffix=".json", dir=str(temp_dir))
    os.close(fd)
    return Path(path_str)


def _build_scan_argv(config: ActionConfig, report_json_path: Path) -> list[str]:
    argv = [
        sys.executable,
        "-m",
        "skillvet",
        "scan",
        "--format",
        "text",
        "--min-severity",
        config.min_severity,
        "--json-out",
        str(report_json_path),
    ]
    if config.discover_skills:
        argv.append("--discover-skills")
    if config.include_tests:
        argv.append("--include-tests")
    if config.fail_on != "NONE":
        argv.extend(["--fail-on", config.fail_on])
    if config.sarif_file:
        argv.extend(["--sarif-out", config.sarif_file])
    argv.append("--")
    argv.extend(config.targets)
    return argv


def _build_subprocess_env(env: Mapping[str, str], repo_root: Path) -> dict[str, str]:
    sub_env = dict(env)
    existing = sub_env.get("PYTHONPATH", "")
    root_str = str(repo_root)
    if existing:
        parts = existing.split(os.pathsep)
        if root_str not in parts:
            sub_env["PYTHONPATH"] = os.pathsep.join([root_str, existing])
    else:
        sub_env["PYTHONPATH"] = root_str
    return sub_env


def _record_error_outputs(env: Mapping[str, str], exit_code: int, report_json: str = "") -> None:
    gh_out = (env.get("GITHUB_OUTPUT") or "").strip()
    if gh_out:
        write_github_outputs(
            Path(gh_out),
            {
                "verdict": "ERROR",
                "exit-code": str(exit_code),
                "report-json": report_json,
                "skills-scanned": "0",
                "findings-total": "0",
                "findings-critical": "0",
                "findings-high": "0",
                "findings-medium": "0",
                "findings-low": "0",
                "sarif-file": "",
            },
        )


def run_action(
    env: Mapping[str, str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    cwd: Path | None = None,
) -> int:
    """Execute the GitHub Action workflow end-to-end and return the process exit code."""
    eff_env = os.environ if env is None else env
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr

    try:
        config = parse_config(eff_env)
    except ConfigError as exc:
        msg = str(exc)
        print(f"[skillvet] {msg}", file=err)
        print(
            format_annotation(
                level="error",
                file_path=None,
                line=None,
                title="skillvet configuration error",
                message=msg,
            ),
            file=out,
        )
        _record_error_outputs(eff_env, exit_code=2)
        return 2

    repo_root = Path(__file__).resolve().parent.parent
    workspace_raw = (eff_env.get("GITHUB_WORKSPACE") or "").strip()
    workspace = Path(workspace_raw) if workspace_raw else (cwd or Path.cwd())
    report_json_path = _create_report_json_path(eff_env)

    argv = _build_scan_argv(config, report_json_path)
    sub_env = _build_subprocess_env(eff_env, repo_root)

    proc = subprocess.run(
        argv,
        cwd=str(cwd) if cwd is not None else None,
        env=sub_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    if proc.stdout:
        out.write(proc.stdout)
        if not proc.stdout.endswith("\n"):
            out.write("\n")
    if proc.stderr:
        err.write(proc.stderr)
        if not proc.stderr.endswith("\n"):
            err.write("\n")

    results: list[dict[str, Any]] = []
    parse_error = False
    try:
        loaded = json.loads(report_json_path.read_text(encoding="utf-8"))
        if isinstance(loaded, list):
            results = loaded
        else:
            parse_error = True
    except (OSError, json.JSONDecodeError):
        parse_error = True

    exit_code = int(proc.returncode)
    if parse_error:
        exit_code = exit_code if exit_code != 0 else 1
        msg = f"Failed to read structured JSON report at {report_json_path}."
        print(f"[skillvet] {msg}", file=err)
        if config.annotate:
            print(
                format_annotation(
                    level="error",
                    file_path=None,
                    line=None,
                    title="skillvet execution error",
                    message=msg,
                ),
                file=out,
            )
        _record_error_outputs(eff_env, exit_code=exit_code, report_json=str(report_json_path))
        return exit_code

    verdict, counts = summarize_results(results, exit_code)

    if config.annotate:
        for ann in collect_annotations(results, min_severity=config.min_severity, workspace=workspace):
            print(ann, file=out)

    gh_summary = (eff_env.get("GITHUB_STEP_SUMMARY") or "").strip()
    if config.write_summary and gh_summary:
        summary_md = render_step_summary(
            results,
            verdict=verdict,
            counts=counts,
            config=config,
            workspace=workspace,
        )
        summary_path = Path(gh_summary)
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        with summary_path.open("a", encoding="utf-8") as fh:
            fh.write(summary_md)

    gh_out = (eff_env.get("GITHUB_OUTPUT") or "").strip()
    if gh_out:
        sarif_out_val = config.sarif_file if (config.sarif_file and Path(config.sarif_file).exists()) else config.sarif_file
        write_github_outputs(
            Path(gh_out),
            {
                "verdict": verdict,
                "exit-code": str(exit_code),
                "report-json": str(report_json_path),
                "skills-scanned": str(len(results)),
                "findings-total": str(sum(counts.values())),
                "findings-critical": str(counts["CRITICAL"]),
                "findings-high": str(counts["HIGH"]),
                "findings-medium": str(counts["MEDIUM"]),
                "findings-low": str(counts["LOW"]),
                "sarif-file": sarif_out_val,
            },
        )

    return exit_code


def main() -> int:
    return run_action()


if __name__ == "__main__":
    raise SystemExit(main())
