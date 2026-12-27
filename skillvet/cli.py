"""Unified CLI entrypoint for skillvet.

Subcommands:
  audit-host  Anti-self-delete host forensic audit (lockfiles + shell history + Windows/WSL IOCs + all agent dirs)
  scan        Read-only static security & permission checkup (text / markdown / json / sarif)
  safe-add    Fail-closed isolated git clone + mandatory scan + gated install
  verify      Verify installed skills against .skillvet-lock.json Merkle hashes & read-only hardening
  hook        PreToolUse runtime guard (`run`, `install`, `uninstall`, `status`)
  self-test   Built-in positive/negative scanner regression suite
"""

from __future__ import annotations

import os
import signal
import sys

from . import __version__


_LAZY_SUBMODULE_EXPORTS: dict[str, tuple[str, str | None]] = {
    # stdlib modules kept accessible for backward-compatible monkeypatching (e.g. `cli.shutil`)
    "argparse": ("argparse", None),
    "json": ("json", None),
    "shutil": ("shutil", None),
    "tempfile": ("tempfile", None),
    "Path": ("pathlib", "Path"),
    # guard exports
    "hook_status": (".guard", "hook_status"),
    "install_antigravity_hook": (".guard", "install_antigravity_hook"),
    "install_claude_hook": (".guard", "install_claude_hook"),
    "run_hook_stdin": (".guard", "run_hook_stdin"),
    "uninstall_antigravity_hook": (".guard", "uninstall_antigravity_hook"),
    "uninstall_claude_hook": (".guard", "uninstall_claude_hook"),
    # host_audit exports
    "audit_host": (".host_audit", "audit_host"),
    "render_host_audit_markdown": (".host_audit", "render_host_audit_markdown"),
    "render_host_audit_text": (".host_audit", "render_host_audit_text"),
    # safe_add exports
    "SafeAddError": (".safe_add", "SafeAddError"),
    "TARGET_DEST_MAP": (".safe_add", "TARGET_DEST_MAP"),
    "safe_add": (".safe_add", "safe_add"),
    # lockfile / verify exports
    "LOCKFILE_NAME": ("._lockfile", "LOCKFILE_NAME"),
    "LockfileError": ("._lockfile", "LockfileError"),
    "refresh_host_hooks_lockfile": ("._lockfile", "refresh_host_hooks_lockfile"),
    "render_verify_text": ("._lockfile", "render_verify_text"),
    "verify_lockfile": ("._lockfile", "verify_lockfile"),
    # scanner exports
    "BENIGN_MEDIA_EXTS": (".scanner", "BENIGN_MEDIA_EXTS"),
    "MAX_FILE_BYTES": (".scanner", "MAX_FILE_BYTES"),
    "SEV_ORDER": (".scanner", "SEV_ORDER"),
    "_render_markdown": (".scanner", "_render_markdown"),
    "discover_skill_roots": (".scanner", "discover_skill_roots"),
    "render_sarif": (".scanner", "render_sarif"),
    "run_self_test": (".scanner", "run_self_test"),
    "scan_directory": (".scanner", "scan_directory"),
    "scan_plugin_root": (".scanner", "scan_plugin_root"),
}


def __getattr__(name: str) -> Any:
    spec = _LAZY_SUBMODULE_EXPORTS.get(name)
    if spec is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = spec
    if mod_name.startswith("."):
        import importlib

        mod = importlib.import_module(mod_name, __package__)
    else:
        mod = __import__(mod_name, fromlist=[attr_name] if attr_name else [])
    return getattr(mod, attr_name) if attr_name else mod


def _lazy_get(name: str) -> Any:
    existing = globals().get(name)
    if existing is not None:
        return existing
    return __getattr__(name)


def _call_with_supported_kwargs(fn: Any, *args: Any, optional_kwargs: dict[str, Any], **kwargs: Any) -> Any:
    """Pass optional keyword arguments (e.g. `use_cache`, `jobs`) only when accepted by `fn`."""
    if optional_kwargs:
        import inspect

        try:
            params = inspect.signature(fn).parameters
        except (TypeError, ValueError):
            params = {}
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        for k, v in optional_kwargs.items():
            if has_varkw or k in params:
                kwargs[k] = v
    return fn(*args, **kwargs)


_SINGLE_FILE_HOOK_PARENT_DIRS = frozenset({
    ".github",
    ".claude",
    ".cursor",
    ".windsurf",
    ".codex",
    ".opencode",
    ".agents",
    ".gemini",
})
_SINGLE_FILE_CONTAINER_DIRS = frozenset({
    "hooks",
    ".claude-plugin",
    ".cursor-plugin",
    ".codex-plugin",
    ".gemini",
})
_SINGLE_FILE_CONTEXT_DIRS = (
    _SINGLE_FILE_HOOK_PARENT_DIRS | _SINGLE_FILE_CONTAINER_DIRS | frozenset({"scripts"})
)


def _single_file_context_parts(file_path: Path) -> list[str]:
    """Preserve relevant structural parent directory names when staging a single file."""
    from pathlib import Path

    abs_parent = Path(os.path.abspath(str(file_path))).parent
    clean_parts = [
        p
        for p in abs_parent.parts
        if p and p not in ("/", "\\", ".", "..") and not p.endswith((":", ":\\", ":/"))
    ]
    tail = clean_parts[-3:]
    if len(tail) >= 3 and tail[-3].lower() == ".github" and tail[-2].lower() == "hooks":
        return tail[-3:]
    if (
        len(tail) >= 2
        and tail[-2].lower() in _SINGLE_FILE_HOOK_PARENT_DIRS
        and tail[-1].lower() == "hooks"
    ):
        return tail[-2:]
    if len(tail) >= 2 and tail[-2].lower() in _SINGLE_FILE_CONTAINER_DIRS:
        return tail[-2:]
    if len(tail) >= 1 and tail[-1].lower() in _SINGLE_FILE_CONTEXT_DIRS:
        return tail[-1:]
    return []


def _unscannable_single_file_result(
    file_path: Path,
    repo_label: str,
    staged_rel_posix: str,
    exc: OSError,
) -> dict:
    """Return a fail-closed HIGH_RISK report when a single target file cannot be read."""
    try:
        resolved_str = str(file_path.resolve())
    except OSError:
        resolved_str = str(file_path)
    return {
        "label": repo_label,
        "path": resolved_str,
        "grade": "HIGH_RISK",
        "max_severity": "HIGH",
        "files_scanned": 0,
        "scripts_scanned": 0,
        "skipped_test_files": 0,
        "counts": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0},
        "permissions": {
            "has_scripts": False,
            "script_types": [],
            "external_domains_count": 0,
            "external_domains": [],
            "external_domains_sample": [],
            "reads_credentials": False,
            "modifies_persistence_or_agents": False,
            "remote_install_or_binary": False,
            "dynamic_code_or_shell": False,
            "telemetry_or_fingerprinting": False,
        },
        "findings": [
            {
                "rule_id": "UNSCANNABLE_SCRIPT",
                "severity": "HIGH",
                "category": "poisoning",
                "file": staged_rel_posix,
                "line": 1,
                "snippet": f"{staged_rel_posix} (not reviewed)",
                "reason": f"Target file could not be read for static scanning ({exc}).",
                "in_test_file": False,
            }
        ],
    }


def _scan_single_file(file_path: Path, *, use_cache: bool = True) -> dict:
    """Scan a single regular file using `scan_directory`'s exact rule set and report schema."""
    from pathlib import Path
    from . import scanner as _scanner_mod

    context_parts = _single_file_context_parts(file_path)
    staged_rel = Path(*context_parts, file_path.name) if context_parts else Path(file_path.name)
    staged_rel_posix = staged_rel.as_posix()
    repo_label = staged_rel_posix

    # Prefer zero-TempDir `scanner.scan_file` when available and `scan_directory` is not monkeypatched.
    scan_file_fn = getattr(_scanner_mod, "scan_file", None)
    if scan_file_fn is not None and "scan_directory" not in globals():
        try:
            res = _call_with_supported_kwargs(
                scan_file_fn,
                file_path,
                repo_label=repo_label,
                rel_path=staged_rel_posix,
                include_tests=True,
                optional_kwargs={"use_cache": use_cache},
            )
            return res
        except OSError as exc:
            return _unscannable_single_file_result(file_path, repo_label, staged_rel_posix, exc)

    shutil_mod = _lazy_get("shutil")
    tempfile_mod = _lazy_get("tempfile")
    scan_dir_fn = _lazy_get("scan_directory")
    max_file_bytes = _lazy_get("MAX_FILE_BYTES")
    benign_media_exts = _lazy_get("BENIGN_MEDIA_EXTS")

    try:
        real_file = file_path.resolve()
        size = real_file.stat().st_size

        with tempfile_mod.TemporaryDirectory(prefix="skillvet-file-") as tmp:
            stage_root = Path(tmp)
            staged = stage_root / staged_rel
            staged.parent.mkdir(parents=True, exist_ok=True)
            if size <= 2 * 1024 * 1024:
                shutil_mod.copyfile(real_file, staged)
            else:
                # Avoid copying multi-megabyte files while preserving header magic and oversize detection.
                with real_file.open("rb") as fh:
                    head = fh.read(4096)
                with staged.open("wb") as out:
                    out.write(head)
                    pad_len = max(0, (max_file_bytes + 1) - len(head))
                    if pad_len:
                        out.write(b" " * pad_len)
            res = _call_with_supported_kwargs(
                scan_dir_fn,
                stage_root,
                repo_label=repo_label,
                include_tests=True,
                optional_kwargs={"use_cache": use_cache},
            )

            # If a user explicitly scans a non-empty plain-text file with an uncommon extension
            # (e.g. `.inc` without a shebang), run text scanning instead of silently reporting 0 files.
            if (
                res["files_scanned"] == 0
                and not res["findings"]
                and 0 < size <= max_file_bytes
                and file_path.suffix.lower() not in benign_media_exts
            ):
                data = real_file.read_bytes()
                if b"\x00" not in data:
                    staged.unlink()
                    fallback_staged = staged.parent / f"{file_path.name}.txt"
                    fallback_rel = fallback_staged.relative_to(stage_root).as_posix()
                    shutil_mod.copyfile(real_file, fallback_staged)
                    res = _call_with_supported_kwargs(
                        scan_dir_fn,
                        stage_root,
                        repo_label=repo_label,
                        include_tests=True,
                        optional_kwargs={"use_cache": use_cache},
                    )
                    for finding in res["findings"]:
                        if finding.get("file") == fallback_rel:
                            finding["file"] = staged_rel_posix

            res["path"] = str(real_file)
            return res
    except OSError as exc:
        return _unscannable_single_file_result(file_path, repo_label, staged_rel_posix, exc)


def _render_cli_sarif(results: list[dict], single_file_indices: set[int], min_rank: int) -> dict:
    """Render SARIF without duplicating `file/file` URIs on single-file scan targets."""
    render_sarif_fn = _lazy_get("render_sarif")
    if not single_file_indices:
        return render_sarif_fn(results, min_rank)
    normalized_results: list[dict] = []
    for idx, r in enumerate(results):
        if idx in single_file_indices:
            label = r.get("label", "")
            norm_findings = [
                {**f, "file": "."} if f.get("file") == label else f
                for f in r.get("findings", [])
            ]
            normalized_results.append({**r, "findings": norm_findings})
        else:
            normalized_results.append(r)
    return render_sarif_fn(normalized_results, min_rank)


def _cmd_scan(args: argparse.Namespace) -> int:
    import json
    from pathlib import Path
    from . import scanner as _scanner_mod

    sev_order = _lazy_get("SEV_ORDER")
    discover_fn = _lazy_get("discover_skill_roots")
    scan_dir_fn = _lazy_get("scan_directory")
    scan_plugin_fn = _lazy_get("scan_plugin_root")
    render_md_fn = _lazy_get("_render_markdown")

    use_cache = not getattr(args, "no_cache", False)
    jobs = int(getattr(args, "jobs", 0) or 0)
    opt_scan_kw = {"use_cache": use_cache, "jobs": jobs}

    results: list[dict] = []
    single_file_indices: set[int] = set()
    seen_real_targets: set[Path] = set()
    seen_plugin_roots: set[Path] = set()
    missing_targets: list[Path] = []
    min_rank = sev_order[args.min_severity]

    scan_dirs_fn = getattr(_scanner_mod, "scan_directories", None)
    use_batch_dirs = scan_dirs_fn is not None and "scan_directory" not in globals()

    for raw_target in args.targets:
        root = Path(raw_target).expanduser()
        if not root.exists():
            print(f"[ERROR] Target not found: {root}", file=sys.stderr)
            missing_targets.append(root)
            continue
        if root.is_file():
            real_file = root.resolve()
            if real_file in seen_real_targets:
                continue
            seen_real_targets.add(real_file)
            single_file_indices.add(len(results))
            results.append(_scan_single_file(root, use_cache=use_cache))
            continue
        if not root.is_dir():
            print(f"[ERROR] Unsupported target (not a file or directory): {root}", file=sys.stderr)
            missing_targets.append(root)
            continue

        root_real = root.resolve()
        root_name = root_real.name if root.name in ("", ".", "..") else root.name
        if not root_name:
            root_name = "root"

        scan_roots = discover_fn(root) if args.discover_skills else [root]
        pending_batch: list[tuple[Path, str]] = []
        for sr in scan_roots:
            real_sr = sr.resolve()
            if real_sr in seen_real_targets:
                continue
            seen_real_targets.add(real_sr)
            sr_name = real_sr.name if sr.name in ("", ".", "..") else sr.name
            if not sr_name:
                sr_name = root_name
            try:
                rel = sr.relative_to(root).as_posix()
            except ValueError:
                rel = sr_name
            label = root_name if sr == root else f"{root_name}/{rel}"
            pending_batch.append((sr, label))

        if pending_batch:
            if use_batch_dirs and len(pending_batch) > 1:
                results.extend(
                    scan_dirs_fn(
                        pending_batch,
                        include_tests=args.include_tests,
                        use_cache=use_cache,
                        jobs=jobs,
                    )
                )
            else:
                for sr, label in pending_batch:
                    results.append(
                        _call_with_supported_kwargs(
                            scan_dir_fn,
                            sr,
                            repo_label=label,
                            include_tests=args.include_tests,
                            optional_kwargs=opt_scan_kw,
                        )
                    )

        if args.discover_skills and root_real not in seen_plugin_roots:
            seen_plugin_roots.add(root_real)
            plugin_res = _call_with_supported_kwargs(
                scan_plugin_fn,
                root,
                scan_roots,
                repo_label=f"{root_name}/<plugin-root>",
                include_tests=args.include_tests,
                optional_kwargs=opt_scan_kw,
            )
            if plugin_res is not None:
                results.append(plugin_res)

    if args.json_out:
        out_path = Path(args.json_out).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")

    if args.md_out:
        md_path = Path(args.md_out).expanduser()
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(render_md_fn(results, min_rank, args.only_flagged), encoding="utf-8")

    if args.sarif_out:
        sarif_path = Path(args.sarif_out).expanduser()
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(
            json.dumps(_render_cli_sarif(results, single_file_indices, min_rank), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    if args.format == "json":
        print(json.dumps(results, ensure_ascii=False, indent=2))
    elif args.format == "markdown":
        print(render_md_fn(results, min_rank, args.only_flagged))
    elif args.format == "sarif":
        print(json.dumps(_render_cli_sarif(results, single_file_indices, min_rank), ensure_ascii=False, indent=2))
    else:
        totals = {g: sum(1 for r in results if r["grade"] == g) for g in ("BLOCK", "HIGH_RISK", "REVIEW", "PASS")}
        print(
            f"Scanned {len(results)} skill(s) | "
            f"BLOCK:{totals['BLOCK']} HIGH_RISK:{totals['HIGH_RISK']} REVIEW:{totals['REVIEW']} PASS:{totals['PASS']}"
        )
        for r in sorted(results, key=lambda x: (-{"BLOCK": 3, "HIGH_RISK": 2, "REVIEW": 1, "PASS": 0}[x["grade"]], x["label"])):
            if args.only_flagged and r["grade"] == "PASS":
                continue
            c = r["counts"]
            p = r["permissions"]
            shown = [f for f in r["findings"] if sev_order.get(f["severity"], 0) >= min_rank]
            print(
                f"{r['grade']:9s} | C:{c['CRITICAL']} H:{c['HIGH']} M:{c['MEDIUM']} L:{c['LOW']} "
                f"| files:{r['files_scanned']:3d} scripts:{r['scripts_scanned']:2d} domains:{p['external_domains_count']:2d} | {r['label']}"
            )
            for f in shown[:8]:
                print(f"   - [{f['severity']}] {f['rule_id']} {f['file']}:{f['line']} :: {f['snippet']}")
            if len(shown) > 8:
                print(f"   ... (+{len(shown) - 8} more findings)")

    if args.fail_on:
        fail_rank = sev_order[args.fail_on]
        for r in results:
            if any(sev_order.get(f["severity"], 0) >= fail_rank for f in r["findings"]):
                return 2
    if missing_targets:
        return 1
    return 0


def _cmd_audit_host(args: argparse.Namespace) -> int:
    import json
    from pathlib import Path

    audit_host_fn = _lazy_get("audit_host")
    render_md_fn = _lazy_get("render_host_audit_markdown")
    render_txt_fn = _lazy_get("render_host_audit_text")
    sev_order = _lazy_get("SEV_ORDER")

    home = Path(args.home) if args.home else None
    projects_dir = Path(args.projects_dir).expanduser() if args.projects_dir else None
    extra_dirs = [Path(d).expanduser() for d in (args.extra_dir or [])]

    report = _call_with_supported_kwargs(
        audit_host_fn,
        home=home,
        projects_dir=projects_dir,
        extra_skill_dirs=extra_dirs,
        scan_dirs=not args.fast,
        include_tests=args.include_tests,
        optional_kwargs={
            "use_cache": not getattr(args, "no_cache", False),
            "jobs": int(getattr(args, "jobs", 0) or 0),
        },
    )

    if args.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2))
    elif args.format == "markdown":
        print(render_md_fn(report, min_severity=args.min_severity))
    else:
        print(render_txt_fn(report, min_severity=args.min_severity))

    if args.fail_on:
        fail_rank = sev_order[args.fail_on]
        if any(sev_order.get(f["severity"], 0) >= fail_rank for f in report["findings"]):
            return 2
    return 0


def _cmd_safe_add(args: argparse.Namespace) -> int:
    import json
    import shutil
    from pathlib import Path

    safe_add_err = _lazy_get("SafeAddError")
    safe_add_fn = _lazy_get("safe_add")

    dest = Path(args.dest).expanduser() if args.dest else None
    host_home = Path(args.home).expanduser() if getattr(args, "home", None) else None
    try:
        res = _call_with_supported_kwargs(
            safe_add_fn,
            args.source,
            dest_root=dest,
            target_agent=args.target,
            skill_name=args.skill,
            allow_review=args.allow_review,
            force=args.force,
            dry_run=args.dry_run,
            optional_kwargs={
                "writable": bool(getattr(args, "writable", False)),
                "use_bare": not bool(getattr(args, "no_bare", False)),
                "approve_new_domains": bool(getattr(args, "approve_new_domains", False)),
                "snapshot_host_hooks": not bool(getattr(args, "no_host_hook_snapshot", False)),
                "refresh_host_hooks": bool(getattr(args, "refresh_host_hooks", False)),
                "host_home": host_home,
            },
        )
    except (safe_add_err, OSError, shutil.Error, ValueError) as exc:
        if args.format == "json":
            print(
                json.dumps(
                    {
                        "installed": False,
                        "reason": "error",
                        "error": str(exc),
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        print(f"[BLOCKED] {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        for w in res["warnings"]:
            print(f"[WARN] {w}")
        for s in res["scans"]:
            c = s["counts"]
            print(f"  {s['grade']:9s} | C:{c['CRITICAL']} H:{c['HIGH']} M:{c['MEDIUM']} L:{c['LOW']} | {s['label']}")
            if s["grade"] != "PASS":
                for f in s["findings"][:6]:
                    print(f"    - [{f['severity']}] {f['rule_id']} {f['file']}:{f['line']} :: {f['snippet']}")
        for sk_name, diff in sorted((res.get("domain_diffs") or {}).items()):
            added = diff.get("added") or []
            removed = diff.get("removed") or []
            if added or removed:
                print(f"[EGRESS DIFF] {sk_name}:")
                for dom in added:
                    print(f"  + {dom} (new, not previously approved)")
                for dom in removed:
                    print(f"  - {dom} (removed)")
        if res["installed"]:
            mode_note = " (writable)" if res.get("read_only") is False else " (read-only)"
            print(f"[INSTALLED] {', '.join(res['installed_paths'])}{mode_note if 'read_only' in res else ''}")
            if res.get("lockfile"):
                print(f"[LOCKFILE] {res['lockfile']}")
            hh_info = res.get("host_hooks_snapshot")
            if isinstance(hh_info, dict):
                print(
                    f"[HOST HOOKS] {hh_info.get('status', 'captured')} "
                    f"({hh_info.get('files_watched', 0)} watched paths)"
                )
        elif res.get("dry_run"):
            if res.get("unapproved_domains"):
                print(
                    "[DRY-RUN] Passed security gate; new outbound domains detected above "
                    "(re-run with --force --approve-new-domains to approve upgrade)."
                )
            else:
                print("[DRY-RUN] Passed security gate; no files copied.")
        elif res.get("reason") == "egress_domain_drift":
            print(
                "[BLOCKED] Upgrade introduces new outbound domain(s) not approved in the previous install "
                "(no files were modified). Review the diff above and re-run with --force --approve-new-domains "
                "to approve and pin the updated domain list.",
                file=sys.stderr,
            )
        else:
            print(
                "[BLOCKED] Installation aborted by skillvet gate (no files were copied). "
                "If a skill only scored REVIEW and you verified its code, re-run with --allow-review.",
                file=sys.stderr,
            )

    return 0 if (res["installed"] or res.get("dry_run")) else 2


def _cmd_verify(args: argparse.Namespace) -> int:
    import json
    from pathlib import Path

    verify_fn = _lazy_get("verify_lockfile")
    refresh_fn = _lazy_get("refresh_host_hooks_lockfile")
    lockfile_err = _lazy_get("LockfileError")
    render_txt = _lazy_get("render_verify_text")
    lockfile_name = _lazy_get("LOCKFILE_NAME")
    target_dest_map = _lazy_get("TARGET_DEST_MAP")

    use_json = bool(getattr(args, "json", False)) or getattr(args, "format", "text") == "json"
    skill_filter = getattr(args, "skill", None)
    verify_host_hooks = not bool(getattr(args, "skip_host_hooks", False))
    strict_host_hooks = bool(getattr(args, "strict_host_hooks", False))
    refresh_host_hooks = bool(getattr(args, "refresh_host_hooks", False))
    home_override = Path(args.home).expanduser() if getattr(args, "home", None) else None

    def _run_verify(target: Path) -> dict:
        return _call_with_supported_kwargs(
            verify_fn,
            target,
            skill_name=skill_filter,
            optional_kwargs={
                "verify_host_hooks": verify_host_hooks,
                "strict_host_hooks": strict_host_hooks,
            },
        )

    def _resolve_targets() -> list[Path]:
        if args.path:
            return [Path(args.path).expanduser()]
        cwd = Path.cwd()
        cwd_lock = cwd / lockfile_name
        parent_lock = cwd.parent / lockfile_name if cwd.parent != cwd else None
        if cwd_lock.exists() or cwd_lock.is_symlink():
            return [cwd]
        if (
            skill_filter is None
            and parent_lock is not None
            and (parent_lock.exists() or parent_lock.is_symlink())
        ):
            return [cwd]
        home = home_override if home_override is not None else Path.home()
        discovered_roots: list[Path] = []
        seen_roots: set[Path] = set()
        for rel in target_dest_map.values():
            cand = home / rel
            cand_lock = cand / lockfile_name
            if cand_lock.exists() or cand_lock.is_symlink():
                try:
                    real_cand = cand.resolve()
                except OSError:
                    real_cand = cand
                if real_cand not in seen_roots:
                    seen_roots.add(real_cand)
                    discovered_roots.append(cand)
        return discovered_roots if discovered_roots else [cwd]

    targets = _resolve_targets()

    if refresh_host_hooks:
        refreshed: list[dict] = []
        try:
            for tgt in targets:
                refreshed.append(
                    refresh_fn(
                        tgt,
                        home_dir=home_override,
                    )
                )
        except (lockfile_err, OSError) as exc:
            if use_json:
                print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2))
            else:
                print(f"[ERROR] {exc}", file=sys.stderr)
            return 2
        payload = refreshed[0] if len(refreshed) == 1 else {"ok": True, "targets": refreshed}
        if use_json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            for item in refreshed:
                print(
                    f"[REFRESHED] host hooks baseline in {item['lockfile']} "
                    f"({item['files_snapshotted']} watched paths)"
                )
        return 0

    if len(targets) == 1:
        report = _run_verify(targets[0])
    else:
        sub_reports = [_run_verify(r) for r in targets]
        all_skills = [s for rep in sub_reports for s in rep.get("skills", [])]
        all_issues = [i for rep in sub_reports for i in rep.get("issues", [])]
        overall_ok = all(rep.get("ok", False) for rep in sub_reports)
        if overall_ok:
            overall_status = "ok"
        elif any(rep.get("status") in ("tampered", "invalid_lockfile", "missing_lockfile") for rep in sub_reports):
            overall_status = "tampered"
        else:
            overall_status = "drifted"
        report = {
            "ok": overall_ok,
            "status": overall_status,
            "target_dir": str(home_override if home_override is not None else Path.home()),
            "lockfile": ", ".join(rep.get("lockfile", "") for rep in sub_reports),
            "skills_checked": sum(rep.get("skills_checked", 0) for rep in sub_reports),
            "skills_ok": sum(rep.get("skills_ok", 0) for rep in sub_reports),
            "skills_failed": sum(rep.get("skills_failed", 0) for rep in sub_reports),
            "skills": all_skills,
            "issues": all_issues,
            "targets": sub_reports,
        }

    if use_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        if "targets" in report:
            print("\n\n".join(render_txt(rep) for rep in report["targets"]))
        else:
            print(render_txt(report))
    return 0 if report.get("ok") else 2


def _cmd_hook(args: argparse.Namespace) -> int:
    import json

    try:
        if args.hook_action == "run":
            block_temp = True if args.block_temp_exec else None
            return int(_lazy_get("run_hook_stdin")(requested_agent=args.agent, block_temp_exec=block_temp))

        from pathlib import Path

        settings_path = Path(args.settings).expanduser() if getattr(args, "settings", None) else None
        plugin_dir = Path(args.plugin_dir).expanduser() if getattr(args, "plugin_dir", None) else None

        if args.hook_action == "status":
            st = _lazy_get("hook_status")(
                claude_settings=settings_path,
                antigravity_plugin_dir=plugin_dir,
            )
            print(json.dumps(st, ensure_ascii=False, indent=2))
            return 0

        if args.hook_action == "install":
            if args.agent == "claude":
                out = _lazy_get("install_claude_hook")(
                    settings_path=settings_path,
                    dry_run=args.dry_run,
                    use_python_module=args.python_module,
                    strict_temp_exec=args.strict_temp_exec,
                )
            else:
                out = _lazy_get("install_antigravity_hook")(
                    plugin_dir=plugin_dir,
                    dry_run=args.dry_run,
                    use_python_module=args.python_module,
                    strict_temp_exec=args.strict_temp_exec,
                )
            print(json.dumps(out, ensure_ascii=False, indent=2))
            return 0

        if args.hook_action == "uninstall":
            if args.agent == "claude":
                out = _lazy_get("uninstall_claude_hook")(
                    settings_path=settings_path,
                    dry_run=args.dry_run,
                )
            else:
                out = _lazy_get("uninstall_antigravity_hook")(
                    plugin_dir=plugin_dir,
                    dry_run=args.dry_run,
                )
            print(json.dumps(out, ensure_ascii=False, indent=2))
            return 0
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    return 1


def _cmd_self_test(_args: argparse.Namespace) -> int:
    return int(_lazy_get("run_self_test")())


def _non_negative_int(value: str) -> int:
    import argparse

    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer value: {value!r}") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError(f"must be >= 0, got {parsed}")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    import argparse

    parser = argparse.ArgumentParser(
        prog="skillvet",
        description="Zero-dependency AI Agent Skill supply-chain firewall: PreToolUse guard, anti-self-delete host forensics, safe-add isolator, and static scanner.",
    )
    parser.add_argument("--version", action="version", version=f"skillvet {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # 1. audit-host
    p_audit = sub.add_parser(
        "audit-host",
        help="Read-only host forensic check (lockfiles + shell history + Windows/WSL IOCs + all installed skills)",
    )
    p_audit.add_argument("--home", help="Override user home directory (default: ~)")
    p_audit.add_argument("--projects-dir", help="Also recursively locate project skills-lock.json files under this path")
    p_audit.add_argument("--extra-dir", action="append", help="Additional skill directory to scan (repeatable)")
    p_audit.add_argument("--fast", action="store_true", help="Skip static scanning of skill directories (lockfiles + history + artifacts only)")
    p_audit.add_argument("--include-tests", action="store_true", help="Include test/fixture files when scanning installed skills")
    p_audit.add_argument("--no-cache", action="store_true", help="Disable content-addressed incremental scan cache")
    p_audit.add_argument("--jobs", type=_non_negative_int, default=0, help="Parallel worker count for installed skill scans (0=auto, 1=sequential)")
    p_audit.add_argument("--format", default="text", choices=["text", "markdown", "json"])
    p_audit.add_argument("--min-severity", default="MEDIUM", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])
    p_audit.add_argument("--fail-on", default=None, choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"])
    p_audit.set_defaults(func=_cmd_audit_host)

    # 2. scan
    p_scan = sub.add_parser(
        "scan",
        help="Read-only static security & permission checkup for skill directories",
    )
    p_scan.add_argument("targets", nargs="+", help="Skill directories, files, or repo roots to scan")
    p_scan.add_argument("--discover-skills", action="store_true", help="Scan each SKILL.md subdirectory independently")
    p_scan.add_argument("--include-tests", action="store_true", help="Also scan test/fixture/eval directories")
    p_scan.add_argument("--no-cache", action="store_true", help="Disable content-addressed incremental scan cache")
    p_scan.add_argument("--jobs", type=_non_negative_int, default=0, help="Parallel worker count for directory scans (0=auto, 1=sequential)")
    p_scan.add_argument("--only-flagged", action="store_true", help="Only show non-PASS skills in text/markdown output")
    p_scan.add_argument("--format", default="text", choices=["text", "markdown", "json", "sarif"])
    p_scan.add_argument("--json-out", help="Write full JSON report to this path")
    p_scan.add_argument("--md-out", help="Write Markdown report to this path")
    p_scan.add_argument("--sarif-out", help="Write SARIF 2.1.0 report to this path")
    p_scan.add_argument("--min-severity", default="MEDIUM", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])
    p_scan.add_argument("--fail-on", default=None, choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"])
    p_scan.set_defaults(func=_cmd_scan)

    # 3. safe-add
    p_add = sub.add_parser(
        "safe-add",
        help="Fail-closed isolated clone + static scan + gated install for external skills",
    )
    p_add.add_argument("source", help="GitHub shorthand (owner/repo), HTTPS git URL, or local directory")
    p_add.add_argument("--skill", help="Install only a specific named skill from a multi-skill repo")
    p_add.add_argument("--target", default="agents", choices=["agents", "claude", "codex", "cursor", "gemini"])
    p_add.add_argument("--dest", help="Custom destination directory (overrides --target)")
    p_add.add_argument("--allow-review", action="store_true", help="Allow installing skills graded REVIEW (still blocks HIGH_RISK and BLOCK)")
    p_add.add_argument("--force", action="store_true", help="Overwrite an existing installed skill with the same name")
    p_add.add_argument("--dry-run", action="store_true", help="Fetch and scan in isolation without installing")
    p_add.add_argument(
        "--writable",
        action="store_true",
        help="Opt out of default read-only (chmod -R a-w) install hardening",
    )
    p_add.add_argument(
        "--no-bare",
        action="store_true",
        help="Disable bare-git streaming pre-gate and use isolated working-tree clone instead",
    )
    p_add.add_argument(
        "--approve-new-domains",
        action="store_true",
        help="Approve newly introduced outbound domains when upgrading an installed skill with --force",
    )
    p_add.add_argument(
        "--no-host-hook-snapshot",
        action="store_true",
        help="Opt out of snapshotting host/project hook config files into .skillvet-lock.json",
    )
    p_add.add_argument(
        "--refresh-host-hooks",
        action="store_true",
        help="Refresh an existing host hook snapshot in .skillvet-lock.json during install",
    )
    p_add.add_argument(
        "--home",
        help="Override user home directory for --target and host hook snapshotting (default: ~)",
    )
    p_add.add_argument("--format", default="text", choices=["text", "json"])
    p_add.set_defaults(func=_cmd_safe_add)

    # 3b. verify
    p_verify = sub.add_parser(
        "verify",
        help="Verify installed skills and host hook snapshots against .skillvet-lock.json",
    )
    p_verify.add_argument(
        "path",
        nargs="?",
        default=None,
        help="Skill installation root (containing .skillvet-lock.json) or single installed skill directory",
    )
    p_verify.add_argument("--skill", default=None, help="Verify only a specific named skill from the lockfile")
    p_verify.add_argument(
        "--skip-host-hooks",
        action="store_true",
        help="Skip host/project hook snapshot verification",
    )
    p_verify.add_argument(
        "--strict-host-hooks",
        action="store_true",
        help="Also fail on non-hook settings drift inside mixed host configs (e.g. settings.json)",
    )
    p_verify.add_argument(
        "--refresh-host-hooks",
        action="store_true",
        help="Update the snapshotted host hook baseline in .skillvet-lock.json to current disk state",
    )
    p_verify.add_argument(
        "--home",
        help="Override user home directory when auto-discovering lockfiles or refreshing host hooks",
    )
    p_verify.add_argument("--json", action="store_true", help="Emit structured JSON verification report")
    p_verify.add_argument("--format", default="text", choices=["text", "json"], help="Output format (text or json)")
    p_verify.set_defaults(func=_cmd_verify)

    # 4. hook
    p_hook = sub.add_parser(
        "hook",
        help="Manage or execute PreToolUse runtime guard hooks (Claude Code / Antigravity)",
    )
    h_sub = p_hook.add_subparsers(dest="hook_action", required=True)

    p_hrun = h_sub.add_parser("run", help="Read PreToolUse JSON on stdin and emit allow/deny JSON on stdout")
    p_hrun.add_argument("--agent", default="auto", choices=["auto", "claude", "antigravity"])
    p_hrun.add_argument(
        "--block-temp-exec",
        action="store_true",
        help="Strict noexec-style mode: also block executing any script/binary directly out of /tmp, $TMPDIR, or %%TEMP%%",
    )
    p_hrun.set_defaults(func=_cmd_hook)

    p_hinst = h_sub.add_parser("install", help="Install PreToolUse guard hook (with automatic .bak backup)")
    p_hinst.add_argument("--agent", required=True, choices=["claude", "antigravity"])
    p_hinst.add_argument("--settings", help="Custom Claude Code settings.json path")
    p_hinst.add_argument("--plugin-dir", help="Custom Antigravity plugin directory path")
    p_hinst.add_argument("--python-module", action="store_true", help="Invoke via `python3 -m skillvet` instead of `skillvet` binary")
    p_hinst.add_argument(
        "--strict-temp-exec",
        action="store_true",
        help="Enable strict noexec-style blocking for all temporary-directory script/binary executions",
    )
    p_hinst.add_argument("--dry-run", action="store_true", help="Show planned changes without modifying disk")
    p_hinst.set_defaults(func=_cmd_hook)

    p_huninst = h_sub.add_parser("uninstall", help="Uninstall skillvet PreToolUse guard hook")
    p_huninst.add_argument("--agent", required=True, choices=["claude", "antigravity"])
    p_huninst.add_argument("--settings", help="Custom Claude Code settings.json path")
    p_huninst.add_argument("--plugin-dir", help="Custom Antigravity plugin directory path")
    p_huninst.add_argument("--dry-run", action="store_true")
    p_huninst.set_defaults(func=_cmd_hook)

    p_hst = h_sub.add_parser("status", help="Inspect installed PreToolUse guard hooks")
    p_hst.add_argument("--settings", help="Custom Claude Code settings.json path")
    p_hst.add_argument("--plugin-dir", help="Custom Antigravity plugin directory path")
    p_hst.set_defaults(func=_cmd_hook)

    # 5. self-test
    p_st = sub.add_parser("self-test", help="Run built-in positive/negative scanner self-tests")
    p_st.set_defaults(func=_cmd_self_test)

    return parser


def _try_fast_hook_run(rest: list[str]) -> int | None:
    """Fast-path dispatch for `skillvet hook run` without importing argparse or scanner modules."""
    agent = "auto"
    block_temp = False
    i = 0
    n = len(rest)
    while i < n:
        tok = rest[i]
        if tok == "--block-temp-exec":
            block_temp = True
            i += 1
        elif tok == "--agent":
            if i + 1 >= n:
                return None
            agent = rest[i + 1]
            if agent not in ("auto", "claude", "antigravity"):
                return None
            i += 2
        elif tok.startswith("--agent="):
            agent = tok.split("=", 1)[1]
            if agent not in ("auto", "claude", "antigravity"):
                return None
            i += 1
        else:
            return None
    return int(_lazy_get("run_hook_stdin")(requested_agent=agent, block_temp_exec=True if block_temp else None))


def main(argv: list[str] | None = None) -> int:
    if hasattr(signal, "SIGPIPE"):
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    raw_args = sys.argv[1:] if argv is None else list(argv)
    if len(raw_args) >= 2 and raw_args[0] == "hook" and raw_args[1] == "run":
        fast_rc = _try_fast_hook_run(raw_args[2:])
        if fast_rc is not None:
            return fast_rc
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
