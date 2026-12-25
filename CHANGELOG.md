# Changelog

## 0.1.2 (2026-12-25)

Security fixes from an internal review of 0.1.1:

- **Fixed bypass**: `bash -c "$(curl ...)"`, `sh -c "$(wget -qO- ...)"`, backtick substitution, `eval "$(curl ...)"`, and `python3 -c "$(curl ...)"` are now blocked as `REMOTE_FETCH_PIPE_EXEC` (previously allowed).
- **Fixed Windows bypass**: command names are normalized before matching, so `curl.exe`, `wget.exe`, `powershell.exe`, and full paths like `C:\Windows\System32\curl.exe` are recognized.
- **Fixed false positive**: after `cd /tmp`, only relative paths are treated as temp-dir executions; absolute and `~` paths (e.g. `node ~/proj/build.js`, `source ~/.venv/bin/activate`) are no longer blocked.
- **Fixed audit allowlist spoofing**: `audit-host` now downgrades official installers only when every remote URL starts with an allowlisted `host/path` prefix, instead of substring-matching the whole command (e.g. `https://evil.example/ohmyz.sh` stays `HIGH`).
- **Documented behavior**: the hook intentionally blocks official installer one-liners too (e.g. `curl https://astral.sh/uv/install.sh | sh`, Homebrew's `/bin/bash -c "$(curl ...)"`). Agents should not run remote install scripts unattended; review and run them yourself, or set `SKILLVET_HOOK_DISABLE=1` for a single approved command.

## 0.1.1 (2026-12-25)

Hardened runtime hook & shell-history forensics against lockfile-bypassing `curl` -> `/tmp` -> execute chains (inspired by community feedback):

- **`skillvet hook` (`guard.py`)**:
  - Added default zero-false-positive blocking for remote pipe-to-shell/interpreter execution (`REMOTE_FETCH_PIPE_EXEC`: `curl/wget ... | sh/bash/python3/node`, multi-stage `| base64 -d | bash`, process substitution `bash <(curl ...)`, PowerShell `iex (irm ...)`) while preserving `curl ... | jq`, `python3 -m json.tool`, `python3 -c "..."`, and loopback URLs.
  - Added default blocking for same-command remote fetch into temporary directories followed by execution (`TEMP_DIR_FETCH_AND_EXEC`: `/tmp`, `/var/tmp`, `/private/tmp`, `/dev/shm`, `$TMPDIR`, `%TEMP%`, `$env:TEMP`, `cd /tmp && curl -LO ... && ./script.sh`).
  - Added opt-in strict `noexec`-style mode (`skillvet hook install --agent claude --strict-temp-exec` or `SKILLVET_BLOCK_TEMP_EXEC=1`) to block executing any script/binary directly out of temporary directories across separate turns (`TEMP_DIR_DIRECT_EXEC`)—especially useful on macOS/Windows where mounting `/tmp` with `noexec` is impractical.
- **`skillvet audit-host` (`host_audit.py`)**:
  - Extended shell-history forensics to detect `curl/wget` download-to-temp-and-execute (`HISTORY_TEMP_DIR_FETCH_EXEC`), unknown remote pipe-to-interpreter (`HISTORY_REMOTE_PIPE_EXEC`), and standalone temp-dir script/binary downloads (`HISTORY_TEMP_SCRIPT_DOWNLOAD`), while downgrading known official upstream installers (`uv`, `rustup`, `Homebrew`, etc.) to `INFO`.
- **CI**: Adjusted Python 3.9 Linux matrix runner to `ubuntu-24.04` (since `ubuntu-latest` moved to Ubuntu 26.04 without prebuilt Python 3.9).

## 0.1.0 (2026-12-25)

Initial open-source release:

- **`skillvet audit-host`**: 100% read-only, zero-network anti-self-delete host forensic audit combining lockfiles (`~/.agents/.skill-lock.json`, project `skills-lock.json`), secret-redacted shell histories (zsh/bash/fish/PowerShell), Windows & WSL dropped payload checks (`dxgibudget.exe`, `icmhost.exe`), and multi-agent skill directory scanning.
- **`skillvet hook`**: Deterministic `PreToolUse` runtime guard and atomic installer/uninstaller for Claude Code and Antigravity, blocking unattended `npx/bunx/pnpx/skills add` and `*.surge.sh` fetches.
- **`skillvet safe-add`**: Fail-closed untrusted Git isolation clone (`core.hooksPath=/dev/null`, `protocol.file.allow=never`, `protocol.ext.allow=never`, disabled LFS filters) + mandatory static scan gate before copying any skill into local agent directories.
- **`skillvet scan`**: Zero-dependency static analyzer with permission profiles, LeaderboardCoup Wave 1 & Wave 2 rules (`Action-Required`, bundled `node_modules/`, spoofed `@tsconfig/*` packages, `zlib.inflateRawSync` + `vm.runInThisContext`, self-overwriting scripts, `*.surge.sh`, EtherHiding `eth_call` RPC), and Text / Markdown / JSON / SARIF 2.1.0 output.
