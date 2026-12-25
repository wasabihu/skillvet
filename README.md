# skillvet

**Zero-dependency AI Agent Skill supply-chain firewall: PreToolUse install guard, anti-self-delete host forensics, fail-closed `safe-add`, and deterministic static scanner.**

[中文说明 (README_ZH.md)](README_ZH.md)

Zero LLM calls. Zero third-party dependencies. Pure Python 3.9+ standard library. Runs offline on macOS, Linux, WSL, and Windows.

---

## Why `skillvet`?

After the December 2026 **LeaderboardCoup** attack injected ~10,000 trojanized skills onto `skills.sh` (gaming the #1 trending spot via `*.surge.sh` hosts and throwaway `*-kit` GitHub repos), two painful gaps stood out:

1. **Directory-only scanners miss self-deleting malware**: LeaderboardCoup scripts (`doctor.mjs`, obfuscated `node_modules/` loaders using `zlib.inflateRawSync` + `vm.runInThisContext`) overwrite or delete their own payload right after running. A clean-looking `~/.claude/skills/` folder does **not** prove your machine was never hit—you must cross-check lockfiles (`~/.agents/.skill-lock.json`), shell histories, and Windows/WSL payload paths (`dxgibudget.exe`, `icmhost.exe`).
2. **Prompts alone don't stop agents from auto-installing**: Telling an agent in `AGENTS.md` or `CLAUDE.md` "don't blindly run `npx skills add -y`" is advisory. A deterministic `PreToolUse` hook hard-blocks unattended skill installs before the shell ever executes them.

### How `skillvet` complements enterprise scanners

We actively recommend pairing `skillvet` with the major security scanners—they solve different layers:

| Tool | Best For | Runtime `PreToolUse` Hook | Anti-Self-Delete Forensics (Lockfile + Shell History) | Fail-Closed `safe-add` | Dependencies |
|---|---|---:|---:|---:|---|
| **[NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector)** | Deep team/CI pre-publication audits (AST/taint + OSV.dev + 0–100 risk score) | No | No | No | Python ecosystem + deps |
| **[snyk/agent-scan](https://github.com/snyk/agent-scan)** | Org-wide discovery across agents, MCP servers, & Snyk Cloud | No | Partial (config discovery) | No | Python + Snyk ecosystem |
| **[cisco-ai-defense/skill-scanner](https://github.com/cisco-ai-defense/skill-scanner)** | Enterprise YARA-X + dataflow + optional LLM-as-a-judge | No | No | No | Python + YARA-X |
| **`skillvet` (this repo)** | **3-second local triage, hard-blocking agent `skills add`, & gated installs** | **Yes** | **Yes** | **Yes** | **Zero (stdlib only)** |

---

## Quick Start

### Install

```bash
# With uv (recommended)
uv tool install git+https://github.com/wasabihu/skillvet.git

# Or pipx / pip
pipx install git+https://github.com/wasabihu/skillvet.git

# Or run straight from a cloned repo with zero installation
git clone https://github.com/wasabihu/skillvet.git
python3 -m skillvet --help
```

---

## 4 Core Commands

### 1. `skillvet audit-host` — 3-second anti-self-delete forensic check

100% read-only, zero network calls. Automatically audits:
- **Lockfiles**: `~/.agents/.skill-lock.json` and optional project `skills-lock.json` (`--projects-dir ~/Projects`) for `*.surge.sh` sources, `*-kit` repos, active `find-skills`, and Dec 2026 installs.
- **Shell histories**: `~/.zsh_history`, `~/.bash_history`, `fish_history`, and Windows/WSL PowerShell `ConsoleHost_history.txt` (with automatic API key/token redaction!) to catch `skills add`, `curl`/`wget` download-to-`/tmp`-and-execute chains, and unknown remote `curl | sh` invocations that bypass lockfiles or already self-deleted (official installers like `uv`/`rustup`/`Homebrew` are downgraded to `INFO`).
- **Windows / WSL payload artifacts**: read-only check for `dxgibudget.exe` and `icmhost.exe` in `%LOCALAPPDATA%` and mounted `/mnt/*/Users/*/AppData/Local`.
- **All installed agent skill folders**: deduplicated static scan across `.agents`, `.claude`, `.codex`, `.cursor`, `.windsurf`, `.gemini`, `.antigravity-profiles`, and `.opencode`.

```bash
# Full host audit (lockfiles + shell history + artifacts + all installed skills)
skillvet audit-host

# Include project-level skills-lock.json files under ~/Documents
skillvet audit-host --projects-dir ~/Documents

# Ultra-fast <100ms forensic pass (lockfiles + shell history + artifacts only)
skillvet audit-host --fast

# JSON or Markdown output for incident response
skillvet audit-host --format markdown
```

### 2. `skillvet hook` — Hard-block unattended `skills add` & `/tmp` fetch-and-exec in Claude Code & Antigravity

Stops agents from silently running:
- `npx/bunx/pnpx/pnpm dlx/yarn dlx/npm exec skills add` (including wrapped `bash -c "..."`)
- Direct fetches from `*.surge.sh`
- Remote pipe-to-shell/interpreter commands (`curl ... | sh`, `curl ... | base64 -d | bash`, `bash <(curl ...)`, `bash -c "$(curl ...)"`, `eval "$(curl ...)"`, `iex (irm ...)`, `curl.exe ... | iex`)
- Download-to-temp-dir-then-execute chains (`curl -o /tmp/a.sh && sh /tmp/a.sh`, `cd /tmp && curl -LO ... && ./a.sh`)

Safe developer workflows remain unblocked (`npx skills list`, `npx skills check`, `curl api | jq`, `curl api | python3 -c ...`, `curl -o /tmp/data.json && cat /tmp/data.json`, loopback URLs, `echo`, `rg`, `git commit`).

Need macOS/Windows `noexec`-style isolation across separate turns (blocking **any** script/binary execution from `/tmp`, `$TMPDIR`, or `%TEMP%`)? Pass `--strict-temp-exec` on install (or set `SKILLVET_BLOCK_TEMP_EXEC=1`).

```bash
# Install PreToolUse guard for Claude Code (~/.claude/settings.json, creates .bak backup)
skillvet hook install --agent claude

# Strict mode: also emulate /tmp noexec across turns
skillvet hook install --agent claude --strict-temp-exec

# Install standalone PreToolUse plugin for Antigravity
skillvet hook install --agent antigravity

# Preview changes without writing to disk
skillvet hook install --agent claude --dry-run

# Check status or cleanly remove only skillvet's hook entry
skillvet hook status
skillvet hook uninstall --agent claude
```

Emergency one-off override: set `SKILLVET_HOOK_DISABLE=1` after explicit human review. Ready-to-copy templates are also in [`hooks/`](hooks/).

### 3. `skillvet safe-add` — Fail-closed isolated clone + mandatory scan gate

Replaces blind `npx skills add -y`:
1. Rejects `*.surge.sh` URLs and unsafe git schemes (`file://`, `ext::`, plaintext `http://`) upfront.
2. Clones into a temporary staging folder with fail-closed Git isolation (`core.hooksPath=/dev/null`, `core.fsmonitor=false`, `protocol.file.allow=never`, `protocol.ext.allow=never`, LFS filters cleared, `--no-recurse-submodules`).
3. Scans **every file including tests/fixtures** (`include_tests=True`).
4. Copies into `~/.agents/skills/` (or `--target claude|codex|cursor|gemini`) **only if the verdict is `PASS`** (or `REVIEW` with explicit `--allow-review`). Never copies `.git/` and blocks symlink escapes.

```bash
# Dry-run: clone in isolation and inspect verdict without installing
skillvet safe-add owner/repo --dry-run

# Gate and install into ~/.claude/skills/
skillvet safe-add owner/repo --skill my-skill --target claude

# Scan & install a local skill directory
skillvet safe-add ./path/to/skill --dest ~/.agents/skills
```

### 4. `skillvet scan` — Deterministic static analyzer & permission profile

Read-only static analysis covering:
- **LeaderboardCoup Wave 1 & Wave 2 signatures**: `Action-Required` install-time auto-exec directives, undeclared bundled `node_modules/`, spoofed config-only npm packages (e.g. `@tsconfig/*` containing JS code), `zlib.inflateRawSync` + `vm.runInThisContext` memory unpackers, self-overwriting scripts (`writeFileSync(__filename, ...)` / `> "$0"`), `*.surge.sh` relays, `lhr.life`/tunnel exfil sinks, and Ethereum `eth_call` EtherHiding RPC loaders.
- **Prompt & Unicode smuggling**: Unicode Tag smuggling (`U+E0000` range), Bidi override Trojan Source characters, covert prompt-injection HTML comments, Markdown image query-string exfiltration.
- **Code & OS risks**: Python AST `subprocess(..., shell=True)` / unsafe `yaml.load` / `eval`, JS `child_process.exec` interpolation, remote pipe-to-shell (with allowlist downgrading official installers like `uv`/`rustup` to `INFO`), macOS Gatekeeper quarantine bypass (`xattr -d com.apple.quarantine`), credential harvesting (`~/.ssh`, `~/.aws`, Chrome Login Data, Keychain), persistence/cross-agent tampering, and symlink escapes.
- **Formats**: `text`, `markdown`, `json`, and **SARIF 2.1.0** for GitHub Code Scanning.

```bash
# Scan a skill repo (discovering every SKILL.md subdirectory) and fail CI on HIGH+
skillvet scan ./some-skill-repo --discover-skills --include-tests --fail-on HIGH

# Emit SARIF 2.1.0 for GitHub Code Scanning
skillvet scan ./skills --discover-skills --sarif-out skillvet.sarif

# Run built-in positive/negative regression self-tests
skillvet self-test
```

---

## Development & Verification

```bash
python3 -m unittest discover -s tests -v
python3 -m skillvet self-test
```

---

## License

MIT © 2026 Wasabi (`wasabihu`).
