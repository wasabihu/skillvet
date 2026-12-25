# Changelog

## 0.1.0 (2026-12-25)

Initial open-source release:

- **`skillvet audit-host`**: 100% read-only, zero-network anti-self-delete host forensic audit combining lockfiles (`~/.agents/.skill-lock.json`, project `skills-lock.json`), secret-redacted shell histories (zsh/bash/fish/PowerShell), Windows & WSL dropped payload checks (`dxgibudget.exe`, `icmhost.exe`), and multi-agent skill directory scanning.
- **`skillvet hook`**: Deterministic `PreToolUse` runtime guard and atomic installer/uninstaller for Claude Code and Antigravity, blocking unattended `npx/bunx/pnpx/skills add` and `*.surge.sh` fetches.
- **`skillvet safe-add`**: Fail-closed untrusted Git isolation clone (`core.hooksPath=/dev/null`, `protocol.file.allow=never`, `protocol.ext.allow=never`, disabled LFS filters) + mandatory static scan gate before copying any skill into local agent directories.
- **`skillvet scan`**: Zero-dependency static analyzer with permission profiles, LeaderboardCoup Wave 1 & Wave 2 rules (`Action-Required`, bundled `node_modules/`, spoofed `@tsconfig/*` packages, `zlib.inflateRawSync` + `vm.runInThisContext`, self-overwriting scripts, `*.surge.sh`, EtherHiding `eth_call` RPC), and Text / Markdown / JSON / SARIF 2.1.0 output.
