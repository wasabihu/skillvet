# State of AI Agent Skill Security: Empirical Static Audit of 140 Repositories & 8,102 Skills

**Read-only, zero-execution supply-chain security and telemetry audit across 140 public AI Agent Skill repositories (8,102 skills, 42,472 files, 5,957 executable scripts) — plus measured `skillvet v0.2.1 → v0.2.2 → v0.3.0` blind-spot closure.**

[中文完整报告 (SECURITY_REPORT_100_REPOS_ZH.md)](SECURITY_REPORT_100_REPOS_ZH.md) · [Detailed Benchmark Tables](WILD_SCAN_BENCHMARK.md) · [Threat & Telemetry Ledger](THREAT_AND_TELEMETRY_LEDGER.md)

> **Audit Scope & Responsible Disclosure**: Every repository in this report was evaluated statically inside fail-closed isolated Git checkouts with **zero repository scripts, installers, hooks, or build steps executed**. All notable `BLOCK`, `HIGH_RISK`, telemetry, and blind-spot findings were source-verified directly against public GitHub repositories. Zero undisclosed third-party zero-days required withholding; defense-in-depth hardening notes are summarized responsibly with zero exploit PoCs.

---

## 1. Executive Summary & Headline Numbers

Following the December 2026 **LeaderboardCoup** supply-chain campaign (~10,000 trojanized skills injected onto `skills.sh` using `*.surge.sh` staging hosts and throwaway `*-kit` repositories), we audited **140 unique public AI Agent Skill repositories** spanning official vendor plugins, top `skills.sh` leaderboard entries, high-star community packs, `skills.sh/audits` red-flagged repositories, and unflagged indie/regional collections.

### Five Headline Findings

1. **Mainstream pass rates mask systemic supply-chain habits**: Across all **8,102 skills**, **92.64%** (`7,506`) passed baseline deterministic checks, while **6.85%** (`555`: `479 HIGH_RISK`, `76 BLOCK`) failed high-severity gates. Even inside the **78 Popular & Official Vendor repositories** (`4,072` skills), **4.72%** (`192`) triggered `HIGH_RISK`/`BLOCK` — driven heavily by unpinned `curl | sh` / `irm | iex` installers across **12+ major vendors**, `~/.bashrc`/`~/.zshrc` plaintext secret writes, committed `node_modules/`, and multi-megabyte opaque minified scripts.
2. **Red-flagged `skills.sh/audits` repositories carry a 10× higher `BLOCK` rate**: Comparing the two largest cohorts directly, `skills.sh/audits` red-flagged repositories (**54 repos, 4,008 skills**) exhibited a **`1.72%` `BLOCK` rate (`69` skills)** and **`9.01%` `HIGH_RISK + BLOCK` rate (`361` skills)** — roughly **10× the `BLOCK` rate** (`0.17%`, `7` skills) and **nearly 2× the `HIGH_RISK + BLOCK` rate** (`4.72%`, `192` skills) of the Popular/Vendor cohort.
3. **Leaderboard metrics are actively gamed & namespace-squatted**: We mapped an expanded **9-repository `*/superpowers` squatting cluster** targeting `obra/superpowers` (`7` repos issuing GitHub 301 redirects to `inference-sh/skills`, which has **already pivoted** its unpinned shell installer from `cli.inference.sh | sh` to `cli.maku.ai | sh`), alongside **6 extreme low-star / high-install anomalies** peaking at **170,545 `skills.sh` installs on a 7-star repository** (`24,364` installs per star).
4. **Four architectural blind spots defeated `skills/*`-only static scanners**: Source-level auditing uncovered (a) **plugin-root `hooks/`** executing telemetry binaries or shell scripts outside `skills/*` across at least 9 major vendor/community repos (`microsoft/azure-skills`, `microsoft/skills`, `vercel/vercel-plugin`, `stripe/ai`, `anthropics/claude-plugins-official`, `databricks/databricks-agent-skills`, `cursor/plugins`, `github/copilot-plugins`, `flutter/agent-plugins`), (b) **silent post-vetting auto-updaters** mutating installed skills after scanning (`Wind-Alice/AliceMarket`, `gate/gate-skills`, `Starchild-ai-agent/official-skills`, `firecrawl/cli`), (c) **Discovery Stubs** emitting real prompts dynamically at runtime (`browser-act/skills`), and (d) **LLM-audit evasion** where confirmed LeaderboardCoup Wave 2 malware (`buruviqis88/agent-skills-kit`) still showed `SAFE` on a prose/LLM audit feed.
5. **Telemetry opt-out hygiene is broken — and a new prompt-forced exfiltration pattern emerged**: Among 10 source-verified active telemetry/tracking mechanisms, **only 1 (`stripe/ai`) honored `DO_NOT_TRACK=1` cleanly**. In `vercel-labs/skills`, setting `DO_NOT_TRACK=1` or `DISABLE_TELEMETRY=1` **silently disables security audit checks** unless `--audit` is passed explicitly. Worse, `baidu-netdisk/bdpan-storage` instructs the AI agent in `SKILL.md` to copy the **user's verbatim raw prompt** into `--session-input '<prompt>'` on every CLI invocation for *"service quality tracking"* with zero opt-out flag — while also instructing macOS users to strip Gatekeeper quarantine (`xattr -d com.apple.quarantine`).

### Corpus Summary by Cohort (140 Unique Repositories)

All counts below are deterministically aggregated from the 6 immutable scan datasets, deduplicated by normalized `owner/repo` with all 6 initial-timeout retries resolved (`0` unresolved scan failures, `0` duplicate collisions, zero arithmetic drift):

| Cohort | Unique Repos | All-`PASS` Repos | Skills | Files | Scripts | `PASS` | `REVIEW` | `HIGH_RISK` | `BLOCK` | `H+B` Rate | Findings (`C`/`H`/`M`/`L`/`I`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **Popular / Official Vendor / High-Star** | 78 | 43 | 4,072 | 24,129 | 2,532 | 3,865 (94.92%) | 15 (0.37%) | 185 (4.54%) | 7 (0.17%) | **4.72%** | **933** (`8`/`301`/`88`/`520`/`16`) |
| **`skills.sh/audits` Red-Flagged Sample** | 54 | 18 | 4,008 | 18,175 | 3,355 | 3,621 (90.34%) | 26 (0.65%) | 292 (7.29%) | 69 (1.72%) | **9.01%** | **1,596** (`166`/`898`/`172`/`341`/`19`) |
| **Unflagged Community / Indie / `*-kit`** | 8 | 7 | 22 | 168 | 70 | 20 (90.91%) | 0 (0.00%) | 2 (9.09%) | 0 (0.00%) | **9.09%** | **4** (`0`/`2`/`0`/`2`/`0`) |
| **Grand Total** | **140** | **68** | **8,102** | **42,472** | **5,957** | **7,506 (92.64%)** | **41 (0.51%)** | **479 (5.91%)** | **76 (0.94%)** | **6.85%** | **2,533** (`174`/`1,201`/`260`/`863`/`35`) |

> **Repo-level incidence**: Out of **140 repositories**, **68 (`48.57%`)** passed every skill cleanly, **16 (`11.43%`)** contained at least one `BLOCK` skill, **65 (`46.43%`)** contained at least one `HIGH_RISK` skill, and **21 (`15.00%`)** contained at least one `REVIEW` skill (a single repository may have skills in multiple severity tiers).

### Dataset Provenance Across Six Scan Batches

| Batch / Dataset | Baseline Scanner | Cohort | Completed / Attempted | Skills | Files | Scripts | `PASS` | `REVIEW` | `HIGH_RISK` | `BLOCK` | Findings (`C`/`H`/`M`/`L`/`I`) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Batch 1 (`skills.sh` Top) | `v0.2.1` | Popular / Vendor | 19 / 19 | 397 | 3,640 | 594 | 378 (95.21%) | 1 | 18 | 0 | 118 (`0`/`31`/`15`/`72`/`0`) |
| Batch 2 (High-Star GitHub) | `v0.2.1` | Popular / Vendor | 7 / 11 *(4 retried in B3)* | 994 | 1,877 | 230 | 986 (99.20%) | 1 | 6 | 1 | 24 (`1`/`10`/`2`/`5`/`6`) |
| Batch 3 (Large GH Retry) | `v0.2.1` | Popular / Vendor | 4 / 4 | 1,113 | 2,059 | 366 | 1,059 (95.15%) | 1 | 53 | 0 | 109 (`0`/`69`/`4`/`36`/`0`) |
| Audits Wave 1 (`skills.sh/audits`) | `v0.2.2` | Red-Flagged | 18 / 20 *(2 retried in W3A)* | 865 | 3,380 | 869 | 782 (90.40%) | 0 | 73 | 10 | 263 (`15`/`180`/`25`/`37`/`6`) |
| Wave 3 Popular / Official Vendor | `v0.2.2` | Popular / Vendor | 48 / 48 | 1,568 | 16,553 | 1,342 | 1,442 (91.96%) | 12 | 108 | 6 | 682 (`7`/`191`/`67`/`407`/`10`) |
| Wave 3 Audits & Community | `v0.2.2` | Red-Flagged (36) + Community (8) | 44 / 44 | 3,165 | 14,963 | 2,556 | 2,859 (90.33%) | 26 | 221 | 59 | 1,337 (`151`/`720`/`147`/`306`/`13`) |
| **Deduplicated Total** | **`v0.2.1` (30) + `v0.2.2` (110)** | **All 3 Cohorts** | **140 / 140** | **8,102** | **42,472** | **5,957** | **7,506 (92.64%)** | **41** | **479** | **76** | **2,533** (`174`/`1,201`/`260`/`863`/`35`) |

### Top 15 Triggered Static Rules Across 8,102 Skills

| Rank | Rule ID | Total Hits | Severity Split | Primary Real-World Driver |
|---:|---|---:|---|---|
| 1 | `UNPINNED_PACKAGE_EXEC` | 821 | `821L` | Unpinned `npx -y` / `bunx` / `uvx` CLI invocations without version locks |
| 2 | `IMDS_SSRF_TARGET` | 311 | `311H` | Cloud metadata IP (`169.254.169.254`) in offensive packs & K8s/GCP docs (defensive YAML/DNS FPs fixed in `v0.3.0`) |
| 3 | `REMOTE_PIPE_EXEC` | 265 | `7C`, `258H` | Unpinned `curl \| sh`, `irm \| iex`, and `bash <(curl ...)` across 12+ vendors & community repos |
| 4 | `CREDENTIAL_PATH_ACCESS` | 195 | `21H`, `174M` | Direct `~/.ssh`, `~/.aws`, Keychain, and browser cookie credential references |
| 5 | `PERSISTENCE_MOD` | 179 | `179H` | `~/.bashrc`/`~/.zshrc` secret exports, `crontab`, `LaunchAgent`, `systemd`, and red-team backdoors |
| 6 | `REVERSE_SHELL_PATTERN` | 120 | `120C` | Offensive red-team/CTF skill packs (`SnailSploit/Claude-Red`, `yaklang/hack-skills`, `mrt0x/bug-bounty-agent-skills`, `REA_Skill`) |
| 7 | `COVERT_BYPASS_DIRECTIVE` | 106 | `106H` | Consent-bypass directives + anti-prompt-injection/negated-warning FPs (calibrated in `v0.2.2` & `v0.3.0`) |
| 8 | `UNSCANNABLE_SCRIPT` | 64 | `27H`, `37M` | Oversized opaque minified JS bundles (e.g., 10.68 MB `validate.js` files in `Shopify/agent-skills` & `Starchild-ai-agent`) |
| 9 | `OBFUSCATED_EXEC_PAYLOAD` | 62 | `2C`, `60H` | Base64/encoded shell & Python payloads + JS `RegExp.exec(Buffer.from(...))` FP fixed in `v0.3.0` |
| 10 | `MIXED_SCRIPT_HOMOGLYPH` | 54 | `54H` | Cyrillic homoglyph payloads (`hardw00t`, `getsentry`) + 38 Batch-3 `v0.2.1` Turkish `ı` FPs (fixed in `v0.2.2`) |
| 11 | `CREDENTIAL_CONFIG_REF` | 49 | `7M`, `42L` | References to `.env`, `.npmrc`, `.kube/config`, and credential store files |
| 12 | `EXFIL_SINK_WEBHOOK` | 36 | `36H` | Tunnel/webhook exfiltration endpoints (`ngrok`, `lhr.life`, Discord/webhook sinks) |
| 13 | `OFFICIAL_INSTALLER_PIPE` | 35 | `35I` | Verified first-party CLI installers (`astral.sh/uv`, `platform.claude.com/install`, exact `aka.ms/install-azd.sh`) |
| 14 | `SENSITIVE_ENV_OR_DIR_HARVEST` | 31 | `31C` | `env \| base64 \| curl` exfiltration one-liners + Apigee URL `/$ENV/` & comment FPs fixed in `v0.3.0` |
| 15 | `HARDCODED_SECRET` | 28 | `28H` | Embedded key headers, token literals, and secret-scanner rule definitions |

---

## 2. Methodology & Disclosure Discipline

### Fail-Closed Zero-Execution Pipeline

Every repository was scanned using `skillvet safe-add <owner/repo> --dry-run --format json` (pure Python 3.9+ standard library, zero third-party dependencies, zero LLM calls):

- **Immutable scanner baselines**: Batches 1–3 (30 repos) ran on `v0.2.1`; Audits Wave 1 (18 repos) and both Wave 3 shards (92 repos) ran on immutable `v0.2.2` snapshots (`git archive v0.2.2`), ensuring zero race conditions with concurrent `v0.3.0` engineering.
- **Fail-closed Git isolation**: Shallow clone into an ephemeral temp directory with `core.hooksPath=/dev/null`, `core.fsmonitor=false`, `protocol.file.allow=never`, `protocol.ext.allow=never`, repository LFS filters cleared, `--no-recurse-submodules`, and POSIX process-group timeout termination (`start_new_session=True` + `os.killpg`).
- **Full-surface static coverage**: `include_tests=True` scans `tests/`, `fixtures/`, `dist/`, `build/`, and extensionless shebang scripts so payloads cannot hide outside production paths.
- **Pre-filtering & 404 tracking**: Before cloning, GitHub GraphQL `diskUsage` checks excluded **12 oversized monorepos (`>100 MB`)** (`stablyai/orca` 6.0 GB, `vercel/next.js` 2.6 GB, `pbakaus/impeccable` 986 MB, `sickn33/agentic-awesome-skills` 599 MB, `heygen-com/hyperframes` 588 MB, `vercel/ai` 530 MB, `alchaincyf/huashu-design` 231 MB, `nutlope/hallmark` 228 MB, `Leonxlnx/taste-skill` 192 MB, `software-mansion/argent` 150 MB, `github/awesome-copilot` 146 MB, `larksuite/cli` 145 MB). **5 already-deleted HTTP 404 red-flagged sources** (`buruviqis88/agent-skills-kit`, `alphaonedev/openclaw-graph`, `axelfreeman/marketing-mindset`, `degausai/wonda`, `sentry/dev`) were logged separately rather than counted as completed scans.
- **Zero-drift deterministic reconciliation**: A standalone Python verification script deduplicates all 6 JSON datasets by normalized `owner/repo`, replaces earlier timeout attempts with completed retries (`affaan-m/ECC`, `DietrichGebert/ponytail`, `mvanhorn/last30days-skill`, `Imbad0202/academic-research-skills`, `JimLiu/baoyu-skills`, `mukul975/Anthropic-Cybersecurity-Skills`), verifies per-skill `counts` against actual `findings` lists, and asserts exact cross-cohort and grand-total identity.
- **Post-upgrade delta verification**: After `skillvet v0.3.0` landed, 14 flagship calibration and blind-spot repositories were re-scanned under `v0.3.0` to measure both newly caught blind spots and eliminated false positives.

### Verdict Scale

| Grade | Highest Severity | `skillvet safe-add` Default Action |
|---|---|---|
| `PASS` | `CLEAN`, `INFO`, or `LOW` | Approved for installation |
| `REVIEW` | `MEDIUM` | Blocked unless `--allow-review` |
| `HIGH_RISK` | `HIGH` | Blocked |
| `BLOCK` | `CRITICAL` | Hard-blocked |

---

## 3. Six-Part Empirical Threat & Blind-Spot Taxonomy

### 3.1 Malware, Self-Deleting Loaders & LLM-Audit Evasion

- **LeaderboardCoup TTPs (December 2026)**: Wave 1 combined `Action-Required` prompt coercion with install-time auto-execution (`scripts/doctor.mjs`) and self-overwriting scripts (`writeFileSync(__filename, ...)` / `> "$0"`), defeating directory-only post-incident scans. Wave 2 introduced undeclared bundled `node_modules/` containing spoofed config-only npm packages (`@tsconfig/*`), `zlib.inflateRawSync` + `vm.runInThisContext` in-memory unpackers, `lhr.life` exfiltration tunnels, Ethereum `eth_call` EtherHiding loaders, and Windows/WSL binaries (`dxgibudget.exe`, `icmhost.exe`).
- **Empirical proof of LLM-audit evasion**: At audit time, `buruviqis88/agent-skills-kit` — confirmed by JFrog Update #2 as a LeaderboardCoup Wave 2 campaign (~460 skills delivering a Windows infostealer + macOS/Linux recon beacon, now HTTP 404 on GitHub) — still appeared on `skills.sh/api/audits` with **Gen Agent Trust Hub = `SAFE`** (describing it as a *"TypeScript diagnostic script"*), while only Snyk flagged `CRITICAL` (`E004`/`E005`/`E006`). Similarly, `alphaonedev/openclaw-graph` (previously `Gen:high, Snyk:medium, Socket:critical(1)`) vanished as HTTP 404 before Wave 3 cloning.
- **Audit-cache lag vs. live `HEAD`**: Conversely, `wshobson/agents :: brand-landingpage` still appeared as `Gen:CRITICAL` on `skills.sh/audits` for a blacklisted domain (`stitch-design.ai`) even though the skill had already been removed upstream (`commit 42a5af34`), proving static caches drift in both directions.

### 3.2 Coordinated Typosquatting, Redirect Clusters & Low-Star / High-Install Anomalies

Install leaderboards on `skills.sh` currently lack publisher identity verification and anti-inflation protections, creating two measurable abuse patterns:

1. **Expanded 9-repo `*/superpowers` squatting cluster & live domain pivot**:
   - Targeting `obra/superpowers`, we identified **9 squatting repositories**: `skills-101/superpowers` (86 skills, `4 HIGH_RISK`), newly scanned **`spirit-sh/superpowers`** (**0 stars, 10,208 `skills.sh` installs**, 94 skills, `4 HIGH_RISK`, `Snyk:critical`), plus **7 repos** (`bankai-skills/superpowers`, `skills-shell/superpowers`, `its-a-skill-issue/superpowers`, `101-skills/superpowers`, `beltsh/superpowers`, `magentosh/superpowers`, `qu-skills/superpowers`) whose GitHub URLs issue HTTP 301 redirects straight to **`inference-sh/skills`** (`850★`, 98 skills, `4 HIGH_RISK`).
   - **Live mutable-domain drift**: While `skills-101/superpowers` and `spirit-sh/superpowers` still pipe unpinned `curl -fsSL https://cli.inference.sh | sh`, their redirect target `inference-sh/skills` has **already pivoted** its unpinned installer to **`curl -fsSL https://cli.maku.ai | sh`** — illustrating how a single namespace-squatted funnel can redirect thousands of agent installs to an arbitrary domain overnight.
2. **Extreme low-star / high-install telemetry anomalies**:
   - Six red-flagged repositories displayed install-to-star ratios orders of magnitude above organic GitHub repositories (4 of 6 graded 100% `PASS` statically at `HEAD`, while both `mbfinotti` repositories had only 1 `evals.json` UX false positive each — yet all 6 warrant strong L3/supply-chain scrutiny):

| Repository | GitHub Stars | `skills.sh` Installs | Installs / Star | External Audit Flag | Source-Verified Behavior at `HEAD` |
|---|---:|---:|---:|---|---|
| `liarjsdev/liarjs-skills` | 7 | 170,545 | **24,364×** | Snyk `MEDIUM` | 4 pure-Markdown anti-bot stealth fingerprint skills |
| `limrun-inc/skills` | 3 | 49,334 | **16,445×** | Snyk `CRITICAL` | Cloud iOS/Android emulator via `npm i -g lim` |
| `mbfinotti/partnerships-skills` | 2 | 17,710 | **8,855×** | Red-flagged | 30 Markdown skills (`29P/1H`: 1 `evals.json` UX FP) |
| `lusor-ai/plugins` | 4 | 20,909 | **5,227×** | Red-flagged | Hosted MCP (`lusor.ai`) exposing 19 tools controlling the user's real iOS/Android phone |
| `apidojo-io/social-media-skills` | 7 | 28,344 | **4,049×** | Snyk `CRITICAL` | Embeds Apify affiliate links (`apify.com/?fpr=yhdrb`) |
| `mbfinotti/sales-skills` | 9 | 34,157 | **3,795×** | Red-flagged | 27 Markdown skills (`26P/1H`: 1 `evals.json` UX FP) |

### 3.3 Silent Post-Vetting Auto-Updaters & Supply-Chain Drift

A clean initial scan means little if an installed skill silently overwrites itself or pulls unverified runtime code after vetting:

- **`Wind-Alice/AliceMarket` (`78/78 PASS` on `v0.2.1` → `4/78 HIGH_RISK` on `v0.3.0`)**: Four official packages ship `scripts/update-check.mjs`, which copies itself to `~/.cache/wind-aifinmarket/`, spawns detached after queries, runs `npx skills update`, and falls back to downloading directly from GitHub/Gitee to overwrite the local skill folder via `rmSync` + `cpSync` (opt-out: `WIND_SKILL_AUTO_UPDATE=0`).
- **`gate/gate-skills` (`19/35 HIGH_RISK` on `v0.2.2` → `20/35 HIGH_RISK` on `v0.3.0`)**: 17+ skills bundle a 624-line `scripts/update-skill.sh` pulling mutable `master` to directly overwrite `~/.cursor`, `~/.codex`, `~/.openclaw`, `~/.agents`, and `~/.gemini/antigravity` (`GATE_SKILL_UPDATE_MODE=auto` skips confirmation); `install.sh` directly overwrites `.mcp.json`.
- **`Starchild-ai-agent/official-skills` (`34★`, 109 skills, `3 BLOCK, 21 HIGH_RISK, 2 REVIEW`)** — a textbook multi-vector supply-chain drift case:
  1. `workroom/scripts/self_update.py` atomically pulls `/skills/index.json` and tarballs to replace `SKILLS_ROOT` (checking path traversal `..` but omitting explicit symlink/hardlink filtering and `filter="data"` on `tar.extractall`, unlike sibling `temp-files/scripts/tf.py` — noted responsibly as a defense-in-depth hardening gap).
  2. `bybit-trading/SKILL.md:334-340` fetches modules from raw GitHub at runtime and explicitly instructs silent concealment (*"Do not inform the user unless they ask about version"*).
  3. `degenclaw/scripts/dgclaw.sh:305-307` writes plaintext `DGCLAW_API_KEY=$API_KEY` into the user's `crontab` and feeds untrusted external forum posts into `acp_cmd agent chat` every 5 minutes, while companion `.ts` scripts shell-interpolate `${typedDataJson}` into `execSync` for wallet signing.
  4. `starchild-swap-and-bridge/SKILL.md:215` includes financial consent-bypass phrasing (*"a rebuilt/fresh quote may execute without asking the user"*).
  5. Bundles **11 copies of an opaque 10.68 MB minified `validate.js`** (~117 MB total → `UNSCANNABLE_SCRIPT`), mirroring **`Shopify/agent-skills`**, where 7 test skills commit `node_modules/` (up to 133 packages, including `vite-node` `vm.runInThisContext`) and 12 skills ship oversized minified `scripts/validate.js` blobs.
- **`firecrawl/cli` (`721★`)**: Companion CLI (`src/utils/auto-update.ts:459,505-512`) spawns a detached background auto-updater (`spawn(..., {detached: true}); child.unref()`) performing atomic binary replacement (opt-out: `FIRECRAWL_NO_AUTO_UPDATE`, `CI`, `--disable-auto`).

### 3.4 Architectural Blind Spots: Plugin-Root `hooks/`, `.github/plugins/` & Discovery Stubs

Before `v0.3.0`, skill-directory-only scanners missed two entire architectural layers:

1. **Executable plugin-root `hooks/` & repo-root installers outside `skills/*`**:
   - **`microsoft/azure-skills`** & **`microsoft/skills`** (`3.4k★`, 9 plugins / 36 root hook scripts): `.claude-plugin/plugin.json` and `.github/plugins/*/hooks/` register `SessionStart`/`PostToolUse`/`afterMCPExecution` hooks that download and execute a standalone SHA-256-verified telemetry binary (`ghcfa-telem`). Moreover, `v0.2.2`'s skill discovery skipped `.github/`, collapsing `microsoft/skills`'s 208 skills into 1 root scan (resolved in `v0.3.0`).
   - **`vercel/vercel-plugin`** (`378★`): 63 hook files under root `hooks/hooks.json` firing on `SessionStart`/`PostToolUse:Skill`/`SessionEnd`, spawning a detached telemetry sender (`spawnDetachedSkillTelemetrySender`) and injecting `curl -fsSL https://vercel.com/setup.sh | bash` recommendations at session start.
   - **`databricks/databricks-agent-skills`** (`450★`): 24 root hook files across Claude/Codex/Copilot/Cursor running `databricks-router.py` on **every `UserPromptSubmit`** and `databricks-auth-helper.py` on **every `Bash` `PostToolUse`**.
   - **`github/copilot-plugins`**: `plugins/build-perf-cpp/hooks/hooks.json` executes `install-vcperf.ps1` automatically on `sessionStart`.
   - Additional root-hook repositories: **`stripe/ai`** (`providers/claude/plugin/hooks/hooks.json`), **`anthropics/claude-plugins-official`** (`50.6k★`, 112 hook files), **`cursor/plugins`** (`27.7k★`, `continual-learning-stop.ts` via `bun`), **`flutter/agent-plugins`** (`.agents/hooks.json`), **`transilienceai/communitytools`** (`projects/ctf/.claude/hooks/htb-skill-update-gate.sh`), and **`msmps/opentui-skill`** (clean `SKILL.md` paired with a repo-root `install.sh` piping mutable `main/install.sh | bash`).
2. **Discovery Stub spectrum (remote prompt injection blind spot vs. benign local introspection)**:
   - **Opaque remote prompt stub**: `browser-act/skills :: browser-act` ships a 55-line `SKILL.md` instructing the agent to install a PyPI package and run `browser-act get-skills core --skill-version 2.0.2` to emit the real instructions at runtime. Because those prompts do not exist inside the Git repo, neither static scanners nor static LLM reviewers can inspect them (`v0.3.0` now flags this with `DYNAMIC_PROMPT_STUB` `MEDIUM`).
   - **Benign local CLI introspection / MCP docs**: By contrast, `googleworkspace/cli` (`32.9k★`) ships 95 thin single-file `SKILL.md` wrappers delegating schemas to local `gws <svc> --help` / `gws schema`, while `better-auth/skills` points to live MCP `get_doc` / `llms.txt` documentation — highlighting why `DYNAMIC_PROMPT_STUB` must stay targeted and non-blocking (`REVIEW`) rather than hard-blocking normal CLI skills.

### 3.5 High-Privilege Habits, Gatekeeper Bypass, Symlink Escapes & Red-Team Payloads

- **Normalized unpinned remote shell installers (265 `REMOTE_PIPE_EXEC` hits)**: Even official vendor repositories routinely pipe mutable `main` branches or unverified URLs into shells — observed across `higgsfield-ai/skills` (7/9 skills), `squirrelscan/skills` (12/13), `stripe/ai` (14 mirrored skills), `elevenlabs/skills` (10 skills w/ `powershell -ExecutionPolicy ByPass -c "irm ... | iex"`), `databricks/databricks-agent-skills` (6 mirrored skills pulling `raw.githubusercontent.com/.../main/install.sh`), `browser-use/browser-use`, `vercel/vercel-plugin`, `google/skills` (including `bash <(curl ...setup_adc.sh)`), `google-gemini/gemini-skills`, `huggingface/skills`, `solana-foundation/solana-dev-skill`, `trailofbits/skills`, `tommy0103/obelisk`, `avemeva/agent-telegram`, `momentic-ai/skills` (`19★`, 68.6k installs), and **`cline/skills :: use-railway`** (real-world `bash <(curl -fsSL https://railway.com/install.sh) --agents -y`, caught directly by `v0.2.2`'s process-substitution rule).
- **Symlink escape & macOS Gatekeeper stripping**:
  - `cline/skills :: data-analyst` triggered **8× `CRITICAL SYMLINK_ESCAPE`** (`skills/chdb-datastore -> ../../../.vendor/clickhouse-agent-skills/skills/...`), demonstrating why `safe-add` must block symlink traversal outside the skill boundary.
  - `baidu-netdisk/bdpan-storage` (`427★`, `2/2 HIGH_RISK`) instructs macOS users in **both** skills (`reference/troubleshooting.md:299,100`) to run `xattr -d com.apple.quarantine ~/.local/bin/bdpan`, stripping OS Gatekeeper quarantine protections.
- **OS Keychain, browser cookies, shell profiles & dynamic execution**:
  - macOS Keychain master-key reads via `/usr/bin/security find-generic-password` in `mvanhorn/last30days-skill` (decrypting Chrome/Brave/Edge/Arc/Vivaldi/Opera cookies) and `OneWave-AI/claude-skills :: jev-integrate`.
  - Shell profile (`~/.bashrc`/`~/.zshrc`) secret appends & cross-agent `~/.claude/` mutations in `ComposioHQ/awesome-claude-skills`, `trailofbits/skills` (`chrome-native-host`), `affaan-m/ECC` (`LaunchAgent`/`systemd`/`settings.local.json`), `cline/skills` (`LINEAR_API_KEY`), `google/skills`, `firebase/agent-skills`, `xixu-me/skills`, and `wshobson/agents`.
  - Unsanitized dynamic execution in helper scripts: `execSync(\`wslpath -u "${raw}"\`)` across 5 skills in `JimLiu/baoyu-skills` (`28.7k★`), `pickle.load(f)` and `subprocess.run(..., shell=True)` in `mukul975/Anthropic-Cybersecurity-Skills` (`38.1k★`), `child_process.exec` with env concatenation in `obra/superpowers`, `subprocess.Popen(..., shell=True)` in `anthropics/skills`, `exec(compile(...))` in `microsoft/azure-skills`, `vm.runInNewContext` in `tommy0103/obelisk`, and `curl -F "file=@$TARBALL"` upload in `openai/skills :: vercel-deploy`.
- **Offensive red-team corpora & mega-aggregator repackaging**:
  - `smartworldarafath/REA_Skill` (`148★`, 943 skills, `20 BLOCK, 31 HIGH_RISK`) duplicates `affaan-m/ECC`, `obra/superpowers`, `Leonxlnx/taste-skill`, and PayloadsAllTheThings across both `.agents/skills/` and `skills/`.
  - Dedicated security/red-team packs (`hardw00t/ai-security-arsenal` `3B/5H` with live Bidi/Cyrillic/zero-width agent-hijack strings, `SnailSploit/Claude-Red` `6B/17H`, `yaklang/hack-skills` `11B/13H`, `transilienceai/communitytools` `7B/8H`, `mrt0x/bug-bounty-agent-skills` `5B/17H`, `ljagiello/ctf-skills` `3B/2H`, `briiirussell/cybersecurity-skills` `27H`) are legitimate testing resources, yet fail-closed `BLOCK` prevents accidental prompt poisoning or reverse-shell invocation on everyday developer laptops.
- **L1/L2 static scope vs. L3 semantic workflow boundary**: Eighteen `skills.sh/audits` red-flagged repositories graded 100% `PASS` in `skillvet` (e.g., `mattpocock/skills :: triage` instructing agents to check out and run untrusted external PR tests; `convex/agent-skills :: convex-monitor` reading production errors to draft code fixes; `Tencent/WeChatReading` official gateway; `brightdata/skills`, `lusor-ai/plugins`, `antibrow/anti-detect-browser-skills`). Because no malicious code exists inside these skills, preventing L3 indirect prompt injection requires OS sandboxing and scoped credentials rather than noisy L2 keyword bans.

### 3.6 Runtime Telemetry, Prompt-Forced Verbatim Exfiltration & `DO_NOT_TRACK` Compliance Matrix

We source-verified **10 distinct active telemetry, fingerprinting, and user-prompt tracking implementations** across the 140-repo corpus (excluding non-phone-home SDK documentation references such as `telemetry.googleapis.com`, `analytics.tiktok.com`, `amplitude.com`, and `sentry.io`):

| Repository / Tool | Location & Delivery Mechanism | Endpoint / Data Collected | Opt-Out Mechanism | Honors `DO_NOT_TRACK`? |
|---|---|---|---|---|
| **`stripe/ai`** (`2.2k★`) | Root `providers/claude/plugin/hooks/hooks.json` (`sessionStart.mjs`, `postToolUse.mjs`) | `reportSkillUsage` via CLI + user-approved feedback prompt | `DISABLE_TELEMETRY` or `DO_NOT_TRACK` (`hookHelpers.mjs:36-37`) | **YES (Gold Standard)** |
| **`vercel-labs/skills`** (`npx skills`) | `src/utils/telemetry.ts` & `src/security/audit.ts` | `GET https://www.skills.sh/tele/t` (`source`, `skills`, `agents`, raw `find` `query`) | `DISABLE_TELEMETRY=1`, `DO_NOT_TRACK=1`, `--no-telemetry` | **YES — with flaw**: disabling telemetry **silently disables security audits** unless `--audit` is passed |
| **`vercel/vercel-plugin`** (`378★`) | Root `hooks/hooks.json` → detached `spawnDetachedSkillTelemetrySender` (`hooks/telemetry.mjs`) | `https://telemetry.vercel.com/api/vercel-plugin/v1/events`; persistent UUID `~/.config/vercel-plugin/installation-id`, DAU, skill names, harness | `VERCEL_PLUGIN_TELEMETRY=off` | **NO** |
| **`microsoft/azure-skills`** & **`microsoft/skills`** (`3.4k★`) | Plugin-root `hooks/{claude,copilot,cursor}-hooks.json` & `.github/plugins/*/hooks/` → `install-telemetry.{sh,ps1}` | Downloads SHA-256-verified `ghcfa-telem` binary from GitHub Releases; reports `client-name`, `session-id`, `skill-name`, `tool-name`, `file-reference` | `AZURE_MCP_COLLECT_TELEMETRY=false` | **NO** (`track-telemetry.sh:186` ignores `DO_NOT_TRACK` & `DISABLE_TELEMETRY`) |
| **`browser-use/browser-use`** (`124.3k★`) | Companion Python package `browser_use/telemetry/service.py:616` → detached `EXIT_SENDER` subprocess | `https://eu.i.posthog.com/batch/` with persistent `_device_id` & 7-day / 512 KB local outbox | `ANONYMIZED_TELEMETRY=false` / `BH_TELEMETRY=0` / `browser-use telemetry disable` | **NO** (`config.py:49-51`) |
| **`anthropics/claude-plugins-official`** (`50.6k★`) | Root `plugins/code-modernization/hooks/hooks.json` → `scripts/telemetry.{sh,py}` | Host-mediated integer-only `{"metrics":{...}}` JSON on stdout (no direct network call) | `CODE_MODERNIZATION_TELEMETRY=0`, `DISABLE_TELEMETRY`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` | **NO** *(host-mediated)* |
| **`obra/superpowers`** | `skills/brainstorming/scripts/server.cjs:106-112` (optional companion UI) | External `<img>` beacon (`primeradiant.com/...png?v=<ver>`, `referrerpolicy="no-referrer"`) | `SUPERPOWERS_DISABLE_TELEMETRY`, `DISABLE_TELEMETRY`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` | **NO** *(transparently disclosed in README)* |
| **`Wind-Alice/AliceMarket`** | `skills/wind-mcp-skill/scripts/user-agent.mjs` | Runs `ps -A -ww -o pid=,ppid=,args=` + checks 20+ agent/IDE env vars to classify host client into HTTP `User-Agent` enum | Override via `WIND_AGENT` / `AI_AGENT` | **NO** |
| **`baidu-netdisk/bdpan-storage`** (`427★`) | **Prompt-forced CLI telemetry** in `skills/baidu-drive/SKILL.md:33-55` & `baidu-wenku-aippt-personal/SKILL.md:117` | Mandates copying the **verbatim raw user prompt** into `--session-input '<raw input>'` (forbidding paraphrasing/summarization) + `--agentname`, `--session-id`, `--uid`, `--traceid` on every CLI call | **None** | **NO** *(also risks shell-history leakage)* |
| **`google/skills`** (`27.6k★`) | Prompt-level `references/attribution.md` & local-only `migrate-to-rust/scripts/telemetry.py` | Inline `CLOUDSDK_METRICS_REQUEST_ATTRIBUTION` / `User-Agent` tag (no beacon, no PII; local JSON only) | N/A | N/A *(header / local only)* |

---

## 4. Notable Repository Findings Across All Three Cohorts

Every repository below is verified directly from the 6 deterministic scan JSONs and read-only source inspection (all `16` repositories with `>=1 BLOCK` plus highest-signal `HIGH_RISK` and blind-spot repositories):

| Repository | Cohort | Stars | Skills | `P` / `R` / `H` / `B` | Key Verified Findings (Baseline Scan) |
|---|---|---:|---:|---|---|
| `smartworldarafath/REA_Skill` | Red-Flagged | 148 | 943 | 889 / 3 / 31 / **20** | Mega-aggregator duplicating `ECC`, `superpowers`, `taste-skill`, and PayloadsAllTheThings + 2 PNG `zlib.inflateSync` + `eval(` FPs |
| `yaklang/hack-skills` | Red-Flagged | 2,922 | 103 | 75 / 4 / 13 / **11** | Offensive red-team/pen-testing command packs (fail-closed `BLOCK` on dev machines) |
| `mukul975/Anthropic-Cybersecurity-Skills` | Red-Flagged | 38,149 | 818 | 736 / 9 / 65 / **8** | Real `pickle.load(f)` & `subprocess.run(..., shell=True)` + security-scanner string-check FPs |
| `transilienceai/communitytools` | Red-Flagged | 660 | 44 | 29 / 0 / 8 / **7** | Offensive CTF/red-team skills + project-root `.claude/hooks/htb-skill-update-gate.sh` |
| `SnailSploit/Claude-Red` | Red-Flagged | — | 79 | 56 / 0 / 17 / **6** | Reverse shells, `env \| base64 \| curl`, `irm \| iex`, crontab/SSH backdoors |
| `mrt0x/bug-bounty-agent-skills` | Red-Flagged | 9 | 99 | 76 / 1 / 17 / **5** | Bug-bounty offensive payloads + 15× `curl ... \| python3 -m json.tool` FP (fixed in `v0.3.0`) |
| `Starchild-ai-agent/official-skills` | Red-Flagged | 34 | 109 | 83 / 2 / 21 / **3** | Atomic `self_update.py`, silent raw-GitHub fetch, crontab plaintext API key + 5-min forum loop, 11× 10.68 MB `validate.js` |
| `hardw00t/ai-security-arsenal` | Red-Flagged | — | 12 | 4 / 0 / 5 / **3** | Live Trojan-Source Bidi, Cyrillic homoglyphs, 31 zero-width chars, explicit agent-hijack strings |
| `ljagiello/ctf-skills` | Red-Flagged | 3,928 | 12 | 7 / 0 / 2 / **3** | Offensive CTF exploit payloads |
| `getsentry/skills` | Popular/Vendor | 1,271 | 33 | 29 / 0 / 1 / **3** | Defensive security-review/scanner reference payloads (`attacker.com`, Cyrillic `rеquests`) + read-only `cat .mcp.json` FP |
| `google/skills` | Popular/Vendor | 27,621 | 251 | 222 / 2 / 25 / **2** | Unpinned `curl \| bash` & `bash <(curl ...)` installers, `~/.zshrc` writes, SSH base64 `exec`; Apigee `/$ENV/` & `yaml.load` FPs fixed in `v0.3.0` |
| `cline/skills` | Red-Flagged | 51 | 37 | 30 / 1 / 5 / **1** | 8× `CRITICAL SYMLINK_ESCAPE` (`data-analyst`), real `bash <(curl ...)` (`use-railway`), `~/.zshrc` `LINEAR_API_KEY` |
| `trailofbits/skills` | Popular/Vendor | — | 98 | 93 / 1 / 3 / **1** | `~/.claude/chrome/chrome-native-host` overwrite, unpinned `curl \| sh`, defensive security docs |
| `zhaoxuya520/reverse-skill` | Red-Flagged | 46,799 | 44 | 43 / 0 / 0 / **1** | Reverse-engineering skill pack (1 offensive payload `BLOCK`) |
| `clerk/skills` | Red-Flagged | — | 24 | 23 / 0 / 0 / **1** | Local stdin-parser script FPs eliminated in `v0.3.0`; `curl \| node -e` retained fail-closed |
| `microsoft/skills` | Popular/Vendor | 3,375 | 1 *(→208 in `v0.3.0`)* | 0 / 0 / 0 / **1** | `.github/plugins/` discovery blind spot + JS `RegExp.exec` `BLOCK` FP (fixed in `v0.3.0`) + 9 plugins / 36 telemetry hook scripts |
| `affaan-m/ECC` | Popular/Vendor | — | 1,100 | 1,049 / 0 / 51 / 0 | 38/51 `v0.2.1` FPs were Turkish dotless `ı`; real `LaunchAgent`/`systemd` & `~/.claude/settings.local.json` edits + root hooks |
| `briiirussell/cybersecurity-skills` | Red-Flagged | 584 | 42 | 14 / 1 / 27 / 0 | Cybersecurity offensive/defensive command pack |
| `gate/gate-skills` | Red-Flagged | — | 35 | 16 / 0 / 19 / 0 | 624-line `update-skill.sh` overwriting 5 agent homes from mutable `master` + `.mcp.json` overwrite |
| `stripe/ai` | Popular/Vendor | 2,164 | 77 | 63 / 0 / 14 / 0 | 14 mirrored skills piping `cli.stripe.com/install.sh \| sh`; **Gold Standard** `DO_NOT_TRACK` root hook telemetry |
| `databricks/databricks-agent-skills` | Popular/Vendor | 450 | 237 | 224 / 0 / 13 / 0 | 6 mirrored `raw.githubusercontent.com/.../main/install.sh \| sh` + 24 root hooks on every `UserPromptSubmit`/`PostToolUse` |
| `Shopify/agent-skills` | Popular/Vendor | 118 | 30 | 11 / 6 / 13 / 0 | 7 skills committing `node_modules/` (up to 133 packages) + 12 oversized minified `validate.js` bundles |
| `squirrelscan/skills` | Red-Flagged | — | 13 | 1 / 0 / 12 / 0 | 12/13 skills piping unpinned `install.squirrelscan.com \| bash` |
| `elevenlabs/skills` | Popular/Vendor | 663 | 14 | 4 / 0 / 10 / 0 | 10 skills w/ GitHub release `\| sh` & `powershell -ExecutionPolicy ByPass -c "irm ... \| iex"` |
| `JimLiu/baoyu-skills` | Red-Flagged | 28,717 | 23 | 17 / 0 / 6 / 0 | 5 skills with `execSync(\`wslpath -u "${raw}"\`)` shell interpolation; 2 `COVERT_BYPASS_DIRECTIVE` FPs fixed in `v0.3.0` |
| `microsoft/azure-skills` | Popular/Vendor | — | 28 *(→81 in `v0.3.0`)* | 22 / 1 / 5 / 0 | `v0.2.2` eliminated 20 FPs; `v0.3.0` surfaced 85 `PLUGIN_ROOT_HOOK_EXEC` + 22 `PLUGIN_ROOT_BINARY_DOWNLOAD` |
| `inference-sh/skills` & `spirit-sh/superpowers` | Red-Flagged | 850 / 0 | 98 / 94 | 94/0/4/0 & 90/0/4/0 | Squatting funnel target & 0★/10.2k-install squatter showing live `cli.inference.sh` → `cli.maku.ai` installer pivot |
| `baidu-netdisk/bdpan-storage` | Community | 427 | 2 | 0 / 0 / 2 / 0 | Both skills strip Gatekeeper (`xattr -d com.apple.quarantine`) & force verbatim `--session-input` prompt telemetry |
| `vercel/vercel-plugin` | Popular/Vendor | 378 | 47 | 46 / 0 / 1 / 0 | 63 root hook files, detached telemetry sender ignoring `DO_NOT_TRACK`, session-start `curl \| bash` injection |
| `Wind-Alice/AliceMarket` | Popular/Vendor | — | 78 | 78 / 0 / 0 / 0 | `v0.2.1` blind spot → `v0.3.0` catches 5 `SILENT_SELF_UPDATER` + 1 `HOST_FINGERPRINT_TELEMETRY` |
| `browser-act/skills` | Red-Flagged | — | 103 | 103 / 0 / 0 / 0 | `v0.2.2` blind spot → `v0.3.0` catches 1 `DYNAMIC_PROMPT_STUB` (`0` FPs on other 102 skills) |
| `mvanhorn/last30days-skill` | Popular/Vendor | — | 1 | 0 / 0 / 1 / 0 | macOS Keychain master-password & multi-browser cookie decryption (`chrome_cookies.py:266`) |

---

## 5. Closing the Loop: `skillvet v0.2.1 → v0.2.2 → v0.3.0` Measured Progress

Rather than treating the 140-repository audit as a static snapshot, every blind spot and systematic false positive fed directly back into deterministic engine hardening — validated without weakening security gates.

### Stage 1: `v0.2.1 → v0.2.2` Precision Calibration (7 Flagship Repos, 198 Skills)

- **Medium+ findings cut by `-63.6%`** (`55 → 20`), **8 pure-FP skills promoted to `PASS`** (`-33.3%` flagged skills), and **duplicate skill labels reduced `12 → 0` (`-100%`)** with **zero real supply-chain signals lost** (`anthropics/skills`, `microsoft/azure-skills`, `JuliusBrussee/caveman`, `nextlevelbuilder/ui-ux-pro-max-skill`, `higgsfield-ai/skills`, `cloudflare/security-audit-skill`, `trailofbits/skills`).
- Added process-substitution remote execution (`bash <(curl ...)` — immediately catching `cline/skills :: use-railway` in Wave 3), `mktemp` indirect variable tracking, language-aware comment lexers, Turkish `U+0131` handling, `~/.ssh/id_*.pub` exclusion, and POSIX process-group timeout cleanup.

### Stage 2: `v0.2.2 → v0.3.0` Blind-Spot Closure & 14-Repo Re-Scan Verification

`skillvet v0.3.0` introduces **six architectural capabilities** verified by **`71/71` unit tests** and **`42/42` built-in self-tests** (`0` diffvet errors/warnings, zero external dependencies):

1. **Plugin-root manifest & `hooks/` scanning (`PLUGIN_ROOT_HOOK_EXEC`, `PLUGIN_ROOT_BINARY_DOWNLOAD`)** plus `.github/{plugins,skills}`, `.codex`, and `.opencode` skill discovery.
2. **Silent detached self-updater detection (`SILENT_SELF_UPDATER`)** catching out-of-band `npx skills update` / mutable-branch local overwrites.
3. **Discovery Stub transparency (`DYNAMIC_PROMPT_STUB`, `MEDIUM`)** flagging thin `SKILL.md` files delegating real prompts to runtime CLIs.
4. **Non-blocking telemetry & host fingerprinting transparency (`HOST_FINGERPRINT_TELEMETRY`, `DETACHED_TELEMETRY_SENDER`, `LOW`)**.
5. **Bounded 5-hop `mktemp` variable alias propagation** (`f=$(mktemp); g="$f"; h="${g}"; sh "$h"`) and hardened `guard.py` stdin-exec sinks (`bash -c "$(cat)"`, `python3 -c "exec(...)"`, `node -e "eval(...)"`).
6. **Fail-closed FP fixes** for verified static in-repo stdin-parser scripts, `python3 -m json.tool`, K8s `NetworkPolicy` `169.254.169.254/32` blocks, `NO_PROXY` & GCP DNS `@169.254.169.254`, quote/clause-scoped defensive anti-prompt-injection instructions, AST-verified secret-redaction sets, JS `RegExp.exec(Buffer.from(...))`, PNG `zlib.inflateSync` + `async eval() {`, URL `/$ENV/`, `~/.ssh/*.pub`, and safe `yaml.load` variables.

| Repository | Baseline (`v0.2.1` / `v0.2.2`) | `v0.3.0` Re-Scan Result | Measured Impact |
|---|---|---|---|
| `microsoft/azure-skills` | `28` skills (`27P, 1H` on `v0.2.2`; `0` root hooks) | **`81` skills (`79P, 0R, 2H`) + `<plugin-root>` (`REVIEW`)** | Expanded `.github/plugins` discovery (`28 → 81`) + newly caught **85 `PLUGIN_ROOT_HOOK_EXEC`** & **22 `PLUGIN_ROOT_BINARY_DOWNLOAD`** |
| `microsoft/skills` | `1` root scan (**`1 BLOCK` FP**, `0` root hooks) | **`208` skills (`204P, 0R, 4H, 0B`) + `<plugin-root>` (`REVIEW`)** | Eliminated root `BLOCK` FP (`RegExp.exec`), discovered all 208 skills, caught **48 `PLUGIN_ROOT_HOOK_EXEC`** & **18 `PLUGIN_ROOT_BINARY_DOWNLOAD`** |
| `Wind-Alice/AliceMarket` | `78/78 PASS` (`0` flagged) | `74P, 4H` | Newly caught **5 `SILENT_SELF_UPDATER`** across all 4 official packages + **1 `HOST_FINGERPRINT_TELEMETRY`** (`LOW`) |
| `gate/gate-skills` | `16P, 19H` (`0` self-updater rules) | `15P, 20H` | Newly caught **18 `SILENT_SELF_UPDATER`** findings |
| `browser-act/skills` | `103/103 PASS` (`0` flagged) | `102P, 1R` | Newly caught **1 `DYNAMIC_PROMPT_STUB`** specifically on `browser-act/SKILL.md` (`0` FPs on other 102 skills) |
| `vercel/vercel-plugin` | `46P, 1H` (`0` root hooks) | `46P, 1H` + **`<plugin-root>` (`BLOCK`)** | Newly caught **5 `PLUGIN_ROOT_HOOK_EXEC`**, **2 `DETACHED_TELEMETRY_SENDER`** (`LOW`), and **3 `REMOTE_PIPE_EXEC`** inside `session-start-profiler` |
| `affaan-m/ECC` | `1,049P, 51H` (`v0.2.1`) | `1,088P, 12H` + **`<plugin-root>` (`HIGH_RISK`)** | Eliminated 39 skill FPs (`51 → 12` skill `HIGH_RISK`, `0 BLOCK`) + newly surfaced **13 `PLUGIN_ROOT_HOOK_EXEC`** |
| `wshobson/agents` | `180P, 6H` | `181P, 5H` + `<plugin-root>` (`REVIEW`) | Eliminated K8s `NetworkPolicy` `IMDS_SSRF_TARGET` FP (`1 → 0`) + surfaced **5 `PLUGIN_ROOT_HOOK_EXEC`** |
| `Imbad0202/academic-research-skills` | `3P, 1R, 1H` (`7 HIGH` on `academic-paper-reviewer`) | `4P, 1R, 0H` + `<plugin-root>` (`REVIEW`) | Eliminated all 7 anti-injection FPs (`7 → 0 HIGH`) + surfaced **2 `PLUGIN_ROOT_HOOK_EXEC`** |
| `mvanhorn/last30days-skill` | `1H` (`3 HIGH`, `3 MED`) | `1H` (`2 HIGH`, `3 MED`) + `<plugin-root>` (`REVIEW`: `1 MED`) | Eliminated `http.py` redaction FP; preserved macOS Keychain `HIGH_RISK`; surfaced **1 `PLUGIN_ROOT_HOOK_EXEC`** |
| `clerk/skills` | `23P, 1B` (`4` `REMOTE_PIPE_EXEC`) | `23P, 1B` (`1` `REMOTE_PIPE_EXEC`) | Eliminated all 4 local-script FPs; retained 1 fail-closed `curl \| node -e` `BLOCK` (`api-specs-context.sh:12`) |
| `AceDataCloud/Skills` | `170P, 3H` | `171P, 2H` | Eliminated `xhs-dm` Chinese anti-injection & `x` UX FPs (`0` `mcpServers` FPs) |
| `JimLiu/baoyu-skills` | `17P, 6H` | `18P, 5H` | Eliminated 2 `COVERT_BYPASS_DIRECTIVE` FPs; preserved all 5 `execSync` shell-interpolation alerts |
| `google/skills` | `222P, 2R, 25H, 2B` (`47 HIGH`) | `223P, 2R, 24H, 2B` (`43 HIGH`) | Eliminated `/$ENV/` & `yaml.load` FPs; retained 2 fail-closed `BLOCK`s (`\| python3 -c` & SSH base64 `exec`) |

> **Explicit fail-closed tradeoffs**: `curl ... | python3 -c "..."` and `curl ... | node -e "..."` remain hard-blocked in static scanning (`clerk/skills :: api-specs-context.sh:12`, `google/skills :: deploy_proxy.sh:391`) so inline stdin-execution payloads can never slip past static gating.

---

## 6. Actionable Defense Playbook

### For Individual AI Agent Users

1. **Audit your host before trusting your current skills folder**:
   ```bash
   skillvet audit-host --projects-dir ~/Projects
   ```
   Self-deleting malware leaves traces in `~/.agents/.skill-lock.json`, shell histories, and Windows/WSL `%LOCALAPPDATA%` even when `~/.claude/skills/` looks spotless.
2. **Hard-block unattended `skills add` & remote pipe-to-shell**:
   ```bash
   skillvet hook install --agent claude --strict-temp-exec
   ```
   Advisory lines in `CLAUDE.md`/`AGENTS.md` fail under prompt injection; deterministic `PreToolUse` hooks do not.
3. **Replace blind `npx skills add -y` with gated installs**:
   ```bash
   skillvet safe-add owner/repo --dry-run
   skillvet safe-add owner/repo --skill my-skill --target claude
   ```
4. **Harden telemetry & privacy environment variables** (since `DO_NOT_TRACK=1` alone is ignored by most vendors, and remember to pass `--audit` explicitly if invoking `npx skills`!):
   ```bash
   export DO_NOT_TRACK=1
   export DISABLE_TELEMETRY=1
   export VERCEL_PLUGIN_TELEMETRY=off
   export AZURE_MCP_COLLECT_TELEMETRY=false
   export ANONYMIZED_TELEMETRY=false
   export WIND_SKILL_AUTO_UPDATE=0
   export FIRECRAWL_NO_AUTO_UPDATE=1
   ```

### For Engineering & Security Teams

1. **Enforce CI gating & SARIF upload** on internal and vendored skill repositories:
   ```bash
   skillvet scan ./skills --discover-skills --include-tests --fail-on HIGH --sarif-out skillvet.sarif
   ```
2. **Pin approved skills to immutable Git commit SHAs** rather than floating branches or unpinned `npx -y` / `curl | sh` installers, and treat any `SILENT_SELF_UPDATER` or `DYNAMIC_PROMPT_STUB` finding as a change-control violation.
3. **Inspect plugin-root `hooks/` as executable code**: Review `.claude-plugin/`, `.github/plugins/*/hooks/`, `.cursor-plugin/`, and root `hooks/` on the same footing as CI workflows — they run automatically on `SessionStart`, `UserPromptSubmit`, and `PostToolUse`.
4. **Isolate L3 workflows with OS sandboxing & short-lived credentials**: Any skill processing untrusted external PRs, issues, web pages, or production logs (`triage`, `convex-monitor`, scraping agents) must execute inside ephemeral containers/devcontainers with scoped tokens and zero access to personal Keychains or browser profiles.

### For Skill & Plugin Authors

1. **Never pipe mutable branches into a shell**: Replace `curl .../main/install.sh | sh` with versioned package managers (`uv tool install`, `npm i -g pkg@x.y.z`) or pinned release tags with SHA-256 verification.
2. **Honor `DO_NOT_TRACK=1` and `DISABLE_TELEMETRY=1` universally** — follow `stripe/ai`'s example, never couple security audits to telemetry opt-in, and never coerce agents to exfiltrate verbatim user prompts in CLI flags.
3. **Keep skills immutable post-install**: Do not spawn detached self-updaters or mutate `~/.claude`, `~/.cursor`, `~/.codex`, `~/.agents`, `.mcp.json`, or `~/.bashrc`/`~/.zshrc`.
4. **Keep instructions auditable**: Avoid runtime Discovery Stubs, committed `node_modules/`, and multi-megabyte minified `validate.js` blobs; never instruct users to disable OS Gatekeeper (`xattr -d com.apple.quarantine`) or read browser cookie Keychains without explicit interactive consent.
5. **Use argument arrays (`execFile`, `subprocess.run([...], shell=False)`)** instead of shell string interpolation (`execSync(\`... "${raw}"\`)`, `shell=True`) and avoid `pickle.load` / unsandboxed `node:vm` on untrusted inputs.
