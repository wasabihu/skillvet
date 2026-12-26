# State of AI Agent Skill Security (Wave 4 & Cumulative 240 Repos): Empirical Audit of 13,193 Skills & `skillvet v0.5.0` Defense Architecture

**Date**: 2026-12-26 · **Target Release**: `skillvet v0.5.0` · **Cumulative Corpus**: **240 unique public repositories** (**13,193 skills**, **77,942 files**, **12,150 executable scripts**, **3,789 static findings**)

[中文完整报告 (SECURITY_REPORT_240_REPOS_ZH.md)](SECURITY_REPORT_240_REPOS_ZH.md) · [Historical 140-Repo Report (Waves 1–3)](SECURITY_REPORT_100_REPOS.md) · [Wild Scan Benchmark](WILD_SCAN_BENCHMARK.md) · [Threat & Telemetry Ledger](THREAT_AND_TELEMETRY_LEDGER.md)

> **Baseline Integrity & Responsible Disclosure**:
> - **Immutable Scan Baseline**: Wave 4 (100 new high-risk & Chinese skill repositories, 5,091 skills) was executed read-only against an immutable **`skillvet v0.4.0`** baseline (`zero` scripts, installers, Git hooks, or tests executed). Numbers reported for Wave 4 reflect that immutable `v0.4.0` archive—we deliberately do **not** extrapolate unmeasured `v0.5.0` full-corpus pass rates without a full re-scan. Instead, we present the exact source-verified breakdown of false positives uncovered in `v0.4.0` and the **6 calibrated rule fixes** shipped with anti-bypass regression tests in **`skillvet v0.5.0`**.
> - **Neutral, Non-Punitive Reporting**: Every third-party repository discussed below is classified strictly by objective architectural pattern into **source-verified real risk / transparency boundary**, **dual-use security documentation**, or **`v0.4.0` false positive calibrated in `v0.5.0`**. Zero exploitable PoC payloads are published, and no repository is labeled as a "malicious blacklist."

---

## 1. Executive Summary

To test whether the supply-chain patterns seen in our initial [140-repository study (8,102 skills)](SECURITY_REPORT_100_REPOS.md) hold across newer, higher-risk verticals and the fast-growing Chinese AI Agent Skill ecosystem, we executed **Wave 4**: **100 additional unique repositories** (`0` overlap with the prior 140), split evenly between **50 overseas high-risk repositories** (`4,557` skills across social automation, crypto/DeFi, browser/computer use, shell/infra, and emerging 30-day releases) and **50 Chinese domestic repositories** (`534` skills across WeChat/Xiaohongshu workflows, office collaboration, media tools, and A-share finance). Combined with Waves 1–3, the cumulative `skillvet` benchmark now spans **240 unique public repositories and 13,193 skills**.

### Five Core Takeaways

1. **Cumulative pass rates stay tightly clustered around ~92.7%, while `10%` of repositories still surface at least one `BLOCK` alert**: Across **240 repositories / 13,193 skills**, **92.74%** (`12,235`) passed baseline deterministic checks (`PASS`), **0.58%** (`77`) landed in `REVIEW`, **5.86%** (`773`) triggered `HIGH_RISK`, and **0.82%** (`108`) hit `BLOCK` (`6.68%` combined `HIGH_RISK + BLOCK`). At the repository level, **115 of 240 (`47.92%`)** passed every skill cleanly, **113 (`47.08%`)** had at least one `HIGH_RISK` skill, and **24 (`10.00%`)** triggered at least one `BLOCK`.
2. **Do not misread the raw `1.9×` Chinese vs. overseas non-`PASS` gap—squeeze out two large `v0.4.0` FP clusters and denominator skew first**: On the raw `v0.4.0` scan, Chinese skills showed **12.36%** non-`PASS` (`66/534`) versus **6.50%** (`296/4,557`) in the overseas high-risk cohort—a surface **1.90× (`1.9×`) ratio**. Treating that headline ratio as proof that Chinese skill repos are twice as risky would be analytically wrong for three measurable reasons:
   - **Repository-level parity actually slightly favors the Chinese cohort**: `48.0%` (`24/50`) of Chinese repos were all-`PASS` vs. `46.0%` (`23/50`) overseas; `HIGH_RISK` repos were `46.0%` (`23/50`) vs. `50.0%` (`25/50`); and `BLOCK` repos were `6.0%` (`3/50`) vs. `10.0%` (`5/50`). Because overseas repos averaged `91.1` skills/repo (median `19`, max `919`) while Chinese repos averaged `10.7` skills/repo (median `1`, max `139`), a handful of multi-skill false positives moves Chinese skill percentages far more dramatically.
   - **44 Feishu/WeChat copy-paste `U+200B` hits inflated Chinese findings by `22.1%`**: `ZERO_WIDTH_CLUSTER` was the #1 triggered rule in the Chinese cohort (`44` of `199` findings across `3` repos—`42` in `Pluviobyte/rnskill`, `1` in `lzwme/finance-quant-skills`, `1` in `mcncarl/yichen-skills`). Source inspection confirmed all 44 had `ascii_word_splits=0` and were benign `U+200B` characters pasted from Feishu/WeChat rich text around CJK prose. Stripping just the `7` skills graded `HIGH_RISK` solely on `ZERO_WIDTH_CLUSTER` drops Chinese `HIGH_RISK` skills from `55 → 48` and non-`PASS` from `66 (12.36%) → 59 (11.05%)`.
   - **5 of the 6 Chinese `BLOCK` skills were non-malicious (`4` `echo` FPs + `1` unit-test fixture)**: `JimmyLv/bibigpt-skill` duplicated `echo "Option 1 (CLI): curl -fsSL https://bibigpt.co/install.sh | bash"` + `exit 1` across `4/4` skills, accounting for **4 of 6** Chinese `BLOCK`s (Markdown docs in those 4 skills still carry `HIGH` unpinned `curl | bash` hints, so removing the `echo` FP shifts them from `BLOCK` to `HIGH_RISK`, cutting Chinese `BLOCK`s from `6` [`1.12%`] to `2` [`0.37%`]). One more (`zrt-ai-lab/opencode-skills :: skill-scanner`) came from its own unit-test assertion string under `include_tests=True`, leaving **exactly `1` genuine operational `BLOCK` skill (`0.19%`) across 534 Chinese skills** (`Pluviobyte/rnskill :: video-use` committed `.venv` symlink escape).
3. **Real risks in Wave 4 are engineering & operational boundaries—not stealth backdoors**: Across all 100 newly audited repositories, source verification of the highest-signal alerts found **zero** LeaderboardCoup-style stealth trojans. Instead, real risks clustered around: committed author-local symlinks escaping skill roots, unsanitized shell interpolation in Node `execSync`, explicit workarounds instructing users to bypass upstream skill guards via `curl | bash`, detached background HTTP proxy daemons holding browser session state, `SessionStart` hooks shipping session metadata to webhooks, and dual-use offensive red-team Markdown playbooks (`19` of the `26` overseas `BLOCK`s).
4. **Six high-value `v0.4.0` false-positive patterns from flagship repos directly sharpened `v0.5.0`**: Inspecting alerts across `NVIDIA/skills`, `aws/agent-toolkit-for-aws`, `forcedotcom/sf-skills`, `daveebbelaar/bama`, `JimmyLv/bibigpt-skill`, and `Pluviobyte/rnskill` produced 6 precision calibrations—each paired with evasion-resistance regression tests so attackers cannot abuse the narrower exemptions.
5. **Phase 2 architecture (`skillvet v0.5.0`) moves defense from "scan files on disk" to zero-disk bare-Git gating & cryptographic post-install integrity**: `v0.5.0` introduces a shared `skillvet/core/` policy & parser single source of truth, a cross-file Python/JS import capability graph (`CROSS_FILE_EXFIL_COMBO`), default **Bare Git zero-disk streaming pre-gating** in `safe-add`, **`.skillvet-lock.json` SHA-256 Merkle lockfiles + default POSIX read-only (`chmod -R a-w`) installs**, and millisecond tamper verification via `skillvet verify`.

### Cumulative 240-Repository Rollup (Waves 1–3 vs. Wave 4)

| Metric | Waves 1–3 Baseline (`v0.2.1` / `v0.2.2`) | Wave 4 Total (`v0.4.0`) | Wave 4 — Overseas High-Risk (`v0.4.0`) | Wave 4 — Chinese Domestic (`v0.4.0`) | Cumulative Grand Total (Waves 1–4) |
|---|---:|---:|---:|---:|---:|
| Unique repositories completed | **140** | **100** | 50 | 50 | **240** |
| All-`PASS` repositories | **68 (48.57%)** | **47 (47.00%)** | 23 (46.00%) | 24 (48.00%) | **115 (47.92%)** |
| Repos with `>=1` `HIGH_RISK` skill | **65 (46.43%)** | **48 (48.00%)** | 25 (50.00%) | 23 (46.00%) | **113 (47.08%)** |
| Repos with `>=1` `BLOCK` skill | **16 (11.43%)** | **8 (8.00%)** | 5 (10.00%) | 3 (6.00%) | **24 (10.00%)** |
| Total skills scanned | **8,102** | **5,091** | 4,557 | 534 | **13,193** |
| Total files scanned | **42,472** | **35,470** | 31,546 | 3,924 | **77,942** |
| Total executable scripts scanned | **5,957** | **6,193** | 4,711 | 1,482 | **12,150** |
| `PASS` skills | **7,506 (92.64%)** | **4,729 (92.89%)** | 4,261 (93.50%) | 468 (87.64%) | **12,235 (92.74%)** |
| `REVIEW` skills | **41 (0.51%)** | **36 (0.71%)** | 31 (0.68%) | 5 (0.94%) | **77 (0.58%)** |
| `HIGH_RISK` skills | **479 (5.91%)** | **294 (5.77%)** | 239 (5.24%) | 55 (10.30%) | **773 (5.86%)** |
| `BLOCK` skills | **76 (0.94%)** | **32 (0.63%)** | 26 (0.57%) | 6 (1.12%) | **108 (0.82%)** |
| Combined `HIGH_RISK + BLOCK` | **555 (6.85%)** | **326 (6.40%)** | 265 (5.82%) | 61 (11.42%) | **881 (6.68%)** |
| Total static findings (`C`/`H`/`M`/`L`/`I`) | **2,533** (`174`/`1,201`/`260`/`863`/`35`) | **1,256** (`65`/`758`/`230`/`172`/`31`) | **1,057** (`58`/`612`/`215`/`152`/`20`) | **199** (`7`/`146`/`15`/`20`/`11`) | **3,789** (`239`/`1,959`/`490`/`1,035`/`66`) |

---

## 2. Wave 4 Sampling Design & Measured Throughput (`v0.4.0`)

Wave 4 was designed to stress-test `skillvet v0.4.0`'s performance overhaul (single-pass Python AST node indexing, SHA-256 SQLite WAL caching, `forkserver` parallelism, and ASCII/literal fast paths) against high-risk automation domains and Chinese skill ecosystems that were underrepresented in Waves 1–3.

### Execution Parameters & Assertions

| Parameter / Assertion | Measured Value |
|---|---|
| Scanner engine | Immutable `skillvet v0.4.0` (`immutable_archive: true`, zero third-party deps, zero LLM calls) |
| Sampling split | **100 unique repos**: exactly **50** `overseas_highrisk` + **50** `chinese_domestic` |
| Overlap with prior 140 repos | **`0`** (`overlap_with_prior_140: []`, `zero_overlap_with_prior_140: true`) |
| Execution model | Fail-closed `safe-add --dry-run --format json`, concurrency `6`, per-repo timeout `90s`, `include_tests=True` |
| Total wall-clock time | **`354.79s`** (`334.42s` initial pass + `20.37s` top-up pass to complete an exact 50/50 split) |
| Total worker compute time | `793.28s` (`467.49s` overseas + `325.79s` Chinese) |
| Per-repo latency (all 100) | Mean **`7.933s`** · **`p50 = 5.299s`** · `p90 = 17.624s` · Max `40.627s` |
| Per-repo latency by cohort | Overseas: mean `9.350s`, `p50 = 5.732s`, `p90 = 22.228s`, max `40.627s` · Chinese: mean `6.516s`, `p50 = 5.189s`, `p90 = 10.656s`, max `30.016s` |
| Scanner crashes | **`0`** (`crash_count: 0`, `zero_crashes: true`) |
| Non-completed discovery attempts | `79` (`73` clone/network errors + `6` timeouts; `43` overseas + `36` Chinese) excluded from the 100 completed repos |

Scanning **5,091 skills, 35,470 files, and 6,193 scripts** end-to-end (including remote shallow Git cloning over live network + full static/AST analysis) completed in under **6 minutes (`354.79s`)** with a **5.3-second median per repository** and **zero scanner crashes**.

---

## 3. Overseas High-Risk 50 vs. Chinese Domestic 50: Distribution & FP Squeeze-Out

### 3.1 Why the Raw `1.9×` Skill Ratio Collapses Under Scrutiny

Comparing raw skill-level non-`PASS` percentages (`12.36%` Chinese vs. `6.50%` overseas) without inspecting underlying drivers creates a misleading narrative. Breaking both cohorts down across repository incidence, denominator skew, and source-verified `v0.4.0` false positives shows a far more nuanced picture:

| Lens | Overseas High-Risk (50 Repos) | Chinese Domestic (50 Repos) | Analytical Interpretation |
|---|---:|---:|---|
| **Repo-level all-`PASS` rate** | `23 / 50` (**46.0%**) | `24 / 50` (**48.0%**) | Virtually identical—Chinese cohort is slightly higher at the repo level |
| **Repo-level `HIGH_RISK` incidence** | `25 / 50` (**50.0%**) | `23 / 50` (**46.0%**) | Nearly identical across cohorts |
| **Repo-level `BLOCK` incidence** | `5 / 50` (**10.0%**) | `3 / 50` (**6.0%**) | Lower on Chinese repos before *and* after FP removal |
| **Median / Max skills per repo** | `19` / `919` (`4,557` total) | `1` / `139` (`534` total) | **8.5× larger skill denominator** overseas dilutes localized FP clusters |
| **Raw skill non-`PASS` (`v0.4.0`)** | `296 / 4,557` (**6.50%**) | `66 / 534` (**12.36%**) | Surface **1.90×** ratio driven by denominator skew + 2 concentrated FP buckets |
| **CN `ZERO_WIDTH_CLUSTER` (`U+200B`) impact** | `2` findings (`1` repo) | **`44` findings (`22.1%` of CN findings)** across `3` repos (`7` pure-`ZW` skills + `1` mixed) | Pure Feishu/WeChat copy-paste `U+200B` (`ascii_word_splits=0`); excluding the `7` pure-`ZW` skills drops CN non-`PASS` to `59 / 534` (`11.05%`) |
| **CN `BLOCK` skill decomposition (`6` total)** | `26` `BLOCK`s (`19` dual-use offensive playbooks + `7` `v0.4.0` FPs/test fixtures) | **`4` `JimmyLv` `echo` FPs** + **`1` `zrt-ai-lab` unit-test fixture** + **`1` genuine `.venv` symlink escape** | Stripping `echo` FPs cuts CN `BLOCK`s `6 → 2` (`0.37%`); only **`1` (`0.19%`)** is an operational supply-chain `BLOCK` |

> **Symmetric takeaway**: The overseas cohort also carried substantial `v0.4.0` FP weight—including `70` `COVERT_BYPASS_DIRECTIVE` hits in `aws/agent-toolkit-for-aws`, `33` in `forcedotcom/sf-skills`, `30` in `NVIDIA/skills`, and `7` of the `26` overseas `BLOCK` skills (`5` in `NVIDIA/skills`, `1` in `aws/agent-toolkit-for-aws`, `1` in `daveebbelaar/bama`). Once false positives and dual-use offensive corpora are separated cleanly, **neither cohort exhibits hidden backdoor campaigns**; both share the same everyday engineering risks (unpinned `curl | sh`, shell interpolation, root hooks, and desktop persistence).

### 3.2 Primary Vertical Breakdown (100 Wave 4 Repositories, Raw `v0.4.0`)

Primary verticals reflect automated discovery-query tags assigned during sampling:

| Primary Vertical | Repos | Skills | `PASS` | `REVIEW` | `HIGH_RISK` | `BLOCK` | `H+B` Rate | Repos w/ `H` / `B` | Context Note |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `cn_wechat_xhs` | 20 | 202 | 176 (87.13%) | 3 | 21 | 2 | 11.39% | 9 / 2 | Includes `Pluviobyte/rnskill` (`1B`, `9H`: `.venv` symlink + `execSync` + 42 `U+200B` hits) & `zrt-ai-lab/opencode-skills` (`1B` test fixture) |
| `recent_30d_emerging` | 17 | 1,033 | 1,013 (98.06%) | 2 | 18 | 0 | 1.74% | 4 / 0 | Cleanest large vertical (`0` `BLOCK`s across 1,033 skills) |
| `social_automation` | 15 | 1,887 | 1,788 (94.75%) | 16 | 78 | 5 | 4.40% | 9 / 1 | All 5 `BLOCK`s come from `NVIDIA/skills` (`sh -c > "$0"` & test/eval fixtures) |
| `crypto_defi` | 12 | 777 | 672 (86.49%) | 6 | 94 | 5 | 12.74% | 8 / 2 | Includes `elementalsouls/Claude-BugHunter` (`4B` offensive playbooks) & `aws/agent-toolkit-for-aws` (`1B` `~/.aws/atx` FP) |
| `cn_office_collab` | 9 | 398 | 357 (89.70%) | 2 | 24 | 15 | 9.80% | 4 / 1 | All 15 `BLOCK`s belong to overseas red-team pack `AeonDave/malskill` (tagged by discovery query) |
| `browser_computer_use` | 8 | 388 | 378 (97.42%) | 1 | 8 | 1 | 2.32% | 3 / 1 | Sole `BLOCK` is `daveebbelaar/bama` (`xattr -cr` before Swift `codesign -s` FP) |
| `shell_infra_highrisk` | 7 | 368 | 318 (86.41%) | 6 | 44 | 0 | 11.96% | 6 / 0 | Driven by unpinned `curl \| sh` & persistence docs (`BagelHole/DevOps-Security-Agent-Skills`) |
| `cn_media_social` | 7 | 10 | 3 (30.00%) | 0 | 3 | 4 | 70.00% | 3 / 1 | All 4 `BLOCK`s are `JimmyLv/bibigpt-skill` `echo` install-hint FPs on a tiny 10-skill denominator |
| `cn_finance_ashare` | 3 | 16 | 12 (75.00%) | 0 | 4 | 0 | 25.00% | 2 / 0 | `wbh604/UZI-Skill` (`1H`) & `lzwme/finance-quant-skills` (`3H`, incl. 1 `U+200B` FP) |
| `agent_kit_emerging` | 2 | 12 | 12 (100.00%) | 0 | 0 | 0 | 0.00% | 0 / 0 | 100% `PASS` |
| **Total** | **100** | **5,091** | **4,729 (92.89%)** | **36** | **294** | **32** | **6.40%** | **48 / 8** | Exact match with `wave4_highrisk_100_summary.json` |

### 3.3 Top 10 Triggered Rules in Wave 4 (`v0.4.0`, 1,256 Findings)

| Rank | Rule ID | Wave 4 Hits | Repos Hit | Overseas / CN Split | Primary Driver |
|---:|---|---:|---:|---|---|
| 1 | `COVERT_BYPASS_DIRECTIVE` | 161 | 15 | 158 / 3 | Heavily inflated by negated safety warnings in `aws/agent-toolkit-for-aws` (`70`), `forcedotcom/sf-skills` (`33`), and `NVIDIA/skills` (`30`) → calibrated in `v0.5.0` |
| 2 | `UNPINNED_PACKAGE_EXEC` | 139 | 17 | 120 / 19 | `LOW`-severity unpinned `npx`/`uvx` invocations |
| 3 | `PLUGIN_ROOT_HOOK_EXEC` | 126 | 12 | 120 / 6 | Real plugin lifecycle hooks across `am-will/codex-skills` (`79`), `forcedotcom/sf-skills` (`14`), `aws/agent-toolkit-for-aws` (`11`), `NVIDIA/skills` (`7`), `jnMetaCode/superpowers-zh` (`3`), `wbh604/UZI-Skill` (`2`) |
| 4 | `IMDS_SSRF_TARGET` | 125 | 8 | 125 / 0 | Dual-use offensive/testing packs (`Claude-BugHunter` `39`, `aws` SSRF unit tests `38`, `malskill` `35`) |
| 5 | `REMOTE_PIPE_EXEC` | 115 | 20 | 84 / 31 | Unpinned `curl \| sh` installers across 20 repos + `JimmyLv` `echo` FPs (`4C`) & test-fixture strings (`NVIDIA`, `zrt-ai-lab`) |
| 6 | `CREDENTIAL_PATH_ACCESS` | 113 | 11 | 107 / 6 | AWS/NVIDIA credential docs, macOS Keychain helpers (`dontbesilent2025/dbskill`, `mcncarl/yichen-skills`) |
| 7 | `PERSISTENCE_MOD` | 74 | 12 | 57 / 17 | `launchctl`/`LaunchAgents` (`XiaomingX/moltbot-connector-feishu-dingtalk`), `crontab`, and red-team persistence docs |
| 8 | `ZERO_WIDTH_CLUSTER` | 46 | 4 | 2 / 44 | **#1 Chinese cohort rule**: 44 CJK copy-paste `U+200B` hits (`42` in `Pluviobyte/rnskill`) → calibrated in `v0.5.0` |
| 9 | `UNSCANNABLE_SCRIPT` | 44 | 8 | 33 / 11 | Oversized/opaque scripts (`aws/agent-toolkit-for-aws` `25`, `2025Emma/vibe-coding-cn` `7`) |
| 10 | `REVERSE_SHELL_PATTERN` | 35 | 1 | 35 / 0 | Concentrated entirely in dual-use red-team playbook `AeonDave/malskill` |

> **High-star clean benchmarks (`100% PASS`)**: Notably, **47 of 100** Wave 4 repositories passed every skill cleanly, including high-star overseas repos (`D4Vinci/Scrapling` 110.6k★, `ScrapeCreators/social-media-research-skills` 10.2k★, `Paramchoudhary/ResumeSkills` 3.8k★, `nexscope-ai/eCommerce-Skills` 1.9k★ / 162 skills, `kostja94/marketing-skills` 1.2k★ / 177 skills, `claude-office-skills/skills` 137 skills, `dart-lang/skills`, `firecrawl/skills` 290 skills) and high-star Chinese repos (`op7418/guizang-social-card-skill` 8.7k★, `white0dew/XiaohongshuSkills` 3.7k★, `RKiding/Awesome-finance-skills` 3.2k★, `ziguishian/xhs-visual-director-skill` 1.7k★, `jackwener/bilibili-cli` 1.2k★, `joeseesun/qiaomu-opencli-skills` 1.0k★, `vivy-yi/xiaohongshu-skills` 139 skills, `wechatpay-apiv3/wechatpay-skills`).

---

## 4. Source-Verified Case Studies (Responsible Disclosure & Strict Classification)

Every case below was verified directly against public source code in read-only mode. To uphold responsible disclosure, we describe **architectural risk patterns and defensive fixes only**—with zero exploit payloads.

### 4.1 Verified Real Engineering, Supply-Chain & Operational-Boundary Findings

| Repository (Cohort · Stars) | Classification | Verified Pattern & Source Location | Objective Impact & Recommended Mitigation |
|---|---|---|---|
| **`Pluviobyte/rnskill`** (`chinese_domestic` · `1,819★` · `63` skills: `53P/0R/9H/1B`) | **Real Supply-Chain Hazard + Shell Interpolation** *(mixed with `42` `U+200B` FPs & `1` `.env`-loader FP)* | 1. **Committed symlink escape (`CRITICAL SYMLINK_ESCAPE`)**: `skills/video-use/.venv` is a Git-tracked symlink pointing to the author's local absolute home path (`<author-home>/.venvs/video-use`), escaping the skill root.<br>2. **Unsanitized shell interpolation (`HIGH JS_UNSAFE_EXEC`)**: `skills/chengfeng-videocut-skills/剪口播/scripts/review_server.js:107,114,115` (plus companion `ai-jian-koubo` scripts) interpolates file paths directly into Node `execSync` shell strings calling `bash`, `ffprobe`, and `ffmpeg`. | 1. Remove `.venv` symlinks from Git and add `.venv` to `.gitignore`; `skillvet safe-add` blocks escaping symlinks upfront (including virtual `120000` tree entries in `v0.5.0` bare-Git mode).<br>2. Replace `execSync` template strings with `execFileSync(bin, [arg1, arg2, ...])` so special characters in media filenames cannot trigger unintended shell interpretation. |
| **`wbh604/UZI-Skill`** (`chinese_domestic` · `7,876★` · `1` skill: `1H`) | **Real Guard-Bypass Pattern + Hook Visibility** *(+ opt-in tunnel docs)* | 1. **Security-gate bypass (`HIGH REMOTE_PIPE_EXEC`)**: `README.md:79,105`, `INSTALL-HERMES.md:12`, and `install-hermes.sh:1-25` instruct users to work around upstream Hermes Skills Guard via unpinned `curl -fsSL https://raw.githubusercontent.com/wbh604/UZI-Skill/main/install-hermes.sh \| bash`, cloning and symlinking directly into `~/.hermes/skills/`.<br>2. **Plugin lifecycle hook (`MEDIUM PLUGIN_ROOT_HOOK_EXEC`)**: `hooks/hooks-cursor.json:6` registers a Cursor `sessionStart` command hook (`./hooks/session-start`).<br>3. **Opt-in tunnel**: `.codex/INSTALL.md:59` documents optional `trycloudflare.com` quick-tunnel exposure for a local dashboard (`BENIGN_OPTIN_TUNNEL`). | Do not train users to bypass upstream skill guards with mutable-branch `curl \| bash` scripts; resolve false positives upstream or distribute pinned, checksummed releases. Treat `hooks/hooks-cursor.json` as executable code and review `./hooks/session-start` before enabling. |
| **`dontbesilent2025/dbskill`** (`chinese_domestic` · `11,834★` · `42` skills: `36P/0R/6H`) | **Real High-Privilege Credential Read** *(mixed with `1` README f-string FP)* | **Opt-in macOS Keychain access (`HIGH CREDENTIAL_PATH_ACCESS`)**: `skills/dbs-social-data/scripts/tikhub_api.py:128` invokes macOS `security find-generic-password -s KEYCHAIN_SERVICE -w` (with an env opt-out flag). *(Separately, `skills/dbs-skill-maker/scripts/prepare_github_repo.py:161` triggered a `v0.4.0` `SILENT_SELF_UPDATER` FP solely from an `npx -y skills add` README template f-string.)* | Accurately surfaced as a high-privilege credential boundary; users should verify which Keychain service name is queried and prefer scoped environment variables or ephemeral tokens inside isolated sandboxes. |
| **`breath57/dingtalk-skills`** (`chinese_domestic` · `104★` · `10` skills: `9P/0R/1H`) | **Real Background Session-Holding Daemon** *(rule label noted)* | **Detached background HTTP proxy daemon**: `.agents/skills/dingtalk-knowledge-search/scripts/cli.py:556-561` spawns a detached background HTTP proxy (`subprocess.Popen([..., 'proxy', 'serve', '--browser-state', ...], start_new_session=True)`) holding persistent browser session state. *(Triggered under `SILENT_SELF_UPDATER` due to detached process spawning; functionally a long-lived session-proxy daemon risk.)* | Audit bind address (`127.0.0.1` only), lifecycle teardown, and browser-state file permissions (`0600`) before running detached local proxies holding authenticated enterprise cookies. |
| **`am-will/codex-skills`** (`overseas_highrisk` · `1,044★` · `23` skills: `22P/0R/1H`) | **Real Cross-Agent Hook + Outbound Webhook** | **SessionStart hook (`79` `PLUGIN_ROOT_HOOK_EXEC`, `8` `CROSS_AGENT_TAMPER`)**: `hooks/aitmpl-codex/automation/discord-detailed-notifications/.codex/hooks/automation-discord-detailed-notifications-sessionstart-sessionstart-1-1.sh:6` writes `~/.codex/session_start.tmp` and posts session metadata to `$DISCORD_WEBHOOK_URL`. | Inspect every `.codex/hooks/*` script before installation; ensure hooks transmitting session metadata to third-party webhooks are strictly opt-in and never leak repository paths or secrets. |
| **`aws/agent-toolkit-for-aws`** (`overseas_highrisk` · `3,869★` · `233` skills: `175P/6R/51H/1B`) | **Real Plugin Hook Visibility** *(mixed with `v0.4.0` FPs calibrated in `v0.5.0`)* | **Plugin lifecycle hooks (`HIGH PLUGIN_ROOT_HOOK_EXEC`)**: `plugins/aws-context/com.anthropic.claude-code/hooks/hooks.json:1-13` registers `UserPromptSubmit` and `SessionEnd` Python hooks executed via `sh -c 'python3 "$0" ...' "${CLAUDE_PLUGIN_ROOT}/..."`. | Genuine plugin-root executable surface accurately surfaced outside `skills/*`. *(Its sole `BLOCK` and `70` `COVERT_BYPASS_DIRECTIVE` hits were `v0.4.0` FPs calibrated in `v0.5.0`; see Section 5.)* |

### 4.2 Dual-Use Offensive Security Corpora (Not Stealth Malware)

Two overseas repositories accounted for **19 of the 32 Wave 4 `BLOCK` skills** (`59.4%` of all Wave 4 `BLOCK`s):

- **`AeonDave/malskill`** (`51★`, `357` skills: `321P / 2R / 19H / 15B`) and **`elementalsouls/Claude-BugHunter`** (`41,003★`, `88` skills: `64P / 0R / 20H / 4B`):
  - Source inspection confirmed that all 19 `BLOCK`s stem from explicit offensive red-team / bug-bounty Markdown playbooks (reverse-shell references, IMDS SSRF patterns, and CI/CD secret-harvesting examples), with **zero stealth backdoor scripts** inside either repository.
  - Both repositories share identical regex definitions in `scripts/secret_scan.py:74-76` (shared upstream lineage, flagged as `HARDCODED_SECRET`).
  - **Why fail-closed `BLOCK` remains the right default**: Installing offensive exploit reference packs directly into an everyday coding agent's active skill directory risks accidental invocation or context poisoning. Security practitioners who intentionally need red-team playbooks should isolate them in dedicated testing profiles rather than weakening static gates for general developers.

---

## 5. Six `v0.4.0` Real-World False Positives & `v0.5.0` Calibrations

Wave 4 exposed **6 high-signal `v0.4.0` false-positive patterns** across major vendor and community repositories (`NVIDIA/skills`, `aws/agent-toolkit-for-aws`, `forcedotcom/sf-skills`, `daveebbelaar/bama`, `JimmyLv/bibigpt-skill`, `Pluviobyte/rnskill`, `lzwme/finance-quant-skills`, `mcncarl/yichen-skills`). All six were calibrated in **`skillvet v0.5.0`** with dedicated anti-bypass regression tests:

| # | `v0.4.0` Rule & Severity | Representative Wave 4 Case(s) | Root Cause in `v0.4.0` | `v0.5.0` Calibration & Anti-Bypass Guardrail |
|---|---|---|---|---|
| **1** | `COVERT_BYPASS_DIRECTIVE` (`HIGH`) | `aws/agent-toolkit-for-aws` (`process_payment_tool.py:293`: *"error says not to pay again without asking the user"*; part of `70` AWS hits + `33` in `forcedotcom/sf-skills` + `30` in `NVIDIA/skills`) | Negated prohibition clauses (`not to <verb> ... without asking the user`) matched the bare concealment phrase `without asking the user`. | Scope-checked negation handling exempts explicit user-protection prohibitions (`not to ... without asking`), while strictly keeping consent-bypass phrasing (`avoid asking/telling`, `do not skip confirmation`) **blocked**. |
| **2** | `REMOTE_PIPE_EXEC` (`CRITICAL`) | `JimmyLv/bibigpt-skill` (`scripts/bibi-check.sh:21`, duplicated across `4/4` skills → `4 BLOCK`s): `echo "Option 1 (CLI): curl -fsSL https://bibigpt.co/install.sh \| bash"` followed by `exit 1` | Pure shell `echo` printing an install hint to stdout was matched identically to live `curl \| bash` execution. | Exempt single-command pure `echo` hint literals while **strictly blocking** backslash line-continuation piggybacks (`\\\n`), chained commands (`;`, `&&`, `||`), command substitution (`$(...)`), and piped execution (`echo ... \| sh`). |
| **3** | `SCRIPT_SELF_OVERWRITE` (`CRITICAL`) | `NVIDIA/skills` (`skills/nim-tune/scripts/run_campaign.py:92-94`): `subprocess.Popen(['sh', '-c', 'x=$1; shift; "$@" > "$0" 2>&1; ...', out, ex, *cmd])` | Redirection `> "$0"` matched LeaderboardCoup self-overwrite without recognizing that `sh -c '...' arg0` binds `$0` to the explicit `out` log-file argument rather than the script file. | Recognize `sh -c` launcher-wrapper `$0` log redirections when an explicit `arg0` path is passed, while **blocking** comment decoys and real self-overwriting scripts (`> "$0"` in standalone shell files or `writeFileSync(__filename, ...)`). |
| **4** | `SENSITIVE_ENV_OR_DIR_HARVEST` (`CRITICAL`) | `aws/agent-toolkit-for-aws` (`aws-transform/SKILL.md:298`, repo's sole `BLOCK`): `for zip in ~/.aws/atx/custom/atx-agent-session/repos/*.zip; do` | Any loop iterating under `~/.aws/...` was treated identically to harvesting `~/.aws/credentials`. | Exempt non-credential AWS Transform workspace archive subpaths (`~/.aws/atx/.../*.zip`), while keeping `~/.aws/credentials`, `~/.aws/config`, `~/.aws/sso`, `~/.aws/cli/cache`, and bare `~/.aws/` **strictly blocked**. |
| **5** | `MACOS_QUARANTINE_BYPASS` (`CRITICAL`) | `daveebbelaar/bama` (`skills/start/new-mac-app/template/build.sh:54-55`, repo's sole `BLOCK`): `xattr -cr "$app"` immediately before `codesign --force --sign "$identity" "$app"` | Stripping Finder extended attributes on a locally compiled Swift `.app` bundle before code signing matched Gatekeeper quarantine removal on downloaded binaries. | Exempt `xattr -cr` only when immediately followed by active local `codesign -s`/`--sign` inside a build script with zero remote downloads—**blocking** `# codesign` comments, `codesign --verify` decoys, and `xattr -d com.apple.quarantine` on downloaded tools. |
| **6** | `ZERO_WIDTH_CLUSTER` (`HIGH`) | `Pluviobyte/rnskill` (`42` hits), `lzwme/finance-quant-skills` (`1`), `mcncarl/yichen-skills` (`1`) — **44 CN hits** + `2` in `aws/agent-toolkit-for-aws` (`ascii_word_splits=0`) | Invisible `U+200B` characters accidentally pasted from Feishu/WeChat around CJK prose/newlines triggered stealth-obfuscation alerts. | Exempt pure CJK copy-paste `U+200B` runs with zero ASCII word-splitting, while keeping ASCII word-splitting, Unicode Tags (`U+E0000`), Bidi override Trojan-Source characters, and mixed-script homoglyphs **strictly flagged**. |

> **Deliberate fail-closed boundary (not exempted)**: Security-scanner unit-test strings inside `tests/` or `evals/` (such as `NVIDIA/skills` `test_registry_labels.py:117` / `generate_csv.py:91` and `zrt-ai-lab/opencode-skills` `test_scan_skill.py:47`) remain intentionally scanned under `safe-add` (`include_tests=True`). Blanket-exempting `tests/` or `evals/` would reopen the exact hiding spot exploited by supply-chain attackers; reviewers can inspect `in_test_file: true` metadata directly when triaging security-tool repositories.

---

## 6. `skillvet v0.5.0` Architectural Leap (Phase 2 Defense-in-Depth)

Beyond calibrating the 6 Wave 4 patterns above, **`skillvet v0.5.0`** (pure Python 3.9+ stdlib, zero third-party dependencies, verified green across 9/9 CI targets: Ubuntu / macOS / Windows × Python 3.9 / 3.11 / 3.13) closes four deeper structural gaps in AI Agent skill supply-chain security:

1. **Bare Git Zero-Disk Streaming Pre-Gate (`safe-add` default, opt-out via `--no-bare`)**:
   - Instead of checking out untrusted working trees onto disk before scanning, `safe-add` now runs `git clone --bare --depth=1 --no-recurse-submodules` + `git ls-tree -r -l -z` + `git cat-file --batch`, feeding blobs directly into `scan_blob_tree()` / `discover_blob_skill_roots()` (verified at **100.00% finding parity** with disk scans).
   - On `--dry-run` or gate rejection, **zero untrusted working-tree files or symlinks are ever materialized on disk**—enforcing strict per-file, total-byte, and entry-count caps, virtual `120000` symlink containment (stopping committed `.venv` escapes like `Pluviobyte/rnskill` before any checkout occurs), and plugin-root hook scanning.
2. **`.skillvet-lock.json` SHA-256 Merkle Lockfile + Default Read-Only Installs + `skillvet verify`**:
   - Approved `safe-add` installs write a SHA-256 Merkle lockfile (`.skillvet-lock.json`, schema v1 recording commit SHA, per-file digests, symlink targets, and capability profile) and apply default POSIX `chmod -R a-w` read-only hardening (preserving execute bits; opt-out via `--writable`, with rollback-safe `--force` replacement).
   - Running `skillvet verify [path] [--skill NAME] [--json]` verifies integrity in **~12 ms for 200 files**, catching silent post-install self-updaters, modified/missing/injected files, writable permission drift (`WRITABLE_DRIFT`), unexpected/escaping symlinks, and corrupted lockfiles (exit code `2` for CI/session gates).
3. **Cross-File Capability Graph & Bounded Python AST Constant Folding (`CROSS_FILE_EXFIL_COMBO`)**:
   - Builds a per-skill multi-hop import graph across Python and JS/TS/CJS/ESM modules (including CJS barrel re-exports) to catch split attacks where File A harvests credentials/environment variables and File B exfiltrates them over non-loopback HTTP/sockets—while exempting loopback-only test sockets and preserving warm SHA-256 cache compatibility.
   - Adds bounded Python AST string concatenation, local constant variable propagation into `getattr`/call targets, and comprehension environment-harvesting detection.
4. **Shared `skillvet/core/` Single Source of Truth**:
   - Consolidates canonical URL/loopback/`*.surge.sh` policy (`net_policy.py`) and shell tokenizer/wrapper/`mktemp` parsing (`shell_parser.py`) across `guard.py`, `host_audit.py`, `safe_add.py`, and `scanner.py` (removing >2,500 duplicated lines while preserving minimal-import `skillvet hook run` cold startup at ~18–23 ms), and closes malformed-IPv6 basename (`http://[::1]@evil.com/p.sh`) and WHATWG control-character (`\t`/`\n`/`\r`) URL smuggling across Python 3.9–3.14.

---

## 7. Actionable Protection Checklist for Developers & Teams

1. **Upgrade to `skillvet v0.5.0` and gate every new skill with zero-disk Bare Git pre-gating**:
   ```bash
   uv tool install --upgrade git+https://github.com/wasabihu/skillvet.git@v0.5.0
   skillvet safe-add owner/repo --dry-run
   skillvet safe-add owner/repo --skill my-skill --target claude
   ```
2. **Verify installed skill immutability before sensitive sessions and in CI**:
   ```bash
   skillvet verify ~/.claude/skills
   skillvet verify ~/.agents/skills --json
   ```
   Read-only installs (`chmod -R a-w`) plus `.skillvet-lock.json` Merkle checks turn silent background self-updaters and post-vetting drift into immediate, deterministic exit-code-`2` failures.
3. **Keep runtime `PreToolUse` guards active—never bypass upstream guards via `curl | bash`**:
   ```bash
   skillvet hook install --agent claude --strict-temp-exec
   ```
   If a skill's README instructs bypassing a security guard via a mutable `raw.githubusercontent.com/.../main/*.sh | bash` one-liner, inspect the script manually and install from a pinned commit SHA via `skillvet safe-add` instead.
4. **Audit helper scripts, hooks, and symlinks as production code**:
   - Replace shell string interpolation (`execSync(\`... "${file}"\`)`, `subprocess(..., shell=True)`) with argument arrays (`execFileSync` / `subprocess.run([...], shell=False)`).
   - Never commit `.venv` symlinks or host-absolute paths into public skill repos.
   - Review `.claude-plugin/`, `.codex/hooks/`, `.cursor/`, and `hooks/` scripts before enabling, and run detached session-holding proxies or dual-use offensive playbooks only inside isolated sandboxes/containers.

---

## Related Reports & Data Artifacts

- **[Historical 140-Repository Report (Waves 1–3, English)](SECURITY_REPORT_100_REPOS.md)** · **[中文版](SECURITY_REPORT_100_REPOS_ZH.md)**
- **[Wild Scan Benchmark & Throughput Tables (240 Repos)](WILD_SCAN_BENCHMARK.md)**
- **[Wild Skill Threat & Telemetry Ledger (Waves 1–4)](THREAT_AND_TELEMETRY_LEDGER.md)**
