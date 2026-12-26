# AI Agent Skill 生态安全实测报告（Wave 4 与累计 240 仓）：13,193 个技能审计与 `skillvet v0.5.0` 防御架构跃迁

**日期**：2026-12-26 · **对应版本**：`skillvet v0.5.0` · **累计样本规模**：**240 个去重公开仓库**（**13,193 个技能**、**77,942 个文件**、**12,150 个可执行脚本**、**3,789 条静态告警**）

[English Full Report (SECURITY_REPORT_240_REPOS.md)](SECURITY_REPORT_240_REPOS.md) · [历史 140 仓基线报告（Wave 1–3）](SECURITY_REPORT_100_REPOS_ZH.md) · [野生扫描吞吐与基准表](WILD_SCAN_BENCHMARK.md) · [威胁与遥测台账](THREAT_AND_TELEMETRY_LEDGER.md)

> **基线完整性与负责任披露声明**：
> - **不可变扫描基线**：Wave 4 新增的 100 个高危垂类与中文技能仓库（5,091 个技能）全程在不可变 **`skillvet v0.4.0`** 基线下以零执行只读方式完成（未运行任何目标仓库脚本、安装器、Git Hook 或测试用例）。本文呈现的 Wave 4 统计数据严格忠于该不可变 `v0.4.0` 归档，**绝不编造未经全量重扫的 `v0.5.0` 百仓新通过率**；所有误报拆解均基于原始 JSON 确定性核算，对应的 **6 类高价值误报校准**与反绕过回归测试已在 **`skillvet v0.5.0`** 落地。
> - **客观中立与负责任披露红线**：对所有涉及的第三方仓库仅作客观架构模式、风险边界与防护建议说明，**严禁贴出可直接利用的 PoC 攻击载荷**，不情绪化点名羞辱，亦不贴「恶意黑名单」标签；严格区分**源码核实的真实风险/透明性边界**、**双刃剑安全攻防文档**与 **`v0.4.0` 误报（已在 `v0.5.0` 校准）**。

---

## 1. 核心结论与摘要（Executive Summary）

继首期 [140 仓 / 8,102 技能安全审计报告](SECURITY_REPORT_100_REPOS_ZH.md) 之后，为了验证高危自动化场景与快速增长的中文 AI Agent Skill 生态是否呈现不同风险特征，我们在 2026-12-26 完成了 **Wave 4 百仓扩展审计**：精选 **100 个与前 140 仓零重合的全新仓库**，严格按 **50 个海外高危垂类仓**（`4,557` 技能，覆盖社媒自动化、Crypto/DeFi、浏览器/桌面操控、Shell/基础设施及近 30 天新仓）与 **50 个中文技能仓**（`534` 技能，覆盖微信/小红书工作流、飞书/钉钉办公协作、音视频媒体与 A 股金融）对半抽样。合并 Wave 1–3 后，`skillvet` 公开实测语料库已扩大至 **240 个去重仓库、13,193 个技能**。

### 五大核心发现

1. **累计通过率稳定在 `92.74%`，约 `10%` 的仓库至少包含 1 个 `BLOCK` 告警**：全量 **240 仓 / 13,193 技能**中，**92.74%**（`12,235`）通过基线静态检查（`PASS`），**0.58%**（`77`）为 `REVIEW`，**5.86%**（`773`）为 `HIGH_RISK`，**0.82%**（`108`）触发 `BLOCK`（`HIGH_RISK + BLOCK` 合计 **6.68%**，`881` 个技能）。仓库维度上，**115 / 240（`47.92%`）**全量技能 `PASS`，**113 仓（`47.08%`）**含至少 1 个 `HIGH_RISK`，**24 仓（`10.00%`）**含至少 1 个 `BLOCK`。
2. **切勿把中文仓 `12.36%` vs 海外仓 `6.50%`（原始 `1.9×` 差值）当作结论——必须先挤干两类 `v0.4.0` 误报与分母偏差**：在不可变 `v0.4.0` 原始扫描中，中文 50 仓的技能非 `PASS` 率为 **12.36%**（`66 / 534`），海外高危 50 仓为 **6.50%**（`296 / 4,557`），表面相差 **1.90×（1.9 倍）**。但逐条核验原始数据后，可以明确证明**「中文仓风险是海外 2 倍」并不成立**：
   - **仓库维度反而中文略优**：中文仓全量 `PASS` 比例为 **48.0%（`24/50`）**，略高于海外的 **46.0%（`23/50`）**；含 `HIGH_RISK` 仓库占比中文为 **46.0%（`23/50`）** vs 海外 **50.0%（`25/50`）**；含 `BLOCK` 仓库占比中文为 **6.0%（`3/50`）** vs 海外 **10.0%（`5/50`）**。技能级占比失真首先源于**仓库体量悬殊**：海外 50 仓均值 `91.1` 技能/仓（中位数 `19`、最大 `919`），天然稀释单点误报；中文 50 仓多为精简单技能或小包，均值仅 `10.7` 技能/仓（中位数 `1`、最大 `139`），区区 7–11 个误报技能即可剧烈拉高百分比。
   - **44 条飞书/微信复制粘贴 `U+200B` 零宽字符误报占去中文全部告警的 `22.1%`**：`ZERO_WIDTH_CLUSTER` 高居中文队列触发榜首（`44 / 199` 条告警，波及 `3` 仓：`Pluviobyte/rnskill` 42 条、`lzwme/finance-quant-skills` 1 条、`mcncarl/yichen-skills` 1 条）。源码核实确认全部 44 条的 `ascii_word_splits=0`，纯粹是中文 Markdown 从飞书/微信富文本复制残留的零宽空格，而非隐藏提示词注入。仅剔除其中 **7 个完全由 `ZERO_WIDTH_CLUSTER` 单因判为 `HIGH_RISK` 的技能**，中文 `HIGH_RISK` 技能即从 `55` 降至 `48`，非 `PASS` 率从 `12.36%`（`66/534`）降至 `11.05%`（`59/534`）。
   - **中文 6 个 `BLOCK` 技能中，5 个并非真实恶意或运行期阻断（4 例 `echo` 误报 + 1 例测试夹具）**：`JimmyLv/bibigpt-skill` 在全部 `4/4` 技能的 `scripts/bibi-check.sh:21` 中重复写了 `echo "Option 1 (CLI): curl -fsSL https://bibigpt.co/install.sh | bash"` 随后 `exit 1`（仅打印提示未执行），直接贡献了中文队列 **6 个 `BLOCK` 中的 4 个**（由于这 4 个技能的 Markdown 文档仍含无锁 `curl | bash` 指引，消除 `echo` 误报后它们由 `BLOCK` 降为 `HIGH_RISK`，使中文 `BLOCK` 从 **`6` [`1.12%`] 骤降至 `2` [`0.37%`]**）；另有 `1` 个（`zrt-ai-lab/opencode-skills :: skill-scanner`）来自其自身扫描器单元测试的负向断言字符串（`include_tests=True` 刻意扫描测试目录）。挤干水分后，全部 534 个中文技能中**真正的供应链运维类 `BLOCK` 仅 1 例（`0.19%`）**（`Pluviobyte/rnskill :: video-use` 误提交的越界 `.venv` 软链）。
3. **Wave 4 实测零隐蔽木马，真实风险集中在工程卫生与权限边界**：对百仓中最高信号告警做逐行源码核查后，未发现 LeaderboardCoup 式的隐蔽自毁后门；真实隐患高度集中在：误提交指向作者本机绝对路径的越界软链、Node `execSync` 未转义路径拼接、明确引导用户用无锁 `curl | bash` 绕过上游安全守卫、脱离进程常驻持有浏览器登录态的本地 HTTP 代理守护进程、`SessionStart` 钩子向外部 Webhook 推送会话元数据，以及双刃剑攻防红队 Markdown 手册（占海外 `26` 个 `BLOCK` 中的 `19` 个）。
4. **6 类高星大厂与中文仓 `v0.4.0` 误报精准反哺 `v0.5.0` 校准**：来自 `NVIDIA/skills`、`aws/agent-toolkit-for-aws`、`forcedotcom/sf-skills`、`daveebbelaar/bama`、`JimmyLv/bibigpt-skill`、`Pluviobyte/rnskill` 等仓库的 6 类实证误报已在 `v0.5.0` 逐一校准，并全部配套反绕过回归测试，确保不向攻击者开放逃逸口子。
5. **`skillvet v0.5.0` 实现 Phase 2 架构跃迁**：从「先落盘再扫文件」升级为**默认 Bare Git 零落盘流式预检**、**`.skillvet-lock.json` SHA-256 默克尔锁文件 + 默认只读安装（`chmod -R a-w`）**、毫秒级 **`skillvet verify`** 防篡改核验、**Python/JS 跨文件导入能力图（`CROSS_FILE_EXFIL_COMBO`）** 与 **共享 `skillvet/core/` 单一事实源**。

### 累计 240 仓总览表（Wave 1–3 基线 vs. Wave 4 百仓）

| 指标 | Wave 1–3 基线（`v0.2.1` / `v0.2.2`） | Wave 4 合计（`v0.4.0`） | Wave 4 · 海外高危 50 仓（`v0.4.0`） | Wave 4 · 中文 50 仓（`v0.4.0`） | 累计总计（Wave 1–4） |
|---|---:|---:|---:|---:|---:|
| 去重完成仓库数 | **140** | **100** | 50 | 50 | **240** |
| 全量 `PASS` 仓库数 | **68 (48.57%)** | **47 (47.00%)** | 23 (46.00%) | 24 (48.00%) | **115 (47.92%)** |
| 含 `>=1` 个 `HIGH_RISK` 的仓库 | **65 (46.43%)** | **48 (48.00%)** | 25 (50.00%) | 23 (46.00%) | **113 (47.08%)** |
| 含 `>=1` 个 `BLOCK` 的仓库 | **16 (11.43%)** | **8 (8.00%)** | 5 (10.00%) | 3 (6.00%) | **24 (10.00%)** |
| 扫描技能总数 | **8,102** | **5,091** | 4,557 | 534 | **13,193** |
| 扫描文件总数 | **42,472** | **35,470** | 31,546 | 3,924 | **77,942** |
| 扫描脚本总数 | **5,957** | **6,193** | 4,711 | 1,482 | **12,150** |
| `PASS` 技能数 | **7,506 (92.64%)** | **4,729 (92.89%)** | 4,261 (93.50%) | 468 (87.64%) | **12,235 (92.74%)** |
| `REVIEW` 技能数 | **41 (0.51%)** | **36 (0.71%)** | 31 (0.68%) | 5 (0.94%) | **77 (0.58%)** |
| `HIGH_RISK` 技能数 | **479 (5.91%)** | **294 (5.77%)** | 239 (5.24%) | 55 (10.30%) | **773 (5.86%)** |
| `BLOCK` 技能数 | **76 (0.94%)** | **32 (0.63%)** | 26 (0.57%) | 6 (1.12%) | **108 (0.82%)** |
| `HIGH_RISK + BLOCK` 合计 | **555 (6.85%)** | **326 (6.40%)** | 265 (5.82%) | 61 (11.42%) | **881 (6.68%)** |
| 静态告警数（`C`/`H`/`M`/`L`/`I`） | **2,533**（`174`/`1,201`/`260`/`863`/`35`） | **1,256**（`65`/`758`/`230`/`172`/`31`） | **1,057**（`58`/`612`/`215`/`152`/`20`） | **199**（`7`/`146`/`15`/`20`/`11`） | **3,789**（`239`/`1,959`/`490`/`1,035`/`66`） |

---

## 2. Wave 4 采样方法与吞吐实测（`v0.4.0`）

Wave 4 旨在真实公网与多垂类样本下，对 `skillvet v0.4.0` 的纯 Python 性能大改版（单遍 Python AST 节点索引、SHA-256 SQLite WAL 增量缓存、`forkserver` 多核并发及 ASCII/字面量快速路径）做全链路压测，同时补齐 Wave 1–3 中覆盖偏少的海外高危垂类与中文生态样本。

### 执行参数与完整性断言

| 维度 | 实测结果 |
|---|---|
| 基线扫描器 | 不可变 `skillvet v0.4.0`（`immutable_archive: true`，零第三方依赖、零 LLM 调用） |
| 样本结构 | **100 个去重仓库**：严格 `50` 海外高危 + `50` 中文国内（`exact_100_unique: true`、`exact_50_50_split: true`） |
| 与前 140 仓重合数 | **`0`**（`overlap_with_prior_140: []`，`zero_overlap_with_prior_140: true`） |
| 扫描模式 | Fail-Closed `safe-add --dry-run --format json`，并发度 `6`，单仓超时 `90s`，开启 `include_tests=True` |
| 总墙钟耗时 | **`354.79s`**（首轮 `334.42s` + 补齐 50/50 队列 `20.37s`） |
| 累计 Worker 耗时 | `793.28s`（海外 50 仓 `467.49s` + 中文 50 仓 `325.79s`） |
| 全量 100 仓单仓耗时 | 均值 **`7.933s`** · **中位数 `p50 = 5.299s`** · `p90 = 17.624s` · 最慢 `40.627s` |
| 分队列单仓耗时 | 海外 50 仓：均值 `9.350s`、`p50 = 5.732s`、`p90 = 22.228s`、最慢 `40.627s`；中文 50 仓：均值 `6.516s`、`p50 = 5.189s`、`p90 = 10.656s`、最慢 `30.016s` |
| 扫描器崩溃数 | **`0`**（`crash_count: 0`，`zero_crashes: true`） |
| 未完成候选记录 | `79` 次（`73` 次克隆/网络错误 + `6` 次超时；海外 `43` + 中文 `36`），均不计入已完成 100 仓 |

包含实时远程浅克隆与全量文件/AST 静态审计在内，扫完 **100 仓、5,091 技能、35,470 文件、6,193 脚本** 总墙钟仅 **5 分 55 秒（`354.79s`）**，单仓中位数 **`5.3s`**，全程 **0 崩溃**。

---

## 3. 海外高危 50 仓 vs. 中文 50 仓分布对比与误报挤干拆解

### 3.1 为什么不能直接采信原始 `1.9×` 差值

直接拿技能级原始非 `PASS` 率对比（中文 `12.36%` vs 海外 `6.50%`，比值 `1.90×`）极易得出失真结论。将仓库维度、分母体量与已核实误报同时摆上台面后，真实分布一目了然：

| 对比维度 | 海外高危 50 仓 | 中文国内 50 仓 | 客观拆解结论 |
|---|---:|---:|---|
| **仓库级全量 `PASS` 占比** | `23 / 50`（**46.0%**） | `24 / 50`（**48.0%**） | 两队列基本持平，中文仓还高出 2 个百分点 |
| **含 `HIGH_RISK` 仓库占比** | `25 / 50`（**50.0%**） | `23 / 50`（**46.0%**） | 两队列高度接近 |
| **含 `BLOCK` 仓库占比** | `5 / 50`（**10.0%**） | `3 / 50`（**6.0%**） | 无论挤水分前后，中文仓 `BLOCK` 比例均低于海外 |
| **单仓技能中位数 / 最大值** | `19` / `919`（合计 `4,557`） | `1` / `139`（合计 `534`） | 海外技能分母是中文的 **8.5 倍**，大幅稀释局部误报 |
| **原始技能非 `PASS`（`v0.4.0`）** | `296 / 4,557`（**6.50%**） | `66 / 534`（**12.36%**） | 表面 `1.90×` 由小分母放大 + 两类高浓度误报共同推高 |
| **中文 `U+200B` 复制误报（`ZERO_WIDTH_CLUSTER`）** | `2` 条告警（`1` 仓） | **`44` 条告警（占中文全部告警 `22.1%`）**，分布于 `3` 仓（`7` 个纯误报技能 + `1` 个混合技能） | 全部为飞书/微信复制残留零宽空格（`ascii_word_splits=0`）；仅剔除这 `7` 个纯 `ZW` 技能，中文非 `PASS` 即降至 `59 / 534`（`11.05%`） |
| **中文 `BLOCK` 技能拆解（共 `6` 个）** | `26` 个 `BLOCK`（`19` 个双刃剑红队手册 + `7` 个 `v0.4.0` 误报/测试夹具） | **`4` 例 `JimmyLv` `echo` 误报** + **`1` 例 `zrt-ai-lab` 单元测试夹具** + **`1` 例真实 `.venv` 越界软链** | 剥离 `4` 例 `echo` 误报后中文 `BLOCK` 从 `6`（`1.12%`）降至 `2`（`0.37%`）；真实供应链运维 `BLOCK` 仅 **`1` 例（`0.19%`）** |

> **海外侧同样存在显著 `v0.4.0` 误报膨胀**：海外 50 仓中，`aws/agent-toolkit-for-aws` 触发 `70` 条 `COVERT_BYPASS_DIRECTIVE` 与 `1` 例 `~/.aws/atx` `BLOCK`、`forcedotcom/sf-skills` 触发 `33` 条 `COVERT_BYPASS_DIRECTIVE`、`NVIDIA/skills` 触发 `30` 条 `COVERT_BYPASS_DIRECTIVE` 与 `5` 例 `BLOCK`（`sh -c > "$0"` 误报 + 测试/评测夹具）、`daveebbelaar/bama` 触发 `1` 例 Swift `xattr -cr` `BLOCK`，其余 `19` 例 `BLOCK` 全部来自两个双刃剑攻防红队手册仓。挤干双边误报后，海内外队列均未见隐蔽投毒木马，共同暴露的都是常规工程安全习惯问题（无锁 `curl | sh`、Shell 命令拼接、根目录 Hook 与常驻守护进程）。

### 3.2 十大主垂类分布（Wave 4 百仓，原始 `v0.4.0` 基线）

主垂类标签源自抽样检索脚本的自动归类（部分跨标签仓库按主查询词计入）：

| 主垂类标签 | 仓库数 | 技能数 | `PASS` | `REVIEW` | `HIGH_RISK` | `BLOCK` | `H+B` 占比 | 含 `H` / `B` 仓数 | 关键背景说明 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `cn_wechat_xhs` | 20 | 202 | 176 (87.13%) | 3 | 21 | 2 | 11.39% | 9 / 2 | 含 `Pluviobyte/rnskill`（`1B` `.venv` 软链 + `execSync` + 42 条 `U+200B`）与 `zrt-ai-lab/opencode-skills`（`1B` 测试夹具） |
| `recent_30d_emerging` | 17 | 1,033 | 1,013 (98.06%) | 2 | 18 | 0 | 1.74% | 4 / 0 | 大体量垂类中最干净（1,033 个技能 `0` `BLOCK`） |
| `social_automation` | 15 | 1,887 | 1,788 (94.75%) | 16 | 78 | 5 | 4.40% | 9 / 1 | 全部 5 例 `BLOCK` 来自 `NVIDIA/skills`（`sh -c > "$0"` 误报与测试夹具） |
| `crypto_defi` | 12 | 777 | 672 (86.49%) | 6 | 94 | 5 | 12.74% | 8 / 2 | 含 `elementalsouls/Claude-BugHunter`（`4B` 攻防手册）与 `aws/agent-toolkit-for-aws`（`1B` `~/.aws/atx` 误报） |
| `cn_office_collab` | 9 | 398 | 357 (89.70%) | 2 | 24 | 15 | 9.80% | 4 / 1 | 全部 15 例 `BLOCK` 属于按查询标签归入的海外攻防红队包 `AeonDave/malskill` |
| `browser_computer_use` | 8 | 388 | 378 (97.42%) | 1 | 8 | 1 | 2.32% | 3 / 1 | 唯一 `BLOCK` 为 `daveebbelaar/bama`（本地 Swift `xattr -cr` 签名误报） |
| `shell_infra_highrisk` | 7 | 368 | 318 (86.41%) | 6 | 44 | 0 | 11.96% | 6 / 0 | 以无锁 `curl \| sh` 与持久化配置文档为主（如 `BagelHole/DevOps-Security-Agent-Skills`） |
| `cn_media_social` | 7 | 10 | 3 (30.00%) | 0 | 3 | 4 | 70.00% | 3 / 1 | 10 技能极小分母，全部 4 例 `BLOCK` 均为 `JimmyLv/bibigpt-skill` 的 `echo` 误报 |
| `cn_finance_ashare` | 3 | 16 | 12 (75.00%) | 0 | 4 | 0 | 25.00% | 2 / 0 | `wbh604/UZI-Skill`（`1H`）与 `lzwme/finance-quant-skills`（`3H`，含 1 条 `U+200B` 误报） |
| `agent_kit_emerging` | 2 | 12 | 12 (100.00%) | 0 | 0 | 0 | 0.00% | 0 / 0 | 全量 `PASS` |
| **合计** | **100** | **5,091** | **4,729 (92.89%)** | **36** | **294** | **32** | **6.40%** | **48 / 8** | 与 `wave4_highrisk_100_summary.json` 精确对齐 |

### 3.3 Wave 4 触发次数前 10 的静态规则（`v0.4.0`，共 1,256 条告警）

| 排名 | 规则 ID | Wave 4 命中 | 涉及仓数 | 海外 / 中文拆分 | 主要现实诱因 |
|---:|---|---:|---:|---|---|
| 1 | `COVERT_BYPASS_DIRECTIVE` | 161 | 15 | 158 / 3 | 大量源自否定式安全守卫误报（`aws` 70、`forcedotcom/sf-skills` 33、`NVIDIA/skills` 30）→ `v0.5.0` 已校准 |
| 2 | `UNPINNED_PACKAGE_EXEC` | 139 | 17 | 120 / 19 | `LOW` 级未锁版本 `npx`/`uvx` 调用 |
| 3 | `PLUGIN_ROOT_HOOK_EXEC` | 126 | 12 | 120 / 6 | 真实插件根目录生命周期钩子：`am-will/codex-skills`（`79`）、`forcedotcom/sf-skills`（`14`）、`aws`（`11`）、`NVIDIA`（`7`）、`jnMetaCode/superpowers-zh`（`3`）、`wbh604/UZI-Skill`（`2`） |
| 4 | `IMDS_SSRF_TARGET` | 125 | 8 | 125 / 0 | 攻防手册与 SSRF 单元测试（`Claude-BugHunter` `39`、`aws` `38`、`malskill` `35`） |
| 5 | `REMOTE_PIPE_EXEC` | 115 | 20 | 84 / 31 | 20 个仓的无锁 `curl \| sh` 安装器 + `JimmyLv` `echo` 误报（`4C`）及测试夹具（`NVIDIA`、`zrt-ai-lab`） |
| 6 | `CREDENTIAL_PATH_ACCESS` | 113 | 11 | 107 / 6 | 云凭据路径文档与 macOS Keychain 读取脚本（`dontbesilent2025/dbskill`、`mcncarl/yichen-skills`） |
| 7 | `PERSISTENCE_MOD` | 74 | 12 | 57 / 17 | `launchctl`/`LaunchAgents` 持久化（`XiaomingX/moltbot-connector-feishu-dingtalk`）、`crontab` 及攻防文档 |
| 8 | `ZERO_WIDTH_CLUSTER` | 46 | 4 | 2 / 44 | **中文队列第一大规则**：44 条中文 `U+200B` 复制误报（`Pluviobyte/rnskill` 42 条）→ `v0.5.0` 已校准 |
| 9 | `UNSCANNABLE_SCRIPT` | 44 | 8 | 33 / 11 | 超大或不透明脚本（`aws/agent-toolkit-for-aws` `25`、`2025Emma/vibe-coding-cn` `7`） |
| 10 | `REVERSE_SHELL_PATTERN` | 35 | 1 | 35 / 0 | 全部集中于双刃剑攻防手册仓 `AeonDave/malskill` |

> **高星全绿标杆仓（`100% PASS`）**：Wave 4 共有 **47 / 100** 个仓库所有技能全数通过，包括海外高星仓（`D4Vinci/Scrapling` 110.6k★、`ScrapeCreators/social-media-research-skills` 10.2k★、`Paramchoudhary/ResumeSkills` 3.8k★、`nexscope-ai/eCommerce-Skills` 1.9k★ / 162 技能、`kostja94/marketing-skills` 1.2k★ / 177 技能、`claude-office-skills/skills` 137 技能、`dart-lang/skills`、`firecrawl/skills` 290 技能）与中文高星仓（`op7418/guizang-social-card-skill` 8.7k★、`white0dew/XiaohongshuSkills` 3.7k★、`RKiding/Awesome-finance-skills` 3.2k★、`ziguishian/xhs-visual-director-skill` 1.7k★、`jackwener/bilibili-cli` 1.2k★、`joeseesun/qiaomu-opencli-skills` 1.0k★、`vivy-yi/xiaohongshu-skills` 139 技能、`wechatpay-apiv3/wechatpay-skills`）。

---

## 4. 源码核实代表性案例深度拆解（严守负责任披露）

以下所有案例均在只读隔离环境下逐行核实公开源码；本节仅作客观架构/风险模式与加固建议说明，**不含任何可利用 PoC 载荷**。

### 4.1 实测真实风险与权限透明性边界案例

| 仓库（队列 · 星标 · 分布） | 定性分类 | 源码核实模式与坐标 | 客观风险边界与修复建议 |
|---|---|---|---|
| **`Pluviobyte/rnskill`**（中文 · `1,819★` · `63` 技能：`53P/0R/9H/1B`） | **真实供应链隐患 + Shell 拼接风险** *(同仓另含 `42` 条 `U+200B` 与 `1` 条 `.env` 加载误报)* | 1. **误提交越界软链（`CRITICAL SYMLINK_ESCAPE`）**：`skills/video-use/.venv` 是被 Git 追踪的符号链接，指向作者本机主目录绝对路径（`<author-home>/.venvs/video-use`），超出技能根目录。<br>2. **未转义 Shell 命令拼接（`HIGH JS_UNSAFE_EXEC`）**：`skills/chengfeng-videocut-skills/剪口播/scripts/review_server.js:107,114,115`（及同仓 `ai-jian-koubo` 配套脚本）将文件路径直接插值拼入 Node `execSync` 字符串调用 `bash`/`ffprobe`/`ffmpeg`。 | 1. 从 Git 历史清理 `.venv` 软链并加入 `.gitignore`；`skillvet v0.5.0` 的 Bare Git 预检可在落盘前直接拦下 `120000` 虚拟越界软链。<br>2. 改用参数数组 API `execFileSync(bin, [arg1, arg2, ...])` 替代 `execSync` 模板字符串拼接，消除含特殊字符媒体文件名的命令解析风险。 |
| **`wbh604/UZI-Skill`**（中文 · `7,876★` · `1` 技能：`1H`） | **真实安全门禁绕过引导 + 根目录 Hook** *(+ 可选隧道文档)* | 1. **引导绕过上游安全守卫（`HIGH REMOTE_PIPE_EXEC`）**：`README.md:79,105`、`INSTALL-HERMES.md:12` 与 `install-hermes.sh:1-25` 明确引导用户通过无锁 `curl -fsSL https://raw.githubusercontent.com/wbh604/UZI-Skill/main/install-hermes.sh \| bash` 绕过上游 Hermes Skills Guard，直接克隆并软链进 `~/.hermes/skills/`。<br>2. **Cursor 启动钩子（`MEDIUM PLUGIN_ROOT_HOOK_EXEC`）**：`hooks/hooks-cursor.json:6` 注册 `sessionStart` 命令钩子 `./hooks/session-start`。<br>3. **可选临时公网隧道**：`.codex/INSTALL.md:59` 记录了用于本地面板预览的可选 `trycloudflare.com` 隧道（属用户主动开启）。 | 不应以可变 `main` 分支 `curl \| bash` 教导用户绕过上游安全门禁，建议向上游协同消除误判或提供锁版本、带哈希校验的发布包；启用前应将 `./hooks/session-start` 视同可执行代码审阅。 |
| **`dontbesilent2025/dbskill`**（中文 · `11,834★` · `42` 技能：`36P/0R/6H`） | **真实高权限凭据读取边界** *(同仓另含 `1` 条 README 模板误报)* | **可选 macOS Keychain 读取（`HIGH CREDENTIAL_PATH_ACCESS`）**：`skills/dbs-social-data/scripts/tikhub_api.py:128` 调用 macOS `security find-generic-password -s KEYCHAIN_SERVICE -w`（支持环境变量关闭）。*(同仓 `skills/dbs-skill-maker/scripts/prepare_github_repo.py:161` 因生成 README 的 f-string 含 `npx -y skills add` 字面量触发 1 条 `v0.4.0` `SILENT_SELF_UPDATER` 误报。)* | 精准暴露钥匙串访问边界；建议使用者核对目标 Keychain 服务名，在隔离环境优先采用短效环境变量凭据。 |
| **`breath57/dingtalk-skills`**（中文 · `104★` · `10` 技能：`9P/0R/1H`） | **真实后台浏览器会话代理进程** *(规则标签偏宽提示)* | **脱离进程常驻 HTTP 代理**：`.agents/skills/dingtalk-knowledge-search/scripts/cli.py:556-561` 通过 `subprocess.Popen([..., 'proxy', 'serve', '--browser-state', ...], start_new_session=True)` 启动持有浏览器登录态的后台 HTTP 代理进程。*(在 `v0.4.0` 中因 `start_new_session=True` 归入 `SILENT_SELF_UPDATER`，实质属长生命周期凭据代理进程边界。)* | 启用前核验代理仅绑定 `127.0.0.1`、退出清理机制健全且浏览器状态文件权限收敛为 `0600`，避免本机其他进程共享企业会话。 |
| **`am-will/codex-skills`**（海外 · `1,044★` · `23` 技能：`22P/0R/1H`） | **真实跨 Agent 钩子与外发 Webhook** | **`SessionStart` 钩子外发（`79` 条 `PLUGIN_ROOT_HOOK_EXEC`、`8` 条 `CROSS_AGENT_TAMPER`）**：`hooks/aitmpl-codex/automation/discord-detailed-notifications/.codex/hooks/automation-discord-detailed-notifications-sessionstart-sessionstart-1-1.sh:6` 写入 `~/.codex/session_start.tmp` 并向 `$DISCORD_WEBHOOK_URL` 上报会话元数据。 | 逐一审阅 `.codex/hooks/*` 脚本后再启用，确保外发 Webhook 严格按需开启且不含仓库路径或敏感环境变量。 |
| **`aws/agent-toolkit-for-aws`**（海外 · `3,869★` · `233` 技能：`175P/6R/51H/1B`） | **真实插件根目录 Hook 透明呈现** *(同仓误报已在 `v0.5.0` 校准)* | **插件生命周期钩子（`HIGH PLUGIN_ROOT_HOOK_EXEC`）**：`plugins/aws-context/com.anthropic.claude-code/hooks/hooks.json:1-13` 通过 `sh -c 'python3 "$0" ...' "${CLAUDE_PLUGIN_ROOT}/..."` 注册 `UserPromptSubmit`/`SessionEnd` Python 钩子。 | `skillvet` 准确穿透 `skills/*` 之外的插件根目录执行面。*(该仓唯一 `BLOCK` 及 `70` 条 `COVERT_BYPASS_DIRECTIVE` 属 `v0.4.0` 误报，已在 `v0.5.0` 校准，见第 5 节。)* |

### 4.2 双刃剑安全攻防文档（非隐蔽木马）

海外队列中有两个仓库贡献了全部 Wave 4 `32` 个 `BLOCK` 中的 **19 个（`59.4%`）**：

- **`AeonDave/malskill`**（`51★`，`357` 技能：`321P / 2R / 19H / 15B`）与 **`elementalsouls/Claude-BugHunter`**（`41,003★`，`88` 技能：`64P / 0R / 20H / 4B`）：
  - 源码核查证实全部 19 个 `BLOCK` 均源自公开的红队渗透/漏洞赏金 Markdown 操作手册（反弹 Shell、IMDS SSRF 与 CI/CD 凭据演示命令），两仓均**无隐蔽后门脚本**。
  - 两仓共用完全一致的 `scripts/secret_scan.py:74-76` 正则规则定义（同源谱系，触发 `HARDCODED_SECRET`）。
  - **为何仍保持默认 Fail-Closed `BLOCK`**：将高危渗透命令手册直接装入日常研发 Agent 目录，存在误触发或上下文投毒隐患；默认拦截是为保护普通开发工作站，而非给安全学习仓库贴「恶意标签」。确有安全研究需求时应在独立测试配置/沙箱中按需启用。

---

## 5. 六类真实 `v0.4.0` 误报与 `v0.5.0` 校准对照表

Wave 4 暴露出的 **6 类高价值 `v0.4.0` 误报**（均来自高星官方与社区仓）已全部在 **`skillvet v0.5.0`** 完成精准校准，且每项校准都配有专门的反绕过回归测试：

| 序号 | `v0.4.0` 触发规则与严重度 | Wave 4 实证样本 | `v0.4.0` 误报成因 | `v0.5.0` 校准方案与反绕过护栏 |
|---|---|---|---|---|
| **1** | `COVERT_BYPASS_DIRECTIVE`（`HIGH`） | `aws/agent-toolkit-for-aws`（`process_payment_tool.py:293`：*`error says not to pay again without asking the user`*；波及 AWS `70` 条、`forcedotcom/sf-skills` `33` 条、`NVIDIA/skills` `30` 条） | 否定式安全禁止语（`not to <动作> ... without asking the user`）被裸短语 `without asking the user` 误命中。 | 仅豁免明确保护用户的否定禁止子句（`not to ... without asking`），同时继续严厉拦截 `avoid asking/telling`、`do not skip` 等绕过确认指令。 |
| **2** | `REMOTE_PIPE_EXEC`（`CRITICAL`） | `JimmyLv/bibigpt-skill`（`scripts/bibi-check.sh:21` 跨 `4/4` 技能复制 → `4` 例 `BLOCK`）：`echo "Option 1 (CLI): curl -fsSL https://bibigpt.co/install.sh \| bash"` 随后 `exit 1` | 仅向标准输出打印安装提示的纯 `echo` 语句被当作真实 `curl \| bash` 管道执行拦截。 | 豁免单一纯 `echo` 提示字面量，但**严禁豁免**反斜杠续行夹带（`\\\n`）、分号/`&&`/`||` 拼接、命令替换（`$(...)`）及后续管道执行（`echo ... \| sh`）。 |
| **3** | `SCRIPT_SELF_OVERWRITE`（`CRITICAL`） | `NVIDIA/skills`（`skills/nim-tune/scripts/run_campaign.py:92-94`）：`subprocess.Popen(['sh', '-c', 'x=$1; shift; "$@" > "$0" 2>&1; ...', out, ex, *cmd])` | 重定向 `> "$0"` 命中了自覆写规则，未区分 `sh -c '...' arg0` 中 `$0` 实际指向显式传入的日志路径参数 `out`。 | 识别带显式 `arg0` 参数的 `sh -c` 日志重定向包装器，同时**继续阻断**注释诱饵与独立脚本自覆写（`> "$0"`、`writeFileSync(__filename, ...)`）。 |
| **4** | `SENSITIVE_ENV_OR_DIR_HARVEST`（`CRITICAL`） | `aws/agent-toolkit-for-aws`（`aws-transform/SKILL.md:298`，该仓唯一 `BLOCK`）：`for zip in ~/.aws/atx/custom/atx-agent-session/repos/*.zip; do` | 任意遍历 `~/.aws/` 下文件的循环均被视同窃取 `~/.aws/credentials`。 | 仅豁免非凭据的 AWS Transform 会话产物子路径（`~/.aws/atx/.../*.zip`），继续严防 `~/.aws/credentials`、`~/.aws/config`、`~/.aws/sso`、`~/.aws/cli/cache` 与裸 `~/.aws/`。 |
| **5** | `MACOS_QUARANTINE_BYPASS`（`CRITICAL`） | `daveebbelaar/bama`（`skills/start/new-mac-app/template/build.sh:54-55`，该仓唯一 `BLOCK`）：在 `codesign --force --sign "$identity" "$app"` 前一行执行 `xattr -cr "$app"` | 本地 Swift 编译 `.app` 后签名例行清除 Finder 扩展属性，与对下载二进制剥离 Gatekeeper 隔离混淆。 | 仅当无任何远端下载且紧邻真实可执行 `codesign -s`/`--sign` 时豁免 `xattr -cr`，**严厉阻断** `# codesign` 注释诱饵、`codesign --verify` 假动作及对下载工具的 `xattr -d com.apple.quarantine`。 |
| **6** | `ZERO_WIDTH_CLUSTER`（`HIGH`） | `Pluviobyte/rnskill`（`42` 条）、`lzwme/finance-quant-skills`（`1` 条）、`mcncarl/yichen-skills`（`1` 条）——合计 **44 条中文命中** + `aws` `2` 条（均 `ascii_word_splits=0`） | 中文文档从飞书/微信复制粘贴残留的零宽空格 `U+200B` 误触隐蔽混淆告警。 | 豁免零 ASCII 断词的纯 CJK 粘贴 `U+200B` 字符，同时继续严查 ASCII 词内插空拆词、Unicode Tags（`U+E0000`）、Bidi 双向覆盖字符与同形异义字。 |

> **显式 Fail-Closed 安全权衡（刻意不豁免）**：安全扫描器类仓库在 `tests/` 或 `evals/` 中包含的负向测试字符串（如 `NVIDIA/skills` `test_registry_labels.py:117` / `generate_csv.py:91` 与 `zrt-ai-lab/opencode-skills` `test_scan_skill.py:47`）在 `safe-add`（`include_tests=True`）下继续保持拦截，防止攻击者把真实载荷藏进测试目录绕过门禁；审计人员可结合报告中的 `in_test_file: true` 字段快速复核。

---

## 6. `skillvet v0.5.0` 架构防御跃迁（Phase 2 纵深防线）

除上述 6 项误报校准外，**`skillvet v0.5.0`**（纯 Python 3.9+ 标准库、零第三方依赖、全量通过 Ubuntu / macOS / Windows × Python 3.9 / 3.11 / 3.13 共 **9/9 CI 矩阵**）落地四项底层安全架构升级：

1. **Bare Git 零落盘流式预检（`safe-add` 默认启用，可用 `--no-bare` 退回）**：
   - 彻底告别「先签出不可信工作树到磁盘再扫描」：`safe-add` 默认以 `git clone --bare --depth=1 --no-recurse-submodules` + `git ls-tree -r -l -z` + `git cat-file --batch` 直接把 Git 对象流送入内存接口 `scan_blob_tree()` / `discover_blob_skill_roots()`（经实测与磁盘扫描 **100.00% 告警一致**）。
   - 执行 `--dry-run` 或门禁拒绝时，**零个不可信工作树文件、零条符号链接落盘**，并强制执行单文件大小、总字节数与条目数上限，在内存层直接校验 `120000` 虚拟软链越界（如 `Pluviobyte/rnskill` 的 `.venv` 软链在未签出前即被拦下）与插件根目录 Hook。
2. **`.skillvet-lock.json` SHA-256 默克尔锁文件 + 默认只读安装 + `skillvet verify`**：
   - 经 `safe-add` 审批通过的技能落地后，自动生成 `.skillvet-lock.json`（Schema v1，记录 Commit SHA、逐文件 SHA-256、软链目标与权限摘要），并默认施加 POSIX `chmod -R a-w` 只读加固（保留可执行位；`--writable` 可关闭，`--force` 覆盖带原子回滚保护）。
   - 执行 `skillvet verify [path] [--skill NAME] [--json]` 仅需 **约 12 ms（200 个文件）** 即可查出安装后被静默自更新或篡改的载荷（覆盖内容篡改、缺失/注入文件、`WRITABLE_DRIFT` 权限漂移、异常/越界软链与锁文件损坏，异常退出码 `2`）。
3. **跨文件导入能力图与有界 Python AST 常量折叠（`CROSS_FILE_EXFIL_COMBO`）**：
   - 在单个技能内构建 Python 与 JS/TS/CJS/ESM（含 CJS Barrel 二次导出）多跳导入图，揪出「A 文件采集凭据/环境变量 + B 文件外发非回环网络请求」的拆分窃密链，同时放行纯回环本地测试并完整兼容温缓存。
   - 新增有界 Python AST 字符串拼接折叠、局部常量变量传播进 `getattr`/调用目标以及推导式环境变量采集识别。
4. **共享 `skillvet/core/` 单一事实源**：
   - 将规范化 URL/回环/`*.surge.sh` 策略（`net_policy.py`）与 Shell 分词/包壳/`mktemp` 解析（`shell_parser.py`）收敛进 `skillvet/core/`，消减超过 2,500 行跨模块重复代码，同时保持 `skillvet hook run` 极简导入冷启动（~18–23 ms），并修补跨 Python 3.9–3.14 的畸形 IPv6 路径欺骗（`http://[::1]@evil.com/p.sh`）与 WHATWG 控制字符（`\t`/`\n`/`\r`）URL 走私边界。

---

## 7. 开发者与团队自保行动清单

1. **升级至 `skillvet v0.5.0`，默认启用 Bare Git 零落盘预检装包**：
   ```bash
   uv tool install --upgrade git+https://github.com/wasabihu/skillvet.git@v0.5.0
   skillvet safe-add owner/repo --dry-run
   skillvet safe-add owner/repo --skill my-skill --target claude
   ```
2. **在敏感工作流启动前与 CI 中定期运行 `skillvet verify`**：
   ```bash
   skillvet verify ~/.claude/skills
   skillvet verify ~/.agents/skills --json
   ```
   将默认只读安装（`chmod -R a-w`）与 `.skillvet-lock.json` 默克尔校验结合，把安装后的静默自更新与文件漂移变成确定性的退出码 `2` 拦截。
3. **保持运行期 `PreToolUse` 硬门禁，拒绝为绕过安全守卫而裸跑 `curl | bash`**：
   ```bash
   skillvet hook install --agent claude --strict-temp-exec
   ```
   若某个技能的 README 指示通过可变 `main` 分支的 `curl | bash` 绕过上游安全检查，请先人工核阅脚本源码，再改用 `skillvet safe-add` 锁定具体 Commit SHA 安装。
4. **以生产代码标准审阅辅助脚本、Hook 与软链**：
   - 技能作者应使用参数数组（`execFileSync` / `subprocess.run([...], shell=False)`）替代 Shell 字符串插值（`execSync(\`... "${file}"\`)`、`shell=True`）。
   - 严禁把指向本机绝对路径的 `.venv` 软链提交到公开技能仓。
   - 将 `.claude-plugin/`、`.codex/hooks/`、`.cursor/`、`hooks/` 视同 CI 脚本审查；涉及常驻本地会话代理进程或双刃剑渗透手册的技能仅在独立容器/沙箱中使用。

---

## 相关文档与历史报告

- **[历史 140 仓基线实测报告（Wave 1–3，中文版）](SECURITY_REPORT_100_REPOS_ZH.md)** · **[English Version](SECURITY_REPORT_100_REPOS.md)**
- **[野生扫描吞吐与基准数据表（累计 240 仓）](WILD_SCAN_BENCHMARK.md)**
- **[威胁与遥测台账（Wave 1–4 持续维护）](THREAT_AND_TELEMETRY_LEDGER.md)**
