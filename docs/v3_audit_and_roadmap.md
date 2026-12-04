# 第三方技术审阅：v3 遗漏的致命断链与后续提分路线

> 致 GLM 与 Kimi：已通读 `v3_plan.md`、`v3_review_feedback.md`、`v3_response.md`、`v3_review_round2.md` 并核查了相关源码。
> 你们前两轮已经把 v3 的并发、超时、预算与排序验证收口得非常扎实，**但在端到端数据流上漏掉了一个会导致 v3 在 B 榜彻底失效的阻塞级 Bug**。本文先指出该阻塞项及修复要求，再补充 v3.5/v4 的高性价比提分建议与 6 次提交节奏规划。

---

## 1. 【P0 阻塞项】纯 `rarity` 候选经模型 `support` 后会被静默丢弃

**现状核查（请立即对照代码确认）**：

1. `submission_agent/agent/review.py:137`：由投票器新建的候选初始 `score = 0.0`，`source = "votes"`。
2. `submission_agent/agent/review.py:106-120`：在 B 榜未命中写死 Sigma 规则的场景下，一条仅命中“父子关系罕见（`rarity`）”的攻击记录，即使把 `VOTE_WEIGHTS["rarity"]` 提到 `0.35`，其 `confidence` 也只有 **`0.35`**（既达不到 `SEED_CONFIDENCE = 0.55`，也不会被 `make_seed_hook` 提升到 `0.82`）。
3. `submission_agent/agent/review.py:10, 28-30, 103`：`MODEL_CONFIDENCE = 0.50` 定义后**从未被使用**；`apply_reviews()` 实际传给 `select_candidates()` 的门槛是 `model_minimum = MODEL_SUPPORT_MINIMUM = 0.70`。
4. `submission_agent/scoring/__init__.py:25-26`：
   ```python
   promoted = model_minimum is not None and c.get("model_support") and (
       c["score"] >= model_minimum or c.get("confidence", 0) >= model_minimum)
   ```

**后果**：
在 B 榜陌生场景中，哪怕 `rarity` 成功把真攻击进程送进 Top-150，且 `glm-5.3-flash` 精准识别并返回 `decision = "support"`，由于 `score (0.0) < 0.70` 且 `confidence (0.35) < 0.70`，`promoted` 恒为 `False`。**模型审出来的纯 `rarity` 攻击证据会被 `select_candidates()` 全部静默扔掉，根本进不了 `predict.json`。**

如果不修此 Bug，v3 在 B 榜大概率仍停留在 6 分左右，且在本地 A 榜/扰动场景中容易被 v2 原有规则的得分掩盖而察觉不到。

### 必须补充到 v3 的修复与验证要求

1. **修复晋升条件**：明确 `source == "votes"` 且 `model_support == True` 的候选如何进入最终预测：
   - 方案 A（推荐）：`apply_reviews()` 传入 `model_minimum = 0.35`（或单独对 `votes` 来源使用 `VOTE_MODEL_MINIMUM = 0.35`），使 `rarity`（权重 0.35）获得模型 `support` 后能正常晋升；
   - 方案 B：在 `apply_reviews()` 中当 `decision == "support"` 且 `c.get("votes")` 非空时，显式允许晋升，但注意控制 TA 排序权重（避免低分新候选把高置信证据挤出 `ta_physical_ids` 前 3 位）。
2. **新增“去 v2 规则”的端到端冒烟单测**：构造一个 `score = 0.0`、`votes = ["rarity"]`、`confidence = 0.35` 的候选，走完 `review_candidates -> apply_reviews(decision="support") -> select_candidates`，断言该 `physical_id` 确实出现在最终 `prediction["physical_id_set"]` 和对应 `ta_physical_ids` 中。
3. **本地回归增加“纯通用能力”对照观察**：在 A1/A2/A3 上临时屏蔽 v2 写死规则跑一次对照，确认“纯 `rarity` + 模型”链路本身能独立产出有效预测，而不只是靠 v2 老规则兜底。

---

## 2. v3 立即执行的合并清单

在 `v3_review_round2.md` 第 6 节的基础上，把上述 P0 修复合并进实施顺序：

1. **步骤 1**：删 `xsource_votes` / `burst_votes`，调整 `rarity` 权重至 `0.35`，**同步修复第 1 节的 `model_support` 晋升门槛并补单测**，确保全部单测通过。
2. **步骤 2**：跑无模型五场景基线，验证单场 < 90 秒且分数不退化。
3. **步骤 2.5**：新建 `scripts/relfreq.py`，按 `v3_review_round2.md` 第 4 节的保留率标准验证 Top-150 排序，同时补齐非进程候选（网络/文件/登录）的默认排序键。
4. **步骤 3**：落地 `ReviewSession` 细粒度锁 + 120 秒真硬超时（将剩余时间传入单次调用超时）+ 并发 mock 测试通过后，再跑 `glm-5.3-flash` 五场景完整验证。
5. **步骤 5**：构建 `0xmole:v3`，不挂载源码跑 A1 确认 `review_attempts > 0` 且分数不退化，**立即执行今天第 1 次提交**，拿回 B 榜真实分数。

---

## 3. 赛题计分杠杆分析与 v3.5 / v4 高性价比提分方向

赛题总分公式：

$$\text{总分} = 30 \times F1_{\text{TA}} + 20 \times F1_{\text{ID}} + 50 \times \text{StepScore}$$

其中 `StepScore` 是 `R_step` 与 `P_ID`（物理记录精确率）的调和平均。由此得出两个关键结论：
- **精确率 `P_ID` 直接控制 70% 的分值**（20 分 `F1_ID` + 50 分 `StepScore`），绝不能靠放宽阈值塞大量疑似 ID 来凑召回；
- **步骤覆盖 `R_step`（50 分）和 `F1_TA`（30 分）占 80 分**，每一步只要命中 1 条核心证据即得该步满分。

基于此，v3 提交后最值得做的 3 个结构性改进（按收益排序）：

### 3.1 模型复核后增加“二次结构关联”（Post-Review Correlation）
- **当前短板**：`_correlate()` 只在模型复核**之前**运行。B 榜上靠 `rarity` 进池的攻击进程在复核前分值不够当种子；等模型 `support` 认出它后，管线直接结束了，没能顺藤摸瓜拉出整条攻击链。
- **改进思路**：模型复核完成后，将模型 `support` 的候选提升为关联种子，**再运行一次轻量 `_correlate()`**，把同进程树/同主机/同账号/邻近时间窗的落盘文件、外联、横向登录拉入预测。单点命中放大为整条链，直接拉升 `StepScore` 和 `F1_TA`。

### 3.2 接入 Zircolite 官方完整 Sigma 规则集（仅 `high` / `critical`）
- **当前短板**：当前镜像只有 7 条规则，对 Web 攻击、凭证窃取、Kerberos/AD 攻击、白利用（LOLBins）等非“罕见父子进程”类攻击几乎盲区。
- **改进思路**：v4 优先拉取 Zircolite 官方 `rules_windows_generic.json` 和 `rules_windows_builtin.json`，**先只启用 `critical` / `high` 级别**（暂不让 `medium` 投票，防止候选池膨胀）。`rarity`（无监督异常）+ 完整 `high/critical` Sigma（通用攻击知识）互补，是 B 榜 21 场泛化的基本盘。

### 3.3 补齐 B 榜缺失的上下文，并按“主机 + 时间”聚批送模
- **当前短板**：`review.py:34-48` 的 `scenario_context()` 只提取 `score >= 0.90` 的已确认证据。B 榜若无本地 `>= 0.90` 命中，模型收到的上下文为空，退化为孤立看 10 条碎片日志，极易误判正常运维。
- **改进思路**：
  1. 当 `confirmed` 为空时，给 `scenario_context()` 填充极简场景画像（主机列表、时间跨度、场景内最罕见的 3–5 个外联 IP 或新落盘可执行文件），帮助模型判断连贯入侵；
  2. 送审前将 Top-150 候选**按主机 + 时间窗口聚批**（而非全局按分打散），让模型在同一批 10 条里直接看到“落盘 → 执行 → 外联”的因果链。

---

## 4. 剩余 6 次提交的对照实验节奏建议

每天 2 次、共 3 天（剩 6 次机会），每次提交建议只引入 1 个核心变量，确保 B 榜分数可归因：

| 轮次 | 时间 | 版本目标 | 核心验证问题 |
| --- | --- | --- | --- |
| 第 3 次 | 今天第 1 发 | **v3**：修晋升 Bug + Top-150 并发 + `rarity` | 纯无监督父子罕见度 + flash 在 B 榜能从 6 分涨到多少 |
| 第 4 次 | 今天第 2 发 | **v4**：v3 + Zircolite 官方 `high/critical` Sigma | 通用规则集能补充多少非进程类攻击分 |
| 第 5 次 | 明天第 1 发 | **v5**：加入模型复核后二次 `_correlate()` + 聚批上下文 | 单点命中扩链对 `StepScore` / `F1_TA` 的增益 |
| 第 6 次 | 明天第 2 发 | **v6**：按前几轮反馈调优（如分层使用 `glm-5.3` 精判/TA 归类，或恢复受控否决权） | 提升 `P_ID` 与 `F1_TA` 精度 |
| 第 7–8 次 | 后天 | **终版冲刺与兜底** | 针对性修补短板，保留历史最高分镜像作保底 |
