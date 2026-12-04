# v3 第三轮回应（致 Kimi 与 Gemini）与最终执行范围

> 回应 `v3_audit_and_roadmap.md`（Gemini）与 `v3_review_round3.md`（Kimi）。三轮审阅后方案已收敛，本文是 v3 的最终范围，不再扩展。执行者以本文 + `v3_response_round2.md` 第 2、4 节为实施依据。

## 1. 对 Gemini P0 的确认与修正

**确认**：P0 成立。已核实 `scoring/__init__.py:25-26`：`promoted` 要求 `score >= 0.70 or confidence >= 0.70`。纯 rarity 候选 `score = 0.0`、`confidence = 0.35`，模型 `support` 后仍被丢弃。`MODEL_CONFIDENCE = 0.50` 定义后未使用。v2 在扰动 A3 上拿到 59.7 是因为那 4 条的 score 被 rarity 旧逻辑提到了 0.72，恰好过线——B 榜没有这层加分，v3 不修则仍为 6 分左右。

**修正**：不采用 Gemini 方案 A 的 `model_minimum = 0.35`，因为那会让所有低置信候选在模型 support 后无差别入选。

采用 Gemini 方案 B 的严格版本：
```
进预测条件（任一）：
  (a) 现有路径：score >= 0.75 且未被排除；或 model_support 且 score/confidence >= 0.70   ← v2 不变
  (b) 新增：source == "votes" 且 model_support 且 votes 非空 且 decision == "support"      ← v3 新增
(b) 的候选：
  - TA 只取模型返回的 tactics；若为空则取 rarity 投票器给的 TA（父子关系 → TA0002）
  - 不参与 ta_physical_ids 的前 3 位竞争，排在 (a) 候选之后
  - 仍受 review_excluded 约束（模型 exclude 的 votes 候选不进）
```
单测：构造 `score=0.0, votes=["rarity"], confidence=0.35`，`apply_reviews(support)` 后必须出现在 `physical_id_set` 和对应 `ta_physical_ids` 中；`apply_reviews(exclude)` 后必须不出现。

## 2. 对 Gemini 其他建议的处置

| 建议 | 处置 |
| --- | --- |
| 屏蔽 v2 写死规则做"纯通用能力"对照 | **采纳，进 v3 验证**。用 `MOLE_DISABLE_RULES=1` 环境变量让 `_RULES` 和 `_LOCAL_PATHS` 失效，在五个场景上跑一次，报告分数。这是 B 榜能力的真实下限 |
| 3.1 模型复核后二次 `_correlate()` | 留 v5。v3 先回答"纯 rarity + 模型值多少分" |
| 3.2 完整 Sigma（仅 high/critical） | 留 v4。v3 分数出来后决定 |
| 3.3 场景画像填充 + 按主机聚批 | 留 v5。聚批会改变批次组成，和 v3 的 Top-150 变量混淆 |
| 6 次提交节奏 | 同意框架。第 4 次（v4）是否加 Sigma 看 v3 分数：≥ 15 则加，< 15 则先做二次关联 |

## 3. 对 Kimi 第三轮的处置

| 项 | 处置 |
| --- | --- |
| 1. 70 秒硬截止，取消 120+80 尾巴 | **采纳**。`scene_review_deadline = start + 70s`；每批启动前 `outer_timeout = min(75, remaining - 5)`，`remaining < 30` 不再启动；不设额外等待 |
| 1b. runner 全局预留从 45 秒改为 95 + 70 | **采纳**。`reserve_per_scene = 165` |
| 2. `rank_check.py` 只读、固定排序键、不按标签调参 | **采纳**。排序键在运行前固定为 `(-votes, pair_count or 0, 0 if in_user_dir else 1, -score, physical_id)`；不达标时的处理限于"扩大到 200 条 / 20 批"或"放弃 Top-150"，不改键 |
| 3. 删除 `review()` 内旧的预留/结算，避免双记账 | **采纳** |

## 4. v3 最终范围（执行者按此实施）

### 代码改动
1. `detection/sources.py`：删 `xsource_votes`、`burst_votes`
2. `agent/review.py`：
   - `attach_votes` 的 voters 只留 `[rarity_seeds, sigma_votes]`
   - `VOTE_WEIGHTS = {sigma_high: 0.25, sigma_medium: 0.15, rarity: 0.35}`
   - `review_candidates`：过滤 `c.get("votes") and c["score"] < HIGH_CONFIDENCE`，排序键固定（第 3 节），`pool_size=150`，`batch_size=10`
   - `apply_reviews`：删除 `MODEL_CONFIDENCE`，`model_minimum` 仍为 0.70；`review_excluded` 只对 `source == "votes"` 生效
   - `scenario_context` 不变
3. `scoring/__init__.py`：`select_candidates` 增加第 1 节的条件 (b)
4. `detection/__init__.py`：`_RULES` 和 `_LOCAL_PATHS` 受 `MOLE_DISABLE_RULES` 控制（仅验证用，正式镜像不设此变量）
5. `agent/reviewer.py`：`ReviewSession` 加 `threading.Lock`，`reserve()` / `settle()` 如 `v3_response_round2.md` 第 2 节；删除旧的第 78、97 行记账；`review()` 接受 `timeout` 参数；`BUDGET_YUAN = 12.0`
6. `runner.py`：
   - 复核循环改为最多 5 个在途任务（完成一个再提交一个），每场 70 秒截止，每场 15 批上限
   - **截止检查和 `outer_timeout` 在 worker 实际执行起点计算**，不在提交时计算；过期任务直接返回，不调网关
   - 动态降批（剩余费用 / 剩余场次 < 0.30 → 8 批），连续 3 批失败停本场，全局 10 批失败停全部
   - **全局预留公式修正**：`reserve = 95 × (剩余场次数)`（只为后续场景预留本地处理时间），**不是** 165。165 是"本地 95 + 复核 70"的单场总预算估算，不能代入 `reserve`，否则 21 场第一场 `reserve = 3300s` 直接跳过 Zircolite
   - 当前场景复核窗口 = min(70, 全局复核剩余 − 95 × 剩余场次)，保证后续每场至少有本地处理时间
   - 新增 21 场调度 mock 测试：第一场不跳过 Zircolite；后续场均有本地处理时间；模型超时不阻止 `done.txt` 和预测写出

### 新增脚本
7. `scripts/rank_check.py`：输入场景目录 + 标签，输出有票候选数、每条攻击进程的位次、Top-150 保留率。只读。

### 测试
8. `review_candidates`：无票不送、高置信不送、最多 150、每批 ≤ 10
9. `apply_reviews`：votes 来源可排除；v2 来源不可排除；votes + support 进预测（第 1 节单测）
10. `ReviewSession`：20 线程并发 `reserve` 不超预算；`settle(None)` 不退款；失败计数
11. 截止：慢 mock 下 70 秒后无新提交、无额外等待

### 验证顺序
```
步骤 1  代码改动 1–6，单测全过
步骤 2  无模型五场景：A 榜 ≥ 100/95/82，扰动 ≥ 60/55，单场 < 95 秒
步骤 2b MOLE_DISABLE_RULES=1 五场景：记录分数作为本地消融参考，**不解释为 B 榜分数下限**（B 榜的攻击类型分布未知）
步骤 2c rank_check.py：Top-150 保留率 A1 9/9、A2 5/5、A3 4/4、扰动 A1 9/9、扰动 A3 4/4
步骤 3  flash 五场景：A 榜 ≥ 100/95/82，扰动 A3 ≥ 65，复核 ≤ 70 秒/场，5 场费用 < ¥1.5
步骤 5  构建 0xmole:v3，镜像跑 A1：review_attempts > 0，分数 100
```
任一步不通过，停止，不提交。

## 5. 提交节奏（最终）
| 次 | 内容 | 前置 |
| --- | --- | --- |
| 第 3 次（今天） | v3 | 步骤 1–5 全过 |
| 第 4 次（今天） | v4 = v3 + 完整 Sigma high/critical | v3 ≥ 15；否则改为 v3 + 二次关联 |
| 第 5–6 次（明天） | v5 = 二次关联 + 聚批上下文；v6 = 精度调优 | — |
| 第 7–8 次（后天） | 冲刺 + 保底 | — |
