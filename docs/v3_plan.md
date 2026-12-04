# v3 开发计划：父子关系罕见 + 加权置信度

> 交给执行者的完整上下文。目标是在 **2026-12-04 内**产出可提交的 `0xmole:v3` 镜像。
> 请按顺序执行，每一步都有验证标准，不通过不要进入下一步。

---

## 0. 背景（必读）

### 比赛
- DataCon2026 APT 日志分析智能体赛道。B 榜 21 个盲场景，每次运行限 60 分钟、模型费 20 元。
- 得分 = 30×F1_TA + 20×F1_ID + 50×StepScore，21 场取平均。
- **每天只能提交 2 次，剩 3 天（含今天）**。每次提交只能看到总分和 token 用量，没有日志、没有分场景得分。
- 已提交：v1 = 4 分，v2 = 6 分。两版在 A 榜本地都是 77–95 分。

### 为什么 B 榜只有 6 分
v2 的候选池依赖 5 条写死的 Sigma 规则 ID + 路径白名单。B 榜不触发这些规则，候选池里就只有噪音，模型裁决层再准也没用（它只能在候选池里挑）。

### 已验证有效的发现（今天最重要的结论）
**"父子进程关系在该主机上罕见"** 这一条规则在全部 5 个本地场景上都抓到了攻击进程，且改掉所有主机名/用户名/路径后结果不变：

| 场景 | 攻击进程命中 | 候选总数 |
| --- | --- | --- |
| A1 `2024-05-30-apt28` | 9/9 | 415 |
| A2 `apt29-adfs` | 5/9（v2 的稀有度是 0） | 403 |
| A3 `uat4356` | 4/8 | 387 |
| 扰动 A1 `PERTURBED-01` | 9/9 | 421 |
| 扰动 A3 `PERTURBED-03` | 4/8 | 397 |

规则定义：对每条进程启动事件，统计 `(主机, 父进程名, 子进程名)` 在该主机上的出现次数；≤3 次则该关系的**所有**记录都投一票。

### 已验证无效的方向（不要再试）
- **模型读全场景摘要**（glm-5.3，5–8 万 token/场）：TP=0，FP=142–303。A 榜里有大量"像攻击"的正常运维（RDP 到域控、`net group Domain Admins`、PowerShell -Enc Bypass），模型全判成攻击；真攻击（`bash → lina`）太平淡反而被忽略。这个数据集的"攻击"是标注者划定的一条链，不是"所有可疑行为"。
- **跨源确认（xsource）作为独立投票**：A 榜每台 Windows 主机的每个进程都被 Sysmon + Security 同时记录，它投 2.7 万票，零区分度，还是性能瓶颈（O(n²) 实现）。
- **glm-5.3-flash 处理 >3 万 token 的块**：思考耗尽 max_tokens，返回空内容。

---

## 1. 当前代码状态

- 分支 `rarity-seeds-2026-12-03`，HEAD `0953bcb` = 已提交的 v2。
- **工作区有未提交改动**（见 `git status`），包含：
  - `detection/rarity.py`：已加入"父子关系罕见"规则（第 0 条），**单测通过，未跑完整验证**
  - `detection/sources.py`（新）：`sigma_votes` / `xsource_votes` / `burst_votes` 三个投票器
  - `agent/review.py`：`attach_votes()` 合并四路投票 → `confidence()` 加权置信度 → `make_seed_hook()` 把高置信候选提升为结构关联种子
  - `detection/__init__.py`：`analyze()` 新增 `seed_hook` 参数，在 `_correlate` 之前调用
  - `runner.py`：改为两阶段 `analyze(correlate=False)` → `attach_votes` → `analyze(seed_hook=...)`
  - `agent/digest.py`（新）：场景摘要器，**实验用，v3 不需要**
- 最近一次 5 场完整验证**跑了 25 分钟未出结果被中止**，疑似 xsource 投票器性能问题。
- 单测：43 个，通过（`demo/tests/`）。

---

## 2. 执行步骤

### 已定决策（2026-12-04）
- **今天提交 2 次**：第一次 = 本计划步骤 1–3 + 5 的产出；第二次视第一次分数决定。
- **模型批次改为看完全部有票候选**（稳妥做法）：不再只取 Top-30，`review_candidates` 的 `pool_size` 改为不限，按批次 10 条全部送审。预算 20 元足够（预估 21 场 ≈ ¥3–5）。
- **步骤 4（完整 Sigma 规则集）v3 不做**，留到 v4，视 v3 分数决定。

### 步骤 1：清理投票器（10 分钟）
**文件**：`submission_agent/agent/review.py` 第 126–129 行，`submission_agent/detection/sources.py`

- `attach_votes` 的 `voters` 列表只保留 `[rarity_seeds(...), sigma_votes(hits)]`，**删除** `xsource_votes` 和 `burst_votes`。
- `sources.py` 删掉 `xsource_votes`、`burst_votes` 及其 import（`quantiles`、`SERVICE_ACCOUNTS`）；保留 `sigma_votes` 和 `_tactic_from_tags`。
- `confidence()` 里去掉 `xsource` / `burst` 的权重项，`VOTE_WEIGHTS` 只留 `sigma_high` / `sigma_medium` / `rarity`。把 `rarity` 权重提到 0.35，使 rarity + 任一 sigma 能过 0.55。

**验证**：单测全过。

### 步骤 2：跑本地基线（15 分钟）
```bash
cd 参赛者初始Docker
rm -rf /tmp/verify/allout/*
MSYS_NO_PATHCONV=1 docker run --rm --network none \
  -e ANSWER_PATH=/output -e DATA_PATH=/data -e MOLE_RARITY=1 \
  -v "$(cygpath -w "$PWD/submission_agent"):/opt/contest/submission_agent:ro" \
  -v "$(cygpath -w /tmp/verify/allout):/output" \
  -v "$(cygpath -w /tmp/verify/alldata):/data:ro" 0xmole:v1
```
然后对 5 个场景打分（命令见第 4 节）。

**验证标准**：
- 单场耗时 < 90 秒（如果超过，说明还有性能问题，先查 `rarity_seeds` 的 `members` 字典）
- A1 / A2 / A3 ≥ 100 / 95 / 82（不退化）
- 扰动 A1 / A3 ≥ 60 / 55

### 步骤 3：模型批次改为看完全部候选，跑带模型的五场景（20 分钟）
**先改代码**：`agent/review.py` 的 `review_candidates(events, analysis, batch_size=10, pool_size=30)` 把 `pool_size` 默认改为 `None`（不限），排序保持"票数 → 分数 → 跨源"，确保所有含 `votes` 的候选都进批次。`runner.py` 的复核循环已有时间保护（每场最多 50 分钟、剩余不足 20 秒停止），不用改。

然后同步骤 2，加上：
```
--network host
-e OPENAI_BASE_URL="https://console.cloudrouter.com.cn/v1"
-e OPENAI_API_KEY="<key>"          # 只通过环境变量传，不要写进任何文件
-e OPENAI_MODEL='["glm-5.3-flash"]'
-e MOLE_VERIFIED_TOKEN_LIMITS=1
-v "$(cygpath -w /tmp/verify/mole-review):/opt/contest/bin/mole-review:ro"
```
`/tmp/verify/mole-review` 是修过 token 估算 bug 的 Go 网关二进制（源码 `go_review/cmd/mole-review/main.go`，用 `GOOS=linux GOARCH=amd64 go build` 重新编译）。

**验证标准**：
- A2 ≥ 26/27（v2 是 26/27；父子关系规则在 A2 新增的是 ADFS 服务进程那 1 条）
- 扰动 A3 ≥ 65（v2 是 59.7）
- 5 场总费用 < ¥1.5（批次变多，费用会上去）
- 单场耗时 < 150 秒

### 步骤 4：接入完整 Sigma 规则集（可选，30 分钟）
当前 `adapters/zircolite/rules/demo_zircolite.json` 只有 7 条规则。Zircolite 官方仓库有 200+ 条编译好的 SQL 规则。
- 从 https://github.com/wagga40/Zircolite 拉取 `rules/rules_windows_generic.json` 和 `rules/rules_windows_builtin.json`
- 放到 `adapters/zircolite/rules/`，让 `run_zircolite` 加载它们
- `detection/__init__.py` 的 `_RULES` 字典（5 条写死 ID）改为按 `level` 映射：`critical/high → 0.80`，`medium → 0.70`，TA 取规则 `tags` 里的 `attack.txxxx`
- 镜像里 Zircolite 在 `/opt/zircolite`，`Dockerfile` 需要把规则文件 COPY 进去

**验证**：A 榜三场不退化；打印每场 `rule hits` 数，应从 ~300 涨到 1000+；观察候选池是否被淹没（候选数 > 1500 则 `medium` 规则不投票）。

### 步骤 5：构建并导出（15 分钟）
```bash
cd C:/Users/Admin/Desktop/0xMole
git add -A 参赛者初始Docker/submission_agent 参赛者初始Docker/scripts go_review demo/tests docs
git commit -m "v3: 父子关系罕见种子 + 加权置信度"
cd 参赛者初始Docker
docker build --platform linux/amd64 --build-arg MOLE_VERIFIED_TOKEN_LIMITS=1 -f Dockerfile -t 0xmole:v3 ..
docker save -o "$(cygpath -w ~/Desktop)/0xmole_v3.tar" 0xmole:v3
```
**提交前必须**：用 `0xmole:v3` 镜像（不挂载源码）跑一次 A1，确认 `review_attempts > 0`、分数 = 100。

---

## 3. 关键文件

| 文件 | 作用 | 本计划要改的 |
| --- | --- | --- |
| `detection/rarity.py` | 稀有度投票器（含父子关系规则） | 已改，验证 |
| `detection/sources.py` | sigma / xsource / burst 投票器 | 删后两个 |
| `agent/review.py` | `attach_votes` / `confidence` / `make_seed_hook` / `review_candidates` / `scenario_context` | 改 voters 列表和权重 |
| `detection/__init__.py` | `analyze()` 和 `_correlate()`，结构关联核心 | 不动 |
| `scoring/__init__.py` | `select_candidates()`，入选门槛 `MINIMUM_EVIDENCE=0.75` / `HIGH_CONFIDENCE=0.90` | 不动 |
| `runner.py` | 入口，两阶段 analyze + 模型复核循环 | 不动 |
| `go_review/cmd/mole-review/main.go` | 模型调用网关（容器内无 openai 库） | 不动 |
| `../demo/tests/test_detection.py` | 单测 | 步骤 1 可能要调 |

---

## 4. 常用命令

**单测**（43 个，必须全过）：
```bash
MSYS_NO_PATHCONV=1 docker run --rm --network none \
  -v "$(cygpath -w "$PWD/submission_agent"):/opt/contest/submission_agent:ro" \
  -v "$(cygpath -w "$PWD/../demo"):/opt/contest/demo:ro" -w /opt/contest \
  --entrypoint python 0xmole:v1 -m unittest \
  demo.tests.test_detection demo.tests.test_gateway demo.tests.test_linux_detection \
  demo.tests.test_windows demo.tests.test_data
```

**打分**（`<场景>` ∈ 下表左列，`<原始>` 是它的标签来源）：
```bash
python scoring/score_predictions_v2.py --gold data/train/<原始>/Label.json \
  --prediction "$(cygpath -w /tmp/verify/allout/<场景>/predict.json)"
```

| 场景目录名 | 标签 |
| --- | --- |
| `2024-05-30-apt28` | 同名 |
| `apt29-adfs` | 同名 |
| `uat4356` | 同名 |
| `PERTURBED-01` | `2024-05-30-apt28` |
| `PERTURBED-03` | `uat4356` |

五个场景的数据都在 `/tmp/verify/alldata/<场景>/`（Windows 路径 `C:/Users/Admin/AppData/Local/Temp/verify/alldata/`）。

---

## 5. 已知坑

- **Windows + Git Bash**：docker 挂载路径必须用 `cygpath -w` 并加 `MSYS_NO_PATHCONV=1`，否则路径被改写。
- **容器里没有 `openai` 库**：模型调用只能走 Go 网关二进制，不能直接 `import openai`。
- **glm-5.3-flash 的 `max_tokens` 必须 ≥ 4000**，批次 ≤ 10 条候选，否则思考耗尽返回空。
- **glm-5.3 在 cloudrouter 上需要单独的 key**（平台模型列表里有它，但我们本地只有 flash 的 key 能用）。
- **`analyze()` 内部 `add()` 新建的候选没有 `votes` 键**，`attach_votes` 和 `make_seed_hook` 里要用 `c.setdefault("votes", [])`，否则 `KeyError`。
- **不要在 A 榜上调阈值**：只有 3 个场景，调了就是过拟合。任何改动都要在扰动场景上同样验证。
- **`MOLE_VERIFIED_TOKEN_LIMITS`** 默认 0 时模型复核关闭；构建时用 `--build-arg MOLE_VERIFIED_TOKEN_LIMITS=1` 打开。
- API key 只能通过环境变量传，**不要写进任何文件或 commit**。

---

## 6. 如果时间不够

优先级：步骤 1 → 2 → 3 → 5。步骤 4 可以留到 v4。

如果今天步骤 3 验证通过，立即执行步骤 5 提交第一次；分数出来后再决定第二次交什么。

如果步骤 3 的 A2 没有改善，说明父子关系规则在完整管线里被别的逻辑压住了（最可能是 `confidence()` 权重或 `review_candidates` 的排序），先打印 A2 候选池里 `votes` 含 `rarity` 的攻击记录的 `confidence` 值，确认它们进了模型批次。
