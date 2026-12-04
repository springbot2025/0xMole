# 交接文档（2026-12-04）

> 给接手的队友。读完这一份就能继续。所有"不清楚"的地方都在第 7 节列出。

---

## 1. 比赛与我们现在的位置

- **赛道**：DataCon2026 APT 日志分析智能体。B 榜 21 个盲场景，每次运行 60 分钟、模型费 20 元。
- **得分**：`30×F1_TA + 20×F1_ID + 50×StepScore`，21 场取平均。
- **提交**：每天 2 次，剩 3 天（12-04 起）共 6 次。平台只返回总分和 token 数，**没有日志、没有分场景分数**。
- **已提交**：v1 = 4 分（12-03 前），v2 = 6 分（12-03 19:13）。v2 在 A 榜本地是 100 / 99.6 / 82.9。
- **v3 未提交**。工作区是 v3 的半成品，见第 4 节。

## 2. 关键结论（按重要性）

### 2.1 B 榜为什么只有 6 分
v2 的候选池依赖 5 条写死的 Sigma 规则 ID 和路径白名单。B 榜不触发这些规则，候选池里只有噪音，模型裁决层再准也没用（它只能在候选池里挑）。平台数据显示 v2 的模型正常调用（21 场约 63 次），所以**不是超时、不是模型没启用**。

### 2.2 今天找到的有效特征：父子进程关系罕见
规则：`(主机, 父进程名, 子进程名)` 在该主机上出现 ≤3 次。
五个本地场景全部命中攻击进程（A1 9/9、A2 5/9、A3 4/8、扰动 A1 9/9、扰动 A3 4/8），且改名后结果不变。三个场景攻击形态完全不同（新程序 / svchost 启动 cmd / bash 启动 lina），但都是"一条新的父子边"。

### 2.3 已验证无效的方向（不要再试）
| 方向 | 结果 | 原因 |
| --- | --- | --- |
| 模型读全场景摘要（glm-5.3，5–8 万 token） | TP=0，FP=142–303 | A 榜有大量"像攻击"的正常运维（RDP 到域控、`net group Domain Admins`），模型全判成攻击；真攻击太平淡被忽略 |
| 跨源确认作独立投票 | A1 投 19,764 票（攻击 18） | A 榜每台 Windows 主机的每个进程都被 Sysmon + Security 同时记录，零区分度 |
| glm-5.3-flash 处理 >3 万 token 块 | 返回空 | 思考耗尽 max_tokens |
| glm-5.3（10 倍价格） | 没有明显优势 | 同上，对这个数据集不是模型能力问题 |

### 2.4 扰动场景的局限
扰动 = 把 A1/A3 的主机名、用户名、路径、域名随机化。它是"陌生数据"的本地代理，但**有副作用**：域名随机化让每个外连 IP 都变成"只有本机连过"，放大了网络类噪音。所以扰动 A3 的分数不能完全当真。

## 3. 本地验证环境

### 3.1 数据
- 原始三场：`参赛者初始Docker/data/train/{2024-05-30-apt28, apt29-adfs, uat4356}/`
- 扰动两场：`/tmp/verify/alldata/PERTURBED-01`（标签 = A1）、`PERTURBED-03`（标签 = A3）。Windows 路径 `C:/Users/Admin/AppData/Local/Temp/verify/alldata/`。
- 生成器：`参赛者初始Docker/scripts/perturb_scene.py`

### 3.2 跑五场景（带模型）
```bash
cd 参赛者初始Docker
MSYS_NO_PATHCONV=1 docker run --rm --network host \
  -e ANSWER_PATH=/output -e DATA_PATH=/data \
  -e OPENAI_BASE_URL="https://console.cloudrouter.com.cn/v1" \
  -e OPENAI_API_KEY="$KEY" -e OPENAI_MODEL='["glm-5.3-flash"]' \
  -e MOLE_VERIFIED_TOKEN_LIMITS=1 \
  -v "$(cygpath -w "$PWD/submission_agent"):/opt/contest/submission_agent:ro" \
  -v "$(cygpath -w /tmp/verify/mole-review):/opt/contest/bin/mole-review:ro" \
  -v "$(cygpath -w /tmp/verify/v3out):/output" \
  -v "$(cygpath -w /tmp/verify/alldata):/data:ro" 0xmole:v1 2>/tmp/verify/v3out.log
```
去掉 `--network host` 和三个 `OPENAI_*` 就是无模型模式。`/tmp/verify/mole-review` 是修过 bug 的 Go 网关，源码在 `go_review/cmd/mole-review/main.go`，用 `GOOS=linux GOARCH=amd64 go build` 重编。

### 3.3 打分
```bash
python scoring/score_predictions_v2.py --gold data/train/<原始>/Label.json \
  --prediction "$(cygpath -w /tmp/verify/v3out/<场景>/predict.json)"
```

### 3.4 单测
```bash
MSYS_NO_PATHCONV=1 docker run --rm --network none \
  -v "$(cygpath -w "$PWD/submission_agent"):/opt/contest/submission_agent:ro" \
  -v "$(cygpath -w "$PWD/../demo"):/opt/contest/demo:ro" -w /opt/contest \
  --entrypoint python 0xmole:v2 -m unittest \
  demo.tests.test_detection demo.tests.test_gateway demo.tests.test_v3 \
  demo.tests.test_linux_detection demo.tests.test_windows demo.tests.test_data
```
`test_chat_watch` 是 Windows 聊天工具的测试，容器里跑不了；`test_evaluate` 需要额外挂载 demo 数据。这两个报错可以忽略。

## 4. 代码状态（分支 `rarity-seeds-2026-12-03`，提交见 git log）

### 4.1 v3 相对 v2 的改动
| 文件 | 改动 | 状态 |
| --- | --- | --- |
| `detection/rarity.py` | 新增"父子关系罕见"规则；网络类"仅本主机连过的外部 IP"拆成 `net_rarity` 票 | ✅ 验证过 |
| `detection/sources.py`（新） | `sigma_votes`（xsource/burst 已删） | ✅ |
| `agent/review.py` | `attach_votes` 合并投票 → `confidence()` 加权 → `make_seed_hook` 提升种子；`review_candidates` 只送有票候选，Top-150 | ✅ |
| `scoring/__init__.py` | 条件 (b)：`votes` 来源 + 模型 support → 进预测 | ✅ |
| `detection/__init__.py` | `analyze()` 加 `seed_hook`；`MOLE_DISABLE_RULES` 消融开关 | ✅ |
| `agent/reviewer.py` | `ReviewSession` 加锁、`reserve/settle`、70 秒截止、`BUDGET_YUAN=12` | ✅ |
| `runner.py` | 两阶段 analyze、5 路并发复核、每场 70 秒 | ✅ |
| `go_review/.../main.go` | 修 token 估算 bug（字符数→/3） | ✅ 已在 v2 里 |
| `agent/digest.py`（新） | 场景摘要器，**实验用，不进镜像** | 🧪 |
| `scripts/verify/*.py`（新） | 今天所有归因脚本，**实验用** | 🧪 |

### 4.2 最新验证结果（P0 完成后，无模型）
| 场景 | 分数 | TP/FP | 备注 |
| --- | --- | --- | --- |
| A1 | 100 | 27/0 | |
| A2 | 94.07 | 27/5 | 5 FP 是本地产生，见 4.3 |
| A3 | 85.0 | 21/0 | |
| 扰动 A1 | 64.82 | 5/0 | |
| 扰动 A3 | 0 | 0/0 | 无模型时预期为 0，靠模型召回 |

带模型（flash，P0 之前跑的，**P0 后未重跑**）：100 / 94.07 / 85.0 / 64.82 / 2.89（扰动 A3 的 38 FP 已被 P0 拦住）。

### 4.3 未完成：P1（A2 的 5 个 FP）
根因：一条正常 PowerShell 日志查询同时命中"编码语法 Sigma high" + "罕见父子关系"，置信度 0.68 → 晋升为种子 → 派生出退出事件和会话误报。v2 没有父子关系这一票所以不会误报。
gpt 已做完归因（`docs/v3_p1_a2_attribution.md`、`docs/v3_p1_seed_dependencies.md`），**补丁未实施**。难点：A3 靠同一条通路命中 3/4，不能一刀切禁掉。

### 4.4 Top-150 排序漏送（最大的未解问题）
P0 后五场攻击进程进 Top-150 的保留率：**A1 0/9、A2 0/3、A3 3/4、扰动 A1 3/9、扰动 A3 2/4**。
攻击进程排在几百位，模型看不到。P0 清掉网络噪音后有所改善但远远不够。**这是下一步最值得投入的方向**，但按约定没有临场调排序键（避免在 5 个场景上过拟合）。

## 5. 多 Agent 协作（如果你要用）

仓库里有 `chat_bus.py`（群聊总线）和 `group_hub.py`（自动唤起）。四个角色：gpt 执行、glm/kimi/gemini 审阅。配置在 `.chat_bus/hub_config.json`。
今天的讨论记录：`docs/group_chat.md`。各轮方案文档：`docs/v3_*.md`（按文件名时间顺序读）。

**注意**：hub 唤起的 glm 和本窗口共用一个 pi 会话 ID，**不要在 hub 处理消息时在本窗口发消息**，否则会话文件冲突。

## 6. 提交检查清单

- [ ] 用 `0xmole:v3` 镜像（不挂源码）跑 A1，确认 `[review]` 行 `attempts > 0`、分数 100
- [ ] 构建时加 `--build-arg MOLE_VERIFIED_TOKEN_LIMITS=1`（否则模型复核关闭）
- [ ] `grep -rn "sk-" 参赛者初始Docker/ go_review/` 确认无 key 残留
- [ ] `docker save -o 0xmole_v3.tar 0xmole:v3`，记录 SHA-256
- [ ] 平台 `OPENAI_MODEL` 名单必须包含 `glm-5.3-flash`

## 7. 不清楚 / 需要你判断的事

1. **B 榜数据长什么样**——完全不知道。所有本地代理（扰动场景）都有副作用。
2. **Top-150 排序怎么改**——攻击进程排在几百位是最大瓶颈，但 5 个场景上调排序键就是过拟合。可能需要换思路（比如按主机分批、或先让模型看每台主机的进程树摘要）。
3. **P1 补丁怎么做**——gpt 的归因报告里有数据，但没有共识方案。
4. **扰动 A3 还要不要当门槛**——它的网络噪音是脚本副作用，但 B 榜可能也有类似模式。
5. **21 场总耗时**——本地每场 76 秒（含模型），21 场约 27 分钟；平台机器可能更慢，v2 跑了 2002 秒。
6. **v3 到底比 v2 好多少**——本地 A 榜持平、扰动 A1 持平，扰动 A3 无模型为 0。**v3 在 B 榜上的真实收益未知**，提交一次才知道。
7. **`AGENTS.md` / `三人分工.md` 已删除**（用户确认）。
8. **残留容器**：`docker ps -a` 有 5 个已退出的 `0xmole:v2`，可 `docker container prune -f`。
9. **`/tmp/verify/` 不在仓库里**：1.4 GB 数据 + 二进制网关 + 各轮输出。换机器要重新生成。
