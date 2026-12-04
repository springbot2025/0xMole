# 多路投票候选生成方案

> 目标：在不依赖任何 A 榜具体值的前提下，为每个场景产生可靠的攻击候选，交由本地结构关联和模型裁决。
> 背景：平台首版 4 分。根因是候选种子完全依赖 5 条写死的 Sigma 规则 ID 和路径白名单，B 榜不触发则整条链路停摆。
> 当前基线（`0xmole:v2`）：A 榜 100 / 99.6 / 82.9，扰动场景 63.7 / 59.7。

## 1 设计原则

1. **每一路只投"是/否"票，不打分。** 分数会叠加噪音，投票不会。
2. **跨源确认是硬票。** 两个独立日志源记录同一进程/连接是客观事实，不是启发式。
3. **任何一路单独失效都不能让场景归零。** 四路互相独立，B 榜哪一路失效都有其余兜底。
4. **现有高置信路径（≥0.90 结构关联）不动。** 它是 A 榜 100 分的保障。
5. **模型看到的是"哪几路同意、各自理由"，不是分数。** 信息量更大，判断更准。

## 2 四路投票器

| 路 | 名称 | 判定 | 实现 | 抓什么 |
| --- | --- | --- | --- | --- |
| #5 | `sigma` | Zircolite 命中 **完整规则集**，按 `level` 分级 | 构建时下载官方 200+ 条 SQL 规则；`critical/high`=强票，`medium`=普通票；TA 取规则 `tags` 里的 `attack.txxxx` | 一切有公开规则的攻击手法 |
| #2 | `xsource` | 同一进程启动 / 退出被 **≥2 个日志源**记录（Sysmon + Security + eCAR） | 对所有 `process`/`process_exit` 事件按 `(host, pid, image, ±2s)` 聚类，来源数 ≥2 | 攻击者工具与系统进程一样会被多源记录 |
| #1 | `rarity` | 场景内罕见：镜像在本主机 ≤3 次 / 仅本主机连过的外部 IP / 写入即执行 / 账户新登录来源 | 已实现（`detection/rarity.py`），去掉 systemd/cron/root 启动的系统工具 | 投放的新工具、新 C2 |
| #3 | `burst` | `(host, account)` 的 10 分钟窗口内进程启动数 **> 该主机基线 P95 × 3 且 ≥ 8** | 排除服务账户（SYSTEM、root、`*$`、`local service`）；只在交互账户上计 | 用系统工具（lolbins）发起的密集操作 |

## 3 候选合并与入选规则

```
每条记录 → votes: {sigma, xsource, rarity, burst}  （各自附带 reason）
                   ↓
预选（任一满足即进入预测，不经模型）：
  A. xsource ∧ 另一路同意
  B. ≥3 路同意
  C. 现有结构关联 ≥0.90（不变）
                   ↓
其余有 ≥1 票的候选 → 模型裁决（每批 ≤10 条，附 votes 与各路理由）
                   ↓
模型 support ∧ ≥2 路同意 → 进入预测
```

`votes` 同时写入 `candidate["votes"]` 和 `candidate["reasons"]`，模型批次格式：

```json
{"candidate_id":"pr-…","summary":"…",
 "votes":["rarity","burst"],
 "vote_reasons":{"rarity":"本主机罕见程序 lina（共 2 次），由 bash 启动","burst":"同账户 10 分钟内启动 12 个进程（基线 P95=3）"},
 "linked_evidence":{"summary":"…"}}
```

## 4 评分映射

| 条件 | 分数 | 说明 |
| --- | --- | --- |
| 现有结构关联（C） | 原分数（0.76–0.94） | 不变 |
| A：xsource + 另一路 | 0.80 | 预选 |
| B：≥3 路 | 0.80 | 预选 |
| 模型 support + ≥2 路 | 0.76 | 进预测 |
| 单路（任一） | ≤0.70 | 只进候选池，供模型审 |

## 5 改动清单

| 文件 | 改动 | 行数 |
| --- | --- | --- |
| `detection/sources.py`（新） | `xsource_votes`、`sigma_votes`、`burst_votes` 三个函数，签名统一 `(events, hits) → {pid: [(vote, reason, tactic)]}` | ~120 |
| `detection/rarity.py` | 输出改成同样的票格式；`COMMON_IMAGES` 加 systemd 定时工具 | ~10 |
| `agent/review.py` | `attach_rarity_seeds` → `attach_votes`，合并四路，按 A/B 规则预选 | ~40 |
| `scoring/__init__.py` | `select_candidates` 读 `votes` 实现 A/B | ~10 |
| `adapters/zircolite/rules/` | 构建时下载 Zircolite 官方 SQL 规则集；`_RULES` 改为按 `level`/`tags` 映射 | ~30 |
| `Dockerfile` | 下载规则文件到 `/opt/zircolite/rules/` | ~3 |
| `demo/tests/` | 每个投票器一个单测（正常运维不投票、攻击模式投票） | ~60 |

## 6 验证

| 场景 | 看什么 | 通过标准 |
| --- | --- | --- |
| A1 / A2 / A3 | 不退化 | ≥ 100 / 99 / 82 |
| 扰动 A1 / A3 | 找回能力 | ≥ 63 / 60，目标 75+ |
| 扰动 A3 候选池 | 四路各自命中 | 每路单独至少命中 2 条攻击，至少一条攻击被 ≥2 路同时命中 |
| 耗时 | 四路投票开销 | 每场 < 10 秒 |
| 模型费用 | 21 场 | < ¥0.5 |

## 7 执行顺序

1. `xsource` + `sigma`（最可靠、改动最小）→ 验证扰动 A3
2. 接入完整 Sigma 规则集 → 验证三场 + 扰动
3. `burst` → 验证
4. 模型批次带 votes → 五场景全量验证
5. 构建 `0xmole:v3`，导出 tar
