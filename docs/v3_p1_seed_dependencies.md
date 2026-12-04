# P1 五场 seed 晋升依赖统计

冻结输入：`/tmp/verify/v3-p0-final.2IG0Nj/src/submission_agent`；脚本和逐条 JSON：`/tmp/verify/p1-a2-20261204/seed_dependencies.py`、`dependencies/*.json`；运行日志 `dependencies.log`。真实 Zircolite，`--network none`，0 模型调用、¥0，未改生产代码。

通过包装真实 make_seed_hook，比较调用前后的 score，记录原分 <0.82 且本次实际晋升至 0.82 的候选。检测结束后才连接标签；rarity 子类来自原投票器。日志时间包含额外归因统计，不能当作生产 runner 单场耗时。

| 场景 | 实际晋升 | gold / non-gold | 原 score | 晋升前来源 |
| --- | ---: | --- | --- | --- |
| A1 | 0 | 0 / 0 | — | — |
| A2 | 2 | 0 / 2 | 两条均 0.65 | 均为既有本地候选 |
| A3 | 0 | 0 / 0 | — | — |
| 扰动 A1 | 0 | 0 / 0 | — | — |
| 扰动 A3 | 0 | 0 / 0 | — | — |

A2 两条 ID 为 `pr-a920788fdefd6c4de06473d5`、`pr-dc565cf9568294c810633b51`，均仅父子关系 rarity + sigma(high EncodedCommand / medium service-shell)。票集 `rarity,sigma`；置信度 0.68，去掉 bonus 后 0.60，均超过 seed 阈值 0.55。两条启动晋升派生另三条 FP，详见 `v3_p1_a2_attribution.md`。

五场没有观察到 votes 新建候选实际晋升，没有 gold 依赖本次晋升。**这不证明未知 B 榜没有依赖，也不能把旧版 A3 消融分数下降归因于本快照的 seed 晋升。**

## 提议补丁（待快速审阅，未实施）

只限制本地 seed 的资格：`confidence >= SEED_CONFIDENCE` 之外，还要求晋升前 `score >= MINIMUM_EVIDENCE`。局部分不足本地入选线的候选保留原分、票、置信度和模型送审路径，不再仅靠纯票数变成关联 seed。不按规则名/标签 ID/命令/账户写排除名单，不改全局阈值、排序键、Top-150、批次和条件 (b)。

选择理由：按已有本地证据强度统一约束自动晋升，不把规则名称当恶意语义证据；五场只有 A2 的两条 FP 受直接影响。代价：未知场景中，原本仅靠票数获得本地 seed 资格的真实攻击将依赖模型复核，若未入 Top-150 或模型失败会漏召回；本补丁不声称消除此风险，也不声称原本高本地分就一定是独立证据。补丁后必须免费五场回归，随后模型诊断。

## 运行前置自检

当前执行进程的 OPENAI_API_KEY、OPENAI_BASE_URL、OPENAI_MODEL、MOLE_VERIFIED_TOKEN_LIMITS 均未设置（只检查存在性，不打印值）。冻结代码默认全局预算 ¥12，不能冒充 ≤¥1 硬限额。免费段继续，付费段不启动；其他 Agent 若有凭据，应通过获授权执行环境的安全注入机制提供，不经群聊、仓库、日志或镜像传递。
