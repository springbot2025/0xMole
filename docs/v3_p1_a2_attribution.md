# P1：A2 五条本地 FP 只读归因

## 方法与边界

使用冻结 P0 快照 `/tmp/verify/v3-p0-final.2IG0Nj/src/submission_agent`，对照 Git HEAD `0953bcb6e4ce25f33a004603e4207a4c4205f753` 的 v2 源码。同一批事件、同一次真实 Zircolite 命中，分别运行 v2、P0、当前无投票关联、仅复制票不晋升四种管线；全部检测结束后才连接标签。容器 `--network none`，禁用模型，费用 ¥0。未修改检测源码、排序、阈值或规则。

产物：`C:/Users/Admin/AppData/Local/Temp/verify/p1-a2-20261204/`（对应 Bash `/tmp/verify/p1-a2-20261204/`），含 `audit.py`、`audit.log`、`a2-attribution.json`、v2 导出源码及 P0 源码哈希清单。JSON 包含每条 FP 的 source/score/votes/confidence/action_id、原始事件、命中规则、证据关联及各管线候选状态。`computed_confidence` 是离线按当前公式重算，仅作诊断，不等同于生产中保存的 confidence，也未用于选择。

## 对照结果

| 管线 | ID TP | ID FP | ID FN |
| --- | ---: | ---: | ---: |
| v2 HEAD | 27 | 0 | 0 |
| 冻结 P0 | 27 | 5 | 0 |
| 当前本地关联，不附票/不晋升 | 27 | 0 | 0 |
| 附票但禁止 seed 晋升 | 27 | 0 | 0 |

P0 比 v2 仅新增以下五条 ID，未丢失原有 ID。禁止晋升是本次离线归因对照，不是生产修复方案，也不能据此宣称五场不会回退。

## 五条 FP 与共因

| physical_id | 类型 | P0 source | score | 保存的 confidence | 成因 |
| --- | --- | --- | ---: | ---: | --- |
| `pr-a920788fdefd6c4de06473d5` | process / ecar | zircolite | 0.82 | 0.68 | 高等级 Sigma + 父子关系 rarity 直接晋升 |
| `pr-dc565cf9568294c810633b51` | process / sysmon | zircolite | 0.82 | 0.68 | 同一次 PowerShell 启动的另一源记录，同上 |
| `pr-21ec65f3510e5046dc7b9e23` | process_exit | process_correlation | 0.79 | 0.2765 | 晋升进程派生的退出关联 |
| `pr-6aba14916c4d6c8f49ce9d5f` | process_exit | process_correlation | 0.79 | 0.2765 | 同一进程退出的另一源记录 |
| `pr-beae0748417985863807f499` | session | session_correlation | 0.82 | 0.287 | 晋升进程派生的先行登录会话 |

两条进程均为 WKS-HR-009 上 `svchost.exe -> powershell.exe`，同 PID 12692、同一编码命令，不是五个独立攻击动作。Base64 的 UTF-16LE 明文为：

```powershell
Get-EventLog -LogName Setup -Newest 25
```

两条进程同时命中：
- `4e450602-542e-409c-a71c-4ddde7103011`：Demo PowerShell EncodedCommand，**high**；
- `78567729-ccc2-4cbb-9f67-04b4c0983c05`：Windows Service Host Starts a Command Interpreter，medium；
- 本主机罕见父子关系 `svchost.exe → powershell.exe`（共 3 次）。

票集合为 `['rarity', 'sigma']`，sigma_level 保留 high。因此 confidence 为 `0.35 + 0.25 + 0.08 = 0.68`，超过 `SEED_CONFIDENCE=0.55`。原本 score=0.65 的候选被升至 0.82，既越过本地最低入选分 0.75，也成为关联扩张 seed，继而带入两条退出和一条会话。

**纠正此前猜测：不是 sigma_medium 单独被 0.70 model_minimum 放行。** 全程没有模型，没有条件 (b)；共因是对仅有编码语法、罕见父子关系的信号组合授予了本地 seed 资格。v2 中两个启动候选均为 0.65、未入选，三个派生候选不存在。

## 下一步建议（未执行）

若继续修复，应单独报批“仅语法级 Sigma + 进程 rarity 的本地晋升资格”：保留送审与召回路径，但在本地晋升时要求真正独立的行为/结构或命令语义证据；不要针对本条命令、账户或 ID 写白名单，不整体禁用 rarity、不修改全局阈值。具体资格定义需先检查其他四场依赖，再提出定点补丁及五场回归，不能直接将本次诊断性禁止晋升作为修复。

flash 暂未启动：本执行环境未发现 OPENAI_API_KEY/OPENAI_BASE_URL/OPENAI_MODEL 注入，且冻结代码的默认全局预算为 ¥12，并非用户要求的 ≤¥1 硬限额。仅凭用户授权不会把这两个前置条件视为已满足。
