# v3 验证记录

按 `docs/v3_final_scope.md` 执行。步骤 1 通过，**步骤 2 未达标，停止后续验证；未构建或提交 `0xmole:v3`**。

## 步骤 1：单测与集成测试

`python -m unittest discover -s demo/tests -t . -v`：68 项全部通过，无跳过。使用 `0xmole:v2` 的运行环境，挂载当前源码和从当前 Go 源码构建的 reviewer，覆盖真实 Zircolite、Go/Eino 本地 HTTP stub、并发预算、70 秒截止和 21 场调度 mock。没有调用付费网关。

## 步骤 2：无模型五场景回归

容器使用 `0xmole:v2` 提供 Python 和 Zircolite，挂载当前 `submission_agent`，`--network none`，`MOLE_VERIFIED_TOKEN_LIMITS=0`、`MOLE_DISABLE_RULES=0`、`MOLE_RARITY=1`。输入为 `/tmp/verify/alldata` 的五场样本。标签未挂入容器，退出后才通过 `score_predictions_v2.py` 评分。

| 场景 | 得分 | 门槛 | 用时 | ID TP | ID FP | ID FN |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A1 `2024-05-30-apt28` | 54.39 | 100 | 26.23 s | 27 | 101 | 0 |
| A2 `apt29-adfs` | 53.48 | 95 | 37.29 s | 27 | 107 | 0 |
| A3 `uat4356` | 50.85 | 82 | 55.64 s | 21 | 40 | 0 |
| 扰动 A1 `PERTURBED-01` | 40.26 | 60 | 25.95 s | 9 | 90 | 18 |
| 扰动 A3 `PERTURBED-03` | 0.00 | 55 | 59.36 s | 0 | 122 | 21 |

五场耗时均小于 95 秒且成功写出预测和 `done.txt`，Zircolite 均实际运行，`review_attempts=0`、费用 ¥0。五场分数均未过线。A 榜三场物理 ID 全召回，但误报较多；扰动 A3 无正确物理 ID。无模型运行不会触发条件 (b)；后续若获准排查，先检查哪些候选在本地被加权置信度或关联逻辑晋升，不用标签调整排序键。

未执行步骤 2b（消融）、2c（真实场景 Top-150）、3（flash）或 5（v3 镜像回归）。预测保留于 `/tmp/verify/v3-nomodel.BRVAxj`。
