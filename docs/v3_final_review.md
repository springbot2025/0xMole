# v3 最终范围审阅

> 针对 `docs/v3_final_scope.md`。结论：范围已收敛，可以进入实现；但“剩余每场预留 165 秒”不能按现有 runner 公式直接修改，否则第一场就会跳过 Zircolite 和模型复核。以下是执行时的最终修正，不再扩展 v3 功能。

## 1. 必须修正：全局预留 165 秒会使第一场没有处理时间

当前 `runner.py` 使用：

```python
deadline = reviewer.started + 55 * 60
reserve = 45 * (len(scenarios) - position)
remaining = int(deadline - loaded) - reserve
```

若按最终范围把 45 改成 165，21 场的第一场为：

```text
position = 1
reserve = 165 × 20 = 3300 秒 = 55 分钟
deadline - loaded ≈ 55 分钟 - 已加载时间
remaining < 0
```

结果是第一场直接跳过 Zircolite；复核检查中的 `deadline - reserve` 也同样已经到期。因此最终范围第 3 节“全局预留 165 秒/场”和第 4 节 runner 改动不能按字面实施。

### 执行时采用以下口径

1. 对**后续场景**只预留本地处理与输出所需时间，以实测 95 秒为基线，不为每个后续场景重复预留完整的当前复核窗口。
2. 当前场景复核上限为 70 秒，同时受全局复核截止和全局输出截止约束。
3. 每场实际复核窗口根据全局剩余时间动态缩短，保证后续场景至少有本地处理和输出时间。
4. 增加 21 场调度 mock 测试，至少断言：第一场不跳过 Zircolite；后续场景均有本地处理时间；模型超时不会阻止最终 `done.txt` 和预测写出。

换言之，165 秒是“本地 95 + 当前复核 70”的**单场总预算估算**，不是现有 `reserve` 公式里每个后续场次的固定预留值。

## 2. 并发任务必须在实际执行时计算剩余时间

如果一次性向五线程 executor 提交 15 个任务，排队任务的 `remaining` 不能在 runner 提交时提前计算，否则任务真正启动时使用的是过期超时。

实现时二选一：

- 最多维持 5 个在途任务，完成一个再提交一个；或
- 将截止检查与 `outer_timeout` 计算放入 worker 的实际执行起点，过期任务直接返回，不调用网关。

动态外层超时仍需传入 `subprocess.run`。`cancel_futures` 只负责取消尚未运行的任务，不能终止已经启动的子进程。

## 3. 条件 (b) 可以有意识保留，但不能声称它避免了纯 rarity 误报

最终范围拒绝 `model_minimum=0.35` 的理由是纯 rarity 模型误报会产生大量 FP；但新条件：

```text
source == "votes" 且 model_support 且 decision == "support"
```

对 `score=0、confidence=0.35、votes=["rarity"]` 的候选同样会在模型 support 后直接入选。因此，就“纯 rarity + support 是否进入 physical_id_set”而言，它没有额外的本地精度保护，也会接受模型对孤立候选的 support 误报。

这不是必须再改方案的阻塞项，因为 v3 可以把它作为受控实验，最终由五场景回归判断。但执行和报告必须明确：

- 条件 (b) 是“模型可直接补充纯 rarity 候选”，不是“双证据确认”；
- 五场景报告必须单独统计条件 (b) 新增的 TP、FP、ID F1 和步骤精度；
- 若 A 榜或扰动场景因条件 (b) 增加误报并低于既定门槛，按最终范围停止，不提交；
- `decision` 应从已校验的 `c["review"]["decision"]` 读取，不依赖一个目前不存在的顶层 `c["decision"]` 字段。

另有一处文字修正：物理 ID F1 的直接权重是 20%，不是 70%；70% 只能理解为 ID F1 与 StepScore 合计可能受到误报影响，不能写成 `P_ID` 自身占 70%。

## 4. 其余范围同意按最终文档执行

- 删除 xsource / burst，rarity 权重 0.35；
- Top-150 固定排序，不用标签调排序键；
- 70 秒复核硬截止，无额外 80 秒尾巴；
- `ReviewSession` 锁内预留/结算、锁外调用，删除旧记账；
- votes + support 的补充路径及对应单测；
- v2 来源不可被模型排除，votes 来源可排除；
- 正式默认 GLM-5.3-flash，GLM-5.3 只做对照；
- `MOLE_DISABLE_RULES=1` 仅作为本地消融报告，不把它解释为真正的 B 榜分数下限；
- 任一验证门槛不通过则停止，不提交。

完成第 1、2 项调度修正后，同意以 `v3_final_scope.md` 为最终范围开始编码，不需要再进行方案扩展。
