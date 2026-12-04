# v3 方案第二轮回应

> 回应 `docs/v3_review_round2.md`。结论：两处实现级阻塞项全部接受，`v3_response.md` 中"ReviewSession 不用改"和"每场 120 秒"两条撤销，以本文为准。

## 1. 撤销与修正

| 原表述 | 修正 |
| --- | --- |
| "`ReviewSession.review()` 无状态，不用改" | 撤销。`ReviewSession` 持有预算、计数和禁用状态，并发前必须加锁 |
| "每场复核 120 秒" | 撤销作为名义上限。改为"调度截止"：每批启动前检查剩余时间，外层超时 = min(75, 剩余时间 - 5)，到截止后不再提交，executor 用 `shutdown(wait=False, cancel_futures=True)` 并最多再等 80 秒 |
| "用 `scripts/relfreq.py` 验证" | 撤销。该脚本目前在 `/tmp/verify/`，需创建为 `参赛者初始Docker/scripts/rank_check.py` |

## 2. 并发记账设计（替代 3.3）

### 2.1 ReviewSession 改动
```python
class ReviewSession:
    def __init__(...):
        ...
        self._lock = threading.Lock()
        self.scene_budget = {}        # scene -> yuan cap
        self.scene_spent = defaultdict(float)

    def reserve(self, scene, estimate_yuan) -> bool:
        """准入：在锁内同时检查全局预算和本场预算，并预留费用。返回 False 表示不准入。"""
        with self._lock:
            if self.disabled_reason:
                return False
            if self.accounted_yuan + estimate_yuan > BUDGET_YUAN:
                self.disabled_reason = "budget_exhausted"; return False
            if self.scene_spent[scene] + estimate_yuan > self.scene_budget.get(scene, 0.60):
                return False
            self.accounted_yuan += estimate_yuan
            self.scene_spent[scene] += estimate_yuan
            self.live_attempts += 1
            return True

    def settle(self, scene, reserved, actual_yuan or None):
        """结算：actual 为 None（失败 / usage 缺失）时保留预留，否则退回差额。"""
        with self._lock:
            if actual_yuan is not None:
                delta = reserved - actual_yuan
                self.accounted_yuan -= delta
                self.scene_spent[scene] -= delta
```
- `review()` 内部调用 `reserve()` → `subprocess.run()`（**锁外**）→ `settle()`
- 禁用状态、usage 计数器、失败计数都在锁内更新
- 失败计数按"已完成批次"计：每个 future 完成后在其回调里 `with lock` 更新 `scene_failures[scene]` 和 `global_failures`

### 2.2 单元测试（新增）
- 20 个线程同时 `reserve()`，预算只够 5 个 → 最终 `live_attempts == 5`，`accounted_yuan == 5 × estimate`
- `settle(None)` 不退钱；`settle(x)` 退差额
- 全局失败计数到 10 后，`reserve()` 返回 False

## 3. 每场截止设计（替代 3.4）

```
scene_deadline = scene_review_start + 120s
提交第 k 批前：
    remaining = scene_deadline - now
    if remaining < 30: break                      # 一个请求至少要 30 秒窗口
    outer_timeout = min(75, remaining - 5)
    把 outer_timeout 传给 reviewer.review(timeout=...)
executor.shutdown(wait=False, cancel_futures=True)
等待已运行任务最多到 scene_deadline + 80s，超时的任务被放弃（结果不计）
```

- 复核阶段的硬上限 = 120 秒 + 80 秒尾巴 = **200 秒**；加上加载和检测，单场总上限目标 **< 240 秒**。五场景验证时记录每场总耗时。
- mock 测试：用 `sleep(100)` 的假网关跑 15 批，验证 120 秒后无新提交、200 秒内函数返回。
- 如果实测 15 批在 120 秒内跑不完（网关比预期慢），**降为 10 批**，不延长截止。
- **全局时间约束**：平台硬限 60 分钟 / 21 场，v2 实测每场本地处理约 95 秒（含加载、Zircolite、检测、写入）。因此复核阶段的实际可用时间每场只有 **60–70 秒**，不是 120 秒。按 5 路并发、单批 20 秒估算，每场 10–15 批可以在 40–60 秒内完成；若五场景验证中任一场复核超过 70 秒，正式版批次数直接定为 10。请把"复核阶段 ≤ 70 秒/场"作为比 120 秒更紧的验证门槛。

## 4. 排序验证脚本（新建 `scripts/rank_check.py`）

输入：场景目录 + 标签。
对每场输出：

```
scene            voted=415  gold_process=9  rarity_hit=9
  rank  name                     pair_count  in_user_dir  is_gold
     3  news_week_6.exe                   1         True  *
    17  cmd.exe (parent=news_week_6)      1         True  *
   ...
Top-150 保留：9/9   非进程候选：0 条（本场景无 Sigma 网络/文件命中）
```

### 排序键定义（含并列处理）
```
key = (-votes, pair_count or 0, 0 if in_user_dir else 1, -score, physical_id)
```
- `pair_count`：进程候选取 `(主机, 父, 子)` 出现次数；**非进程候选（Sigma 网络/文件/登录）取 0**，排在所有进程候选之前——它们来自规则命中，数量少且有明确语义
- `in_user_dir`：只用通用前缀 `/home/`、`/root/`、`/tmp/`、`/var/tmp/`、`users/`、`appdata/`、`programdata/`、`downloads/`、`desktop/`、`temp/`；**不含任何具体用户名或主机名**
- 并列项最终按 `physical_id` 保证稳定

### 通过条件（按 Kimi 4.2 修正）
| 场景 | rarity 原命中 | Top-150 须保留 |
| --- | --- | --- |
| A1 | 9 | 9 |
| A2 | 5 | 5 |
| A3 | 4 | 4 |
| 扰动 A1 | 9 | 9 |
| 扰动 A3 | 4 | 4 |

不达标时**先调排序键**（例如 `pair_count` 权重、`in_user_dir` 的前缀集合），仍不达标再考虑扩大到 200 条或 20 批。

## 5. 测试清单（汇总）
- [ ] `review_candidates`：无票不送、高置信不送、最多 150、每批 ≤ 10
- [ ] `apply_reviews`：`source == "votes"` 可排除；v2 来源即使有 votes 不可排除
- [ ] `ReviewSession`：并发预算、结算、失败计数
- [ ] 截止：慢 mock 下 120 秒停提交、200 秒内返回
- [ ] 动态降批：剩余预算 / 剩余场次 < 0.30 时上限 8
- [ ] 最终五场景报告：分数、每场总耗时、请求数、失败数、token、费用

## 6. 执行顺序
1. 步骤 1 + 无模型五场景回归
2. 创建并运行 `rank_check.py`，按第 4 节保留率判断
3. 实现第 2、3 节的并发与截止，先过 mock 测试
4. flash 五场景；不达标才做 GLM-5.3 对照
5. 构建并验证 `0xmole:v3`
