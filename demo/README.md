# 0xMole 最小命令行 demo

演示八条合成日志如何转换成官方结构的预测，并在终端逐步显示可核验的证据依据。演示阈值未经训练集校准，不代表比赛效果；输入中的命令只是字符串，程序不执行它们。

## 一分钟运行

在仓库根执行，无额外 Python 依赖：

```bash
python3 -m demo
```

未安装 Zircolite 时会明确提示 `unavailable`，使用 Python 补充检测。模型默认关闭，无模型费用。

构建并运行真实 Go/Eino 编排，使用模拟模型响应：

```bash
cd go_review
go build -o bin/mole-review ./cmd/mole-review
cd ..
python3 -m demo --review mock
```

首次构建需要网络下载 `go.mod` / `go.sum` 固定的依赖。`mock` 表示 Go 二进制及 Eino 链实际运行，模型响应是模拟数据；它不等于真实模型研判。

## 输入与预期输出

`demo/sample/SYNTHETIC/` 包含 `Label_Index.json` 和八条 JSONL。真实附件读取直接复用官方 runner 的记录定位函数，增加少量字段适配，已覆盖本次 A1 使用的 JSONL、Windows XML 和文本；不代表已实现所有来源的攻击检测。

| ID 后三位 | 合成内容 | 演示结果 |
| --- | --- | --- |
| 001 | PowerShell EncodedCommand | 规则命中，高置信入选 |
| 002 | 001 同主机、同进程的网络活动 | 关联并提供新增 Action 证据 |
| 003 | PowerShell DownloadString | 规则命中，高置信入选 |
| 004 | 003 同主机、同进程的网络活动 | 关联并提供新增 Action 证据 |
| 005 | 普通 PowerShell Get-Date | 不因 PowerShell 名称就命中 |
| 006 | 普通 notepad 进程 | 不入选 |
| 007 | 正常进程的网络活动 | 不入选 |
| 008 | 另一主机复用 001 的进程 GUID | 不跨主机错误关联 |

```json
{
  "ta_physical_ids": {
    "TA0002": ["pr-demo-001", "pr-demo-003"]
  },
  "physical_id_set": ["pr-demo-001", "pr-demo-002", "pr-demo-003", "pr-demo-004"]
}
```

两条进程执行记录提供 TA0002 证据；网络记录不因有连接就被标为 TA0011。Action 是观测行为的聚合，不是真值攻击步骤。

输出目录：

```text
demo/output/
├── answers/
│   ├── SYNTHETIC/predict.json  # 严格两个顶层字段，ID 校验通过
│   └── done.txt                # 全场景成功后创建的零字节标志
└── diagnostics/SYNTHETIC/
    ├── analysis.json           # 总量、来源统计、采样记录、规则与选择依据
    └── events.sqlite           # 原始 ID、文件、行号、原文与实体索引
```

终端的“依据”是可检查的规则和证据摘要，不包含模型内部推理。模拟模型不会新增检测结论。

SQLite 和 Zircolite 的工作文件按场景放在 `/tmp/0xmole/` 下。本地 demo 将已关闭的 SQLite 移到 `diagnostics/`，供离线证据回溯。

## A1 附件运行与评分

从仓库根执行，规则与阈值保持不变，模型关闭。`--limit` 只限制展示样例，不限制分析记录数；完整原文保留在 SQLite，不在报告中重复复制几十万条记录。

```bash
A1_DIR=4f8a38734d7af17dd51d910975e83d19_913717428650687608_m/train/A1
python3 -m demo --input "$A1_DIR" --output demo/output/a1 \
  --zircolite required --engine-timeout 180 --review off --limit 8
python3 -m demo.evaluate --gold "$A1_DIR/Label.json" \
  --prediction demo/output/a1/answers/A1/predict.json \
  --index "$A1_DIR/Label_Index.json" --output demo/output/a1/evaluation.json
```

读取层复用附件官方 `_iter_index`、`_resolve_data_path`、`_record_at`，按文件释放缓存；XML 字段使用标准库 ElementTree 提取，ECar/Zeek 只做所需的短映射。离线评估直接调用官方 `score_submission`，标签不会进入推理程序；报告记录评分器和规则的 SHA256。

早期两条 PowerShell 规则的基线处理了 A1 全部 409,495 条记录，耗时约 29.3 秒，峰值内存约 1.01 GiB，模型费用为零。基线预测 30 条、命中 0 条、漏报 21 条，步骤覆盖 0/6，总分 0/100。21 条真值均可从 SQLite 回溯，其中 ECar 15 条、Syslog 2 条、Zeek 4 条。

运行产物在 `demo/output/a1/`：`evaluation.json` 为官方评分，`error_analysis.json` 为离线错例诊断，`trace.txt` 为实际执行轨迹，`resources.txt` 为耗时和内存记录。

## 真实主检测与故障降级

规则位于 `参赛者初始Docker/submission_agent/adapters/zircolite/rules/`。`demo_sigma.yml` 是 Sigma 源规则，`demo_zircolite.json` 是 Zircolite 使用的预编译规则。

已在本机验证真实 Zircolite 4.0.1。其他环境首次安装时执行安装脚本，仅使用被忽略的 `demo/.tools/`，固定源码 commit 和依赖：

```bash
sh demo/setup_zircolite.sh
python3 -m demo --zircolite required --review mock
```

`required` 模式只有真实引擎成功才继续，避免把降级结果当成主引擎结果。默认 `auto` 模式允许失败降级；`--zircolite off` 明确演示 Python 检测。

适配器自动发现本地安装，传入规范化 JSONL，使用 `molephysicalid` 回连原始 ID（Zircolite 会移除字段名下划线）；参数与返回已由真实 CLI 验证。原始数据不改写。

## 接入真实模型

```bash
export OPENAI_BASE_URL='http://your-internal-gateway/v1'
export OPENAI_API_KEY='your-task-key'
export OPENAI_MODEL='["deepseek-v4.1-flash"]'
# 仅在实际确认网关的完整计费 token 上限后设置；本 demo 不替代网关验证。
export MOLE_VERIFIED_TOKEN_LIMITS=1
python3 -m demo --review live
```

正式模型固定 deepseek-v4.1-flash / none。Python 管理全局费用账本，每次预留 0.032 元，新请求准入线 2.40 元；每场一次调用，无自动重试，20 秒超时。用量未知时保留预扣，复核失败时沿用本地结果。SDK 未参与网关调用，Go 的 HTTP 客户端通过 Eino Lambda 执行一次请求。

命令行和提交入口使用同一复核候选，只发送最多六条达到证据门槛的中置信候选。若返回内容无效但用量完整，按实际用量结算并沿用本地结果。网关报告超限时，后续场景停用复核。

模型只看到有限候选、上下文与已有 ID。Go 负责调用与 JSON 解析，Python 在一个边界统一检查返回编号、证据、TA 和用量，不在每层重复校验。模型不能删除高置信必选项。真实网关未在此 demo 交付时调用，模型效果和正式平台计费仍需在实际环境验证。

## 测试与实现入口

```bash
python3 -m unittest discover -s demo/tests -t . -v
cd go_review
go test ./...
go vet ./...
```

测试覆盖原始 ID 回溯、越界路径、行号、正常命令反例、跨主机关联、时间窗口、Action 去重、高置信保留、TA 独立输出、未知模型 ID 拒绝、网关 429 不重试、缺失用量保留预算、失败不残留完成标志。真实 Eino HTTP 边界使用本地假网关测试，不产生付费请求。

运行代码统一放在 `参赛者初始Docker/submission_agent/` 下。A 维护 `data_pipeline/` 和 `adapters/zircolite/`，B 维护 `detection/`、`correlation/` 和 `scoring/`，C 维护 `agent/`、`submission/`、`runner.py` 及仓库根的 `go_review/`。

`python3 -m demo` 复用同一套检测模块，保留本地诊断入口。容器构建和训练验证命令见[提交工程 README](../参赛者初始Docker/README.md)。
