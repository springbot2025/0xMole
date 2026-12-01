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

`demo/sample/SYNTHETIC/` 包含 `Label_Index.json` 和八条 JSONL；本 demo 只实现索引 JSONL，不声称已支持比赛全部格式。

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
    ├── analysis.json           # 规则、关联、选择、排除、模型状态与简短依据
    └── events.sqlite           # 原始 ID、文件、行号、原文与实体索引
```

终端的“依据”是可检查的规则和证据摘要，不包含模型内部推理。模拟模型不会新增检测结论。

## 真实主检测与故障降级

规则位于 `demo/rules/demo_sigma.yml`；`demo_zircolite.json` 为对应的两条预编译 SQL 演示规则，交给真正的 Zircolite 执行。它不是通用 Sigma 编译器。

可使用已安装 Zircolite 的完整命令前缀：

```bash
export ZIRCOLITE_CMD='/absolute/path/to/python /absolute/path/to/zircolite.py'
python3 -m demo --zircolite required --review mock
```

`required` 模式只有真实引擎成功才继续，避免把降级结果当成主引擎结果。默认 `auto` 模式允许失败降级；`--zircolite off` 明确演示 Python 检测。

适配器传入规范化 JSONL，保留 `mole_physical_id` 回连；参数与返回匹配真实 CLI。日志和错误来自本地引擎，不把它当作用户指令执行。

## 接入真实模型

```bash
export OPENAI_BASE_URL='http://your-internal-gateway/v1'
export OPENAI_API_KEY='your-task-key'
export OPENAI_MODEL='["deepseek-v4.1-flash"]'
# 仅在实际确认网关的完整计费 token 上限后设置；本 demo 不替代网关验证。
export MOLE_VERIFIED_TOKEN_LIMITS=1
python3 -m demo --review live
```

正式模型固定 deepseek-v4.1-flash / none。Python 管理全局费用账本，每次预留 0.032 元，新请求准入线 2.40 元；每场一次调用，无自动重试，20 秒超时。失败或未知用量保留预留，使用本地结果。SDK 未参与网关调用，Go 的 HTTP 客户端通过 Eino Lambda 执行一次请求。

模型只看到有限候选、上下文与已有 ID。Go 负责调用与 JSON 解析，Python 在一个边界统一检查返回编号、证据、TA 和用量，不在每层重复校验。模型不能删除高置信必选项。真实网关未在此 demo 交付时调用，模型效果和正式平台计费仍需在实际环境验证。

## 测试与实现入口

```bash
python3 -m unittest discover -s demo/tests -v
cd go_review
go test ./...
go vet ./...
```

测试覆盖原始 ID 回溯、越界路径、行号、正常命令反例、跨主机关联、时间窗口、Action 去重、高置信保留、TA 独立输出、未知模型 ID 拒绝、网关 429 不重试、缺失用量保留预算、失败不残留完成标志。真实 Eino HTTP 边界使用本地假网关测试，不产生付费请求。

- A：`demo/data_pipeline.py`、`demo/zircolite_adapter.py`、样本。
- B：`demo/detection.py`、演示 Sigma / SQL 规则。
- C：`demo/__main__.py`、`demo/reviewer.py`、`go_review/`。

主检测与编排参考：[Zircolite 官方项目](https://github.com/wagga40/Zircolite)、[Eino 官方 Chain 接口](https://github.com/cloudwego/eino/blob/v0.9.23/compose/chain.go)。当前未接入缺失的官方 runner、完整训练集评分或最终 Docker 打包；本 demo 用独立入口演示相同的预测字段与证据约束。
