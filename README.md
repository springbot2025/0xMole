# 0xMole

0xMole 是一个离线安全日志分析工具。它关联 Windows、Linux 与 Zeek 日志中的事件，输出可回溯到原始记录的可疑活动和 MITRE ATT&CK 战术证据。默认使用本地规则和行为关联，可按需接入 OpenAI 兼容服务进行复核。

## 快速开始

需要 Docker。以下命令在仓库根目录运行，使用自带的合成日志。

```bash
docker build --platform linux/amd64 -t 0xmole:local .
mkdir -p .local-output
docker run --rm --network none -e DATA_PATH=/input -e ANSWER_PATH=/output --mount "type=bind,source=$PWD/examples,target=/input,readonly" --mount "type=bind,source=$PWD/.local-output,target=/output" 0xmole:local
```

PowerShell 中可先用 `New-Item -ItemType Directory -Force .local-output` 创建输出目录，再运行同样的 Docker 命令。结果在 `.local-output/synthetic/predict.json`，全部场景处理完毕时会生成 `.local-output/done.txt`。

也可以用 Python 3.12 或更新版本运行。安装后设置 `DATA_PATH` 和 `ANSWER_PATH`，再运行 `oxmole`。

```bash
python -m pip install .
DATA_PATH=examples ANSWER_PATH=.local-output oxmole
```

## 输入与输出

`DATA_PATH` 指向场景根目录。每个子目录需要一个 `Label_Index.json` 和一个 `data/` 目录。索引将记录 ID 映射到日志文件和记录序号，详见[日志格式](docs/log-format.md)。

`ANSWER_PATH` 指向输出根目录。每个场景的 `predict.json` 包含 `physical_id_set`（可疑记录 ID）和 `ta_physical_ids`（按 ATT&CK 战术归类的证据 ID）。如果启用模型复核，设置 `OPENAI_BASE_URL`、`OPENAI_API_KEY` 和 `OPENAI_MODEL`，并允许进程连接指定服务。`OPENAI_MODEL` 接受服务提供的模型名 JSON 数组。

## 开发与评估

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -q
```

- `oxmole/` 包含日志读取、检测规则、事件关联和复核逻辑。
- `tests/` 和 `examples/` 包含回归测试和合成日志示例。
- `evaluation/` 提供使用参考标签评估检测结果的命令行工具。
- `benchmarks/` 提供公开数据集适配器及[评估说明](benchmarks/README.md)。
- `scripts/` 提供本地评估与规则构建脚本。

第三方检测规则的来源及许可文件位于 `oxmole/open_rules_data/` 和 `oxmole/windows_open_data/`。
