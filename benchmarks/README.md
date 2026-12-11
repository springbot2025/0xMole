# 公开 APT 日志盲评

公开数据集的原始记录会转换为 0xMole 支持的 XML、JSONL 或文本。每个数据集分为 `blind/<场景>/{data,Label_Index.json}` 和 `truth/<场景>.json`。检测镜像只能读取前者。检测关闭网络，评分进程按原始证据 ID 做交集。

- **OTRF APT29 Day 1** 是公开演习的 Windows 主机日志。按 UTC 毫秒、主机、通道和 Event ID 对齐另一份公开调查时间线。其余事件未判定。该组可报告确认记录的命中和漏报，无法估计误报率。 [原始日志](https://github.com/OTRF/Security-Datasets/tree/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/compound/apt29/day1)
- **Windows-APT 2025** 保留 16 个时段的 Windows 原始字段，用 Caldera 代理的子进程作正代理，用 Wazuh 盘点和特定 OneDrive 调用作负代理。原始数据没有逐行攻击真值，其他记录未判定。 [数据集与论文](https://data.mendeley.com/datasets/b8fmtzvpy8/3)
- **Linux APT Dataset 2024** 使用三个分片里能适配的审计、文件和 Web 记录，按 Wazuh 是否标了 MITRE 技术作代理。标签也可能覆盖日常运维，按来源单独看结果。 [公开数据](https://doi.org/10.5281/zenodo.10685642)

在工程根目录执行，输出目录每次选一个新路径。

```powershell
python benchmarks/evaluate.py .local-output/public-benchmark/otrf .local-output/public-benchmark/otrf-rerun --image 0xmole:local
```

对 Windows 和 Linux 将输入目录分别换成 `windows_apt` 和 `linux_apt`。输出的 `metrics.json` 包含镜像 ID、逐场记录计数、命中和漏报/误报 ID，以及对首个镜像的逐条变化。未判定记录单独计数。

可以重复指定 `--image` 来比较多个本地镜像。
