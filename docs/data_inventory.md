# 训练附件数据与证据接口

| 场景 | 文件 | JSONL | XML | 文本 | Bash history | 索引与导入记录 | 解析失败 | 全流程耗时 | 峰值 RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A1 | 35 | 226,376 | 167,133 | 15,986 | 0 | 409,495 / 409,495 | 0 | 43.40 s | 1.08 GiB |
| A2 | 39 | 117,419 | 84,138 | 7,088 | 464 | 209,109 / 209,109 | 0 | 19.28 s | 0.56 GiB |
| A3 | 38 | 171,599 | 125,205 | 14,814 | 681 | 312,299 / 312,299 | 0 | 26.78 s | 0.82 GiB |

实测包含官方索引读取、字段映射、SQLite 写入、真实 Zircolite 4.0.1 和本地输出，模型费用为 0。三份数据中的时间均能映射到 UTC。A1 时间范围为 2023-12-29 至 2024-01-01，A2 为 2024-05-29 至 05-31，A3 为 2023-12-30 至 2024-01-02。Zircolite 在三份数据上均完成实际运行，返回证据全部可回连当前场景的原始 ID。

`Label_Index.json` 的键是物理证据 ID。读取使用官方的 1 基定位规则，XML 按 Event 序号，Bash history 按命令块，JSONL、Syslog 和 Web 按行。数据库保留原记录、文件和位置。重复位置引用可由 `evidence_ids_at(filepath, linenumber)` 合并呈现，原始 ID 均可独立查询。

| 来源 | 检测与关联字段 |
| --- | --- |
| ECar | `object/action`、`ProcessGuid`、`ParentProcessGuid`、`ProcessId`、`User`、`SessionId`、`LogonId`、源和目的地址。FLOW 的 `actorID` 映射到发起进程，`objectID` 保留连接自身 ID。 |
| Windows | XML System 及 EventData、主机、账户/SID、登录 ID、进程 ID 与来源事件。Security 4688 将新进程 PID 与创建者 PID 分开。 |
| Zeek | `Sensor`、`ZeekType`、五元组、`uid`、文件与证书 FUID。保留 `conn_uids`、`cert_chain_fuids`、`uids`、`fuids` 等数组。 |
| Syslog / Web / Bash | 时间、主机、应用、会话和账户，以及请求或命令正文。 |

通过 `submission_agent.data_pipeline.EventRepository(db_path)` 可调用 `get_by_physical_id(id)` 读取规范化事件，调用 `get_evidence(id)` 回溯原记录。`search(hostname=..., process_key=..., start=..., end=..., entity=(kind, key))` 支持组合查询，起止时间按标准 UTC 字符串比较。会话、登录和 Zeek 键分别带主机或传感器作用域。每个数据库对应一个场景。

## 已知限制

- 采集器日志按传感器定位，缺少端点主机名是正常情况。ECar 和 Syslog 使用事件内主机名，Windows XML 可能提供 FQDN。跨源关联需要按日志目录判断短名与 FQDN 是否指向同一主机。
- 数据索引保留会话值和父子关系，进程复用、身份合并、会话有效期和行为去重由关联模块判断。
- 解析失败的物理位置可在 `load_errors` 查询。无明确时区的记录保留原值，规范化时间为空。
