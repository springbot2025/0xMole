"""Indexed input reader from the DataCon starter."""

import json
import re
from pathlib import Path
from typing import Any, Iterator

BASH_TIMESTAMP_RE = re.compile(r"^#\d+$")


def _iter_index(path: Path) -> Iterator[tuple[str, dict[str, Any]]]:
    """加载 Label_Index.json，逐条产出 (physical_record_id, {linenumber, filepath})。"""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} 不是以 physical_record_id 为键的 JSON 对象")
    for key, value in data.items():
        if not isinstance(value, dict):
            raise ValueError(f"{path} 存在非对象的索引值")
        yield key, value


def _resolve_data_path(entry: dict[str, Any], data_dir: Path) -> Path:
    raw_path = entry.get("filepath")
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("索引缺少 filepath")
    relative = Path(raw_path)
    if relative.parts and relative.parts[0] == "data":
        relative = Path(*relative.parts[1:])
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("索引包含不安全的数据路径")
    candidate = (data_dir / relative).resolve()
    if data_dir.resolve() not in candidate.parents:
        raise ValueError("数据路径越过数据目录")
    return candidate


def _cached_lines(path: Path, caches: dict[Path, Any]) -> list[str]:
    if path not in caches:
        with path.open("r", encoding="utf-8") as handle:
            caches[path] = handle.readlines()
    return caches[path]


def _cached_xml_events(path: Path, caches: dict[Path, Any]) -> list[str]:
    if path not in caches:
        text = path.read_text(encoding="utf-8", errors="replace")
        caches[path] = re.findall(r"<Event\b.*?</Event>", text, flags=re.DOTALL)
    return caches[path]


def _cached_bash_records(path: Path, caches: dict[Path, Any]) -> list[dict[str, Any]]:
    """解析 Bash history：一条记录由 ``#<Unix 时间戳>`` 标记及其后的命令正文组成。

    记录序号按时间戳标记分组计数，与 Label_Index.json 的 linenumber 一致。
    文件内没有任何时间戳标记时，退回“每个非空行一条记录”。
    """
    if path not in caches:
        records: list[dict[str, Any]] = []
        timestamp: int | None = None
        command_lines: list[str] = []
        pending: list[str] = []
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for raw_line in handle:
                text = raw_line.rstrip("\r\n")
                if BASH_TIMESTAMP_RE.fullmatch(text):
                    if timestamp is not None:
                        records.append({"timestamp": timestamp, "command_lines": command_lines})
                    timestamp = int(text[1:])
                    command_lines = []
                elif timestamp is None:
                    pending.append(text)
                else:
                    command_lines.append(text)
        if timestamp is not None:
            records.append({"timestamp": timestamp, "command_lines": command_lines})
        if not records:
            records = [
                {"timestamp": None, "command_lines": [line]}
                for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
                if line.strip()
            ]
        elif pending:
            records[0]["command_lines"] = pending + records[0]["command_lines"]
        caches[path] = records
    return caches[path]


def _record_at(data_path: Path, linenumber: Any, caches: dict[Path, Any]) -> dict[str, Any]:
    """按 linenumber(1基) 取第 N 条记录，按文件扩展名区分格式：
    .json→第N行JSON、.xml→第N个 <Event> 块、.bash_history→第N条时间戳＋命令记录、
    其它→第N行文本。"""
    if isinstance(linenumber, bool) or not isinstance(linenumber, int) or linenumber < 1:
        raise ValueError(f"linenumber 无效：{linenumber!r}")
    suffix = data_path.suffix.lower()
    if suffix == ".json":
        lines = _cached_lines(data_path, caches)
        try:
            raw = lines[linenumber - 1]
        except IndexError as error:
            raise ValueError(f"{data_path} 第 {linenumber} 行超出范围") from error
        return json.loads(raw) if raw.strip() else {"raw_text": raw}
    if suffix == ".xml":
        blocks = _cached_xml_events(data_path, caches)
        try:
            block = blocks[linenumber - 1]
        except IndexError as error:
            raise ValueError(f"{data_path} 第 {linenumber} 个 Event 超出范围") from error
        return {"raw_text": block}
    if suffix == ".bash_history":
        records = _cached_bash_records(data_path, caches)
        try:
            record = records[linenumber - 1]
        except IndexError as error:
            raise ValueError(f"{data_path} 第 {linenumber} 条记录超出范围") from error
        return {
            "raw_text": "\n".join(record["command_lines"]),
            "timestamp": record["timestamp"],
        }
    lines = _cached_lines(data_path, caches)
    try:
        return {"raw_text": lines[linenumber - 1].rstrip("\n")}
    except IndexError as error:
        raise ValueError(f"{data_path} 第 {linenumber} 行超出范围") from error


def load_indexed_records(
    index_path: Path,
    data_dir: Path,
) -> Iterator[tuple[str, dict[str, Any]]]:
    """按 Label_Index.json 的 {linenumber, filepath} 定位记录。

    读取每条记录的原始正文由调用方按 filepath 的格式自行解析；本函数对
    JSONL/JSON 取第 linenumber 行、对 XML 取第 linenumber 个 <Event>、
    对 Bash history 取第 linenumber 条“时间戳＋命令”记录、对纯文本取第 linenumber 行。
    """
    caches: dict[Path, Any] = {}
    for physical_id, entry in _iter_index(index_path):
        data_path = _resolve_data_path(entry, data_dir)
        record = _record_at(data_path, entry.get("linenumber"), caches)
        yield physical_id, record
