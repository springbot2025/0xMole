"""读取场景索引和日志，写出结构化检测结果。

本模块负责场景遍历、路径解析和结果校验。
"""

from __future__ import annotations

import json
import os
import re
import sys
import traceback
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import closing
from pathlib import Path
from time import monotonic
from typing import Any, Iterator

from .detection import collect, detect, predict
from .investigator import investigate
from .source_search import SceneSource, current_source, use_source
from .model_client import ModelClient
from .event import ZEEK_LOGS
from .zeek_ascii import ZeekTable, native_record
from .windows_clock import read_clocks


TACTIC_RE = re.compile(r"^TA\d{4}$")
BASH_TIMESTAMP_RE = re.compile(r"^#\d+$")

# 运行环境指定的路径
ANSWER_PATH = os.environ.get("ANSWER_PATH", "").strip()
DATA_PATH = os.environ.get("DATA_PATH", "").strip()


def analyze_records(records: Iterator[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    return detect(records)


def validate_prediction(prediction: dict[str, Any]) -> None:
    if set(prediction) != {"ta_physical_ids", "physical_id_set"}:
        raise ValueError("predict.json 顶层必须且只能有 ta_physical_ids、physical_id_set")
    tactics = prediction["ta_physical_ids"]
    physical_ids = prediction["physical_id_set"]
    if not isinstance(tactics, dict) or not isinstance(physical_ids, list):
        raise ValueError("predict.json 字段类型错误")
    for tactic, raw_ids in tactics.items():
        if not isinstance(tactic, str) or not TACTIC_RE.fullmatch(tactic):
            raise ValueError(f"非法 ATT&CK tactic ID: {tactic!r}")
        values = raw_ids if isinstance(raw_ids, list) else [raw_ids]
        if not values or any(not isinstance(value, str) or not value.strip() for value in values):
            raise ValueError(f"{tactic} 的证据 ID 无效")
    if any(not isinstance(value, str) or not value.strip() for value in physical_ids):
        raise ValueError("physical_id_set 必须只包含非空字符串")


def _discover_scenarios(
    data_root: Path,
) -> list[tuple[str, Path, Path]]:
    scenarios: list[tuple[str, Path, Path]] = []
    for index_path in sorted(data_root.glob("*/Label_Index.json")):
        if not index_path.is_file():
            continue
        data_dir = index_path.parent / "data"
        if data_dir.is_dir():
            scenarios.append((index_path.parent.name, index_path, data_dir))
    return scenarios


def _write_prediction(path: Path, prediction: dict[str, Any]) -> None:
    rendered = json.dumps(prediction, ensure_ascii=False, indent=2) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(rendered, encoding="utf-8")
    temporary.replace(path)


def _run_multi_scenario(
    answer_root: Path,
    scenarios: list[tuple[str, Path, Path]],
) -> int:
    answer_root.mkdir(parents=True, exist_ok=True)
    client = ModelClient.from_environment(len(scenarios))
    deadline = monotonic() + 3450
    large_job = len(scenarios) > 3
    scene_slots, network_slots = (3, 12) if large_job else (2, 8)
    print(f"[runner] review={'on' if client else 'off'}"
          f" scene_slots={scene_slots} model_slots={network_slots}", file=sys.stderr)
    failures = 0
    with ThreadPoolExecutor(max_workers=scene_slots) as scenes, ThreadPoolExecutor(
        max_workers=network_slots
    ) as network:
        pending = set()

        def review_scene(name, rows, local, output, stop, source):
            allowance = client.scene_allowance(len(scenarios))
            try:
                with use_source(source):
                    reviewed, stats = investigate(rows, local, client, stop, network, large_job,
                                                  allowance)
                validate_prediction(reviewed)
                _write_prediction(output, reviewed)
                stats["ids_added"] = len(reviewed["physical_id_set"]) - len(local["physical_id_set"])
                print(f"[runner] scene_review={name} {json.dumps(stats)}", file=sys.stderr)
            except Exception:
                print(f"[runner] scene_review={name} fallback=local", file=sys.stderr)
            finally:
                client.close_scene(allowance)

        for position, (name, index_path, data_dir) in enumerate(scenarios):
            pending = {task for task in pending if not task.done()}
            if len(pending) >= scene_slots:
                _, pending = wait(pending, return_when=FIRST_COMPLETED)
            output = answer_root / name / "predict.json"
            remaining = len(scenarios) - position - 1
            review_available = client is not None and client.enabled
            source = SceneSource() if review_available else None
            try:
                print(f"[runner] scenario={name}", file=sys.stderr)
                with use_source(source):
                    rows = collect(load_indexed_records(index_path, data_dir), review_context=review_available)
                baseline = predict([row for row in rows if not row.review_only] if review_available else rows)
                validate_prediction(baseline)
                _write_prediction(output, baseline)
            except Exception:
                failures += 1
                print(f"场景 {name}\n{traceback.format_exc()}", file=sys.stderr)
                try:
                    _write_prediction(output, {"ta_physical_ids": {}, "physical_id_set": []})
                except Exception:
                    pass
                continue
            scene_deadline = min(deadline - remaining * 40, monotonic() + (280 if large_job else 175))
            if review_available and client.enabled and scene_deadline - monotonic() >= 3:
                pending.add(scenes.submit(review_scene, name, rows, baseline, output, scene_deadline, source))
            del rows
        wait(pending)
    if client is not None:
        print(f"[runner] review_summary={json.dumps(client.diagnostics())}", file=sys.stderr)
    (answer_root / "done.txt").write_text("", encoding="utf-8")
    return 1 if failures else 0


def _mark_done(answer_root: Path) -> None:
    answer_root.mkdir(parents=True, exist_ok=True)
    (answer_root / "done.txt").write_text("", encoding="utf-8")


def main() -> int:
    if not ANSWER_PATH:
        print("[runner] ANSWER_PATH 未设置", file=sys.stderr)
        return 1
    answer_root = Path(ANSWER_PATH)
    if not DATA_PATH:
        print("[runner] DATA_PATH 未设置", file=sys.stderr)
        _mark_done(answer_root)
        return 1
    data_root = Path(DATA_PATH)
    try:
        if not data_root.is_dir():
            print(f"[runner] DATA_PATH 不是目录: {data_root}", file=sys.stderr)
            _mark_done(answer_root)
            return 1
        scenarios = _discover_scenarios(data_root)
        if not scenarios:
            print(f"[runner] 未在 DATA_PATH 下发现场景: {data_root}", file=sys.stderr)
            _mark_done(answer_root)
            return 1
        print(f"[runner] data_root={data_root} scenarios={len(scenarios)}",
              file=sys.stderr)
        return _run_multi_scenario(answer_root, scenarios)
    except Exception:
        print(
            f"ANSWER_PATH={ANSWER_PATH!r}",
            f"DATA_PATH={DATA_PATH!r}",
            traceback.format_exc(),
            sep=chr(10),
            file=sys.stderr,
        )
        try:
            _mark_done(answer_root)
        except Exception:
            pass
        return 1


# 日志解析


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
    relative = Path(raw_path.replace("\\", "/"))
    if relative.parts and relative.parts[0] == "data":
        relative = Path(*relative.parts[1:])
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("索引包含不安全的数据路径")
    candidate = (data_dir / relative).resolve()
    if data_dir.resolve() not in candidate.parents:
        raise ValueError("数据路径越过数据目录")
    return candidate


XML_EVENT_RE = re.compile(r"<Event\b.*?</Event>", re.DOTALL)
XML_START_RE = re.compile(r"<Event\b")


def _xml_records(path: Path) -> Iterator[str]:
    # Keep only an unfinished Event between chunks.
    buffer = ""
    with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
        while chunk := handle.read(256 * 1024):
            buffer += chunk
            consumed = 0
            for match in XML_EVENT_RE.finditer(buffer):
                yield match.group()
                consumed = match.end()
            remainder = buffer[consumed:]
            start = XML_START_RE.search(remainder)
            buffer = remainder[start.start():] if start else remainder[-8:]


def _bash_records(path: Path) -> Iterator[dict[str, Any]]:
    timestamp = None
    lines: list[str] = []
    with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
        for line in handle:
            line = line.rstrip("\r\n")
            if BASH_TIMESTAMP_RE.fullmatch(line):
                if timestamp is not None:
                    yield {"raw_text": "\n".join(lines), "timestamp": timestamp}
                timestamp = int(line[1:])
                lines = []
            elif timestamp is not None or line.strip():
                lines.append(line)
    if timestamp is None:
        for line in lines:
            yield {"raw_text": line}
    else:
        yield {"raw_text": "\n".join(lines), "timestamp": timestamp}


def _file_records(path: Path) -> Iterator[dict[str, Any]]:
    suffix = path.suffix.lower()
    if suffix == ".xml":
        for event in _xml_records(path):
            yield {"raw_text": event}
    elif suffix == ".bash_history":
        yield from _bash_records(path)
    else:
        table = ZeekTable(path.stem.lower()) if suffix == ".log" and path.stem.lower() in ZEEK_LOGS else None
        with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
            for line in handle:
                if suffix in {".json", ".jsonl", ".ndjson"} or (table and line.lstrip().startswith("{")):
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        record = None
                    if isinstance(record, dict) and (table is None or native_record(record)):
                        yield record
                        continue
                raw = line.rstrip("\r\n")
                observed = table.read(raw) if table else None
                yield observed if observed is not None else {"raw_text": raw}


def load_indexed_records(
    index_path: Path,
    data_dir: Path,
) -> Iterator[tuple[str, dict[str, Any]]]:
    """Stream file records once, preserving the index's one-based positions."""
    grouped: dict[str, list[tuple[int, str]]] = {}
    paths: dict[str, tuple[Path, str]] = {}
    root = data_dir.resolve()
    for physical_id, entry in _iter_index(index_path):
        relative = entry.get("filepath")
        number = entry.get("linenumber")
        if not isinstance(relative, str) or not relative.strip():
            raise ValueError("索引缺少 filepath")
        if type(number) is not int or number < 1:
            raise ValueError(f"linenumber 无效：{number!r}")
        if relative not in paths:
            path = _resolve_data_path(entry, root)
            source = "data/" + path.relative_to(root).as_posix()
            paths[relative] = path, source
        grouped.setdefault(relative, []).append((number, physical_id))
    clocks = read_clocks(grouped, paths, ZEEK_LOGS)
    if (archive := current_source()) is not None:
        archive.attach(grouped, paths, _file_records)
    for relative, positions in grouped.items():
        path, source_path = paths[relative]
        directory = source_path.rpartition("/")[0]
        positions.sort()
        remaining = iter(positions)
        wanted = next(remaining, None)
        with closing(_file_records(path)) as records:
            for number, record in enumerate(records, start=1):
                while wanted is not None and wanted[0] == number:
                    record["_source_path"] = source_path
                    if clocks.timelines and record.get("SourceModuleType")=="im_msvistalog" and not record.get("UtcTime"):
                        if stamp := clocks.resolve(directory, record):
                            record["_derived_windows_time"] = stamp
                    yield wanted[1], record
                    wanted = next(remaining, None)
                if wanted is None:
                    break
        if wanted is not None:
            raise ValueError(f"{relative} 第 {wanted[0]} 条记录超出范围")


if __name__ == "__main__":
    raise SystemExit(main())
