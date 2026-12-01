"""Scenario discovery and prediction format from the DataCon starter."""

import json
import re
from pathlib import Path
from typing import Any

TACTIC_RE = re.compile(r"^TA\d{4}$")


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
        if not values or any(not isinstance(value, str) or not value for value in values):
            raise ValueError(f"{tactic} 的证据 ID 无效")
    if any(not isinstance(value, str) or not value for value in physical_ids):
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
