"""Compare glm-5.3 vs glm-5.3-flash on identical candidate batches.

Usage (host, outside Docker):
  set OPENAI_BASE_URL / OPENAI_API_KEY, then
  python scripts/compare_models.py --candidates <dump dir> --train data/train --output <dir>

Reads Label.json only for offline scoring; the model never sees labels.
"""
import argparse
import json
import os
import random
import statistics
import sys
import time
import urllib.request
from pathlib import Path

PRICE = {"glm-5.3": (8.0, 28.0), "glm-5.3-flash": (0.8, 2.8), "deepseek-v4.1-flash": (2.0, 8.0)}
EFFORT = {"glm-5.3": "low", "glm-5.3-flash": "low", "deepseek-v4.1-flash": "none"}

SYSTEM = (
    "You are a SOC analyst. The pipeline has already correlated each candidate with other logs in the same "
    "incident; treat local_reasons and linked_evidence as facts established by correlation, not as guesses. Attackers "
    "routinely disguise tooling as maintenance scripts, health checks and service binaries, so a plausible name or "
    "systemd parent does NOT clear a record. A process that connects to an external IP through a self-signed certificate, "
    "executes a file written shortly before by another service, or appears in the same session as other alerted records "
    "is attacker activity. Decide support/exclude per candidate and give the best ATT&CK TA id "
    "(TA0001 initial access, TA0002 execution, TA0003 persistence, TA0004 privilege escalation, TA0005 defense evasion, "
    "TA0006 credential access, TA0007 discovery, TA0008 lateral movement, TA0009 collection, TA0010 exfiltration, "
    "TA0011 command and control). Answer ONLY JSON: "
    '{"reviews":[{"candidate_id":...,"decision":"support|exclude|uncertain","tactics":["TAxxxx"],"reason":"<15 words"}]}. '
    "No markdown, no commentary."
)


def call(model, batch, timeout=120):
    body = {"model": model, "reasoning_effort": EFFORT[model], "max_tokens": 4000,
            "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": json.dumps(batch, ensure_ascii=False)}]}
    req = urllib.request.Request(os.environ["OPENAI_BASE_URL"].rstrip("/") + "/chat/completions",
                                 data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": "Bearer " + os.environ["OPENAI_API_KEY"], "Content-Type": "application/json"})
    started = time.monotonic()
    with urllib.request.urlopen(req, timeout=timeout) as res:
        data = json.loads(res.read())
    elapsed = time.monotonic() - started
    usage = data.get("usage", {})
    content = data["choices"][0]["message"]["content"].strip()
    if content.startswith("```"):
        content = content.split("\n", 1)[1].rsplit("```", 1)[0]
    try:
        reviews = json.loads(content)["reviews"]
    except Exception:
        reviews = None
    return reviews, {"input": usage.get("prompt_tokens", 0), "output": usage.get("completion_tokens", 0),
                     "reasoning": (usage.get("completion_tokens_details") or {}).get("reasoning_tokens"),
                     "seconds": round(elapsed, 1), "raw": None if reviews else content[:300]}


def to_entry(c):
    e = {"candidate_id": c["physical_id"], "summary": c["summary"][:300], "local_reasons": c["reasons"][:3]}
    if c.get("zircolite"):
        e["sigma_rules"] = [r.get("title") or r.get("rule_title") or r.get("name") for r in c["zircolite"]][:3]
    if c.get("context"):
        e["linked_evidence"] = c["context"][0]
    return e


def sample(cands, top, extra, seed):
    """Top-N by score plus a random slice of the low-score tail (mostly benign)."""
    ranked = sorted(cands, key=lambda c: -c["score"])
    head = ranked[:top]
    rest = ranked[top:]
    random.Random(seed).shuffle(rest)
    return head + rest[:extra]


def evaluate(scene, chosen, reviews, label):
    gold = set(label["physical_id_set"])
    gold_ta = {pid: ta for ta, ids in label["ta_physical_ids"].items() for pid in ids}
    rows, missing = [], 0
    for c in chosen:
        r = next((r for r in reviews if r["candidate_id"] == c["physical_id"]), None) if reviews else None
        if r is None:
            missing += 1
            continue
        is_attack = c["physical_id"] in gold
        decided = r["decision"] != "uncertain"
        correct = (r["decision"] == "support") == is_attack if decided else None
        ta_ok = (gold_ta.get(c["physical_id"]) in (r.get("tactics") or [])) if is_attack and decided else None
        rows.append({"pid": c["physical_id"], "score": c["score"], "attack": is_attack, "decision": r["decision"],
                     "correct": correct, "tactics": r.get("tactics"), "ta_ok": ta_ok, "reason": r.get("reason", "")[:80]})
    decided = [r for r in rows if r["correct"] is not None]
    return {"n": len(chosen), "parsed": len(rows), "missing": missing,
            "attacks_in_batch": sum(r["attack"] for r in rows),
            "decided": len(decided), "uncertain": len(rows) - len(decided),
            "accuracy_on_decided": round(sum(r["correct"] for r in decided) / len(decided), 3) if decided else None,
            "recall_on_decided": round(sum(r["correct"] for r in decided if r["attack"]) / max(1, sum(r["attack"] for r in decided)), 3),
            "ta_accuracy": round(sum(1 for r in rows if r["ta_ok"]) / max(1, sum(1 for r in rows if r["ta_ok"] is not None)), 3),
            "rows": rows}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidates", required=True)
    ap.add_argument("--train", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--models", default="glm-5.3,glm-5.3-flash")
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--extra", type=int, default=10)
    ap.add_argument("--scenes", default="")
    args = ap.parse_args()
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    models = args.models.split(",")
    report = {}
    for path in sorted(Path(args.candidates).glob("*.json")):
        scene = path.stem
        if args.scenes and scene not in args.scenes.split(","):
            continue
        dump = json.loads(path.read_text(encoding="utf-8"))
        label = json.loads((Path(args.train) / scene / "Label.json").read_text(encoding="utf-8"))
        chosen = sample(dump["candidates"], args.top, args.extra, seed=1)
        batch = [to_entry(c) for c in chosen]
        report[scene] = {"batch_size": len(batch), "batch_attacks": sum(c["physical_id"] in set(label["physical_id_set"]) for c in chosen)}
        for model in models:
            try:
                reviews, meta = call(model, batch)
            except Exception as error:
                report[scene][model] = {"error": f"{type(error).__name__}: {str(error)[:200]}"}
                print(f"[{scene}] {model}: ERROR {error}", file=sys.stderr)
                continue
            pi, po = PRICE[model]
            meta["cost_yuan"] = round((meta["input"] * pi + meta["output"] * po) / 1e6, 4)
            ev = evaluate(scene, chosen, reviews, label)
            report[scene][model] = {**meta, **{k: v for k, v in ev.items() if k != "rows"}}
            (out / f"{scene}.{model}.rows.json").write_text(json.dumps(ev["rows"], ensure_ascii=False, indent=1), encoding="utf-8")
            print(f"[{scene}] {model}: in={meta['input']} out={meta['output']} (reasoning={meta['reasoning']}) "
                  f"{meta['seconds']}s ¥{meta['cost_yuan']} | attacks={ev['attacks_in_batch']} decided={ev['decided']} "
                  f"acc={ev['accuracy_on_decided']} rec={ev['recall_on_decided']} ta={ev['ta_accuracy']}"
                  + (f" RAW={meta['raw']}" if meta["raw"] else ""), flush=True)
    # summary
    print("\n=== summary ===")
    for model in models:
        runs = [s[model] for s in report.values() if model in s and "error" not in s.get(model, {})]
        if not runs:
            print(f"{model}: no successful runs"); continue
        accs = [r["accuracy_on_decided"] for r in runs if r["accuracy_on_decided"] is not None]
        tas = [r["ta_accuracy"] for r in runs if r["ta_accuracy"]]
        fmt=lambda v: f"{v:.3f}" if v is not None else "n/a"
        print(f"{model:16s} runs={len(runs)} in/scene={statistics.mean(r['input'] for r in runs):.0f} "
              f"out/scene={statistics.mean(r['output'] for r in runs):.0f} sec/scene={statistics.mean(r['seconds'] for r in runs):.1f} "
              f"¥/scene={statistics.mean(r['cost_yuan'] for r in runs):.4f} ¥/21={21 * statistics.mean(r['cost_yuan'] for r in runs):.3f} "
              f"acc={fmt(statistics.mean(accs) if accs else None)} ta_acc={fmt(statistics.mean(tas) if tas else None)}")
    (out / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
