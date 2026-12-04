import sys, json, time, os
from pathlib import Path
sys.path.insert(0, "C:/Users/Admin/Desktop/0xMole/参赛者初始Docker")
from submission_agent.data_pipeline import load_scenario
from submission_agent.agent.digest import digest, chunk
from openai import OpenAI

scene = sys.argv[1]; model = os.environ.get("MODEL", "glm-5.3")
ev = load_scenario(Path("C:/Users/Admin/AppData/Local/Temp/verify/alldata") / scene)
text, _ = digest(ev)
chunks = chunk(text, 30_000)
gold = set(json.load(open(f"C:/Users/Admin/AppData/Local/Temp/verify/gold/{scene}.json"))["physical_id_set"])
client = OpenAI(base_url=os.environ["OPENAI_BASE_URL"], api_key=os.environ["OPENAI_API_KEY"])
SYSTEM = ("You are a SOC analyst. Below is a deduplicated activity digest of one incident scenario: one line per distinct process activity "
          "(id timestamp count user parent -> process | command | context). The id at the start of each line is the record identifier. "
          "Identify every activity that belongs to attacker activity: tool execution, scripting, discovery, C2, lateral movement, persistence, "
          "credential access, defense evasion. Attackers use built-in tools and plausible names; judge by context (who launched what, what happened next), not by name. "
          "Ignore routine platform activity: package updates, health checks, backup agents, monitoring, legitimate administration. "
          "Be conservative: report only activities that clearly belong to an attack chain. Return ONLY JSON: "
          '{"suspicious":[{"id":"<12-char id>","reason":"...","tactic":"TAxxxx"}]}')
found = {}; t0 = time.time(); cost_in = cost_out = 0
for i, ch in enumerate(chunks):
    r = client.chat.completions.create(model=model, messages=[{"role": "system", "content": SYSTEM}, {"role": "user", "content": ch}],
                                       max_tokens=8000, extra_body={"reasoning_effort": "low"})
    cost_in += r.usage.prompt_tokens; cost_out += r.usage.completion_tokens
    c = r.choices[0].message.content or ""
    try:
        j = json.loads(c[c.index("{"):c.rindex("}") + 1]); items = j.get("suspicious", [])
    except Exception as e:
        print("parse fail", e, c[:200]); items = []
    for it in items:
        found[str(it.get("id", ""))[:12]] = it
    print(f"chunk {i+1}/{len(chunks)} chars={len(ch)} -> {len(items)} suspicious (out={r.usage.completion_tokens})", file=sys.stderr)

ids = {e.physical_id for e in ev if e.physical_id[-12:] in found}
tp = len(ids & gold); fp = len(ids - gold); fn = len(gold - ids)
print(f"\n### {scene} model={model}: chunks={len(chunks)} time={time.time()-t0:.0f}s in={cost_in} out={cost_out}")
print(f"TP={tp} FP={fp} FN={fn}  (gold={len(gold)}, predicted={len(ids)})")
print("--- attack processes as they appear in the digest:")
for l in text.split("\n"):
    if any(k in l for k in ("lina", "crash_dump", "show configuration", "news_week_6", "-> java")):
        print("  ", l[:180])
print("--- model reasons (first 15):")
for pid in sorted(ids)[:15]:
    print("  ", ("TP" if pid in gold else "FP"), found[pid[-12:]]["reason"][:100])
