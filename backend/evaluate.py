"""Scores Athena on the labelled cases.

Usage (from backend/, with the venv active):
    python evaluate.py rules                 # tools only, no model: takes seconds
    python evaluate.py llm  [--limit N]      # the model alone: no tools, no knowledge base
    python evaluate.py nokb [--limit N]      # tools + model, but NO knowledge base
    python evaluate.py full [--limit N]      # the whole system
    python evaluate.py full --tag v3         # same, saved under another name (full_v3.json)
    python evaluate.py full --set holdout    # run on the hold-out cases (saved as full_holdout.json)
    python evaluate.py full --corroborate    # with the "needs a supporting check" policy switched on
    python evaluate.py report [name ...]     # table of all runs; mistakes for the names given
    python evaluate.py diff full full_v2     # which cases were fixed or broken between two runs

Results are saved after EVERY case, so you can stop and resume at any time.
Delete eval_results/<name>.json to run again from scratch.
"""
import json
import sys
import time
from pathlib import Path

from app import graph as g
from app.schemas import Verdict
from eval_cases import CASES, HOLDOUT

OUT = Path(__file__).resolve().parent / "eval_results"
OUT.mkdir(exist_ok=True)

MODES = ("rules", "llm", "nokb", "full")


def cases_for(name: str) -> list:
    # a result file ending in _holdout is scored against the hold-out cases
    return HOLDOUT if name.endswith("_holdout") else CASES


# ---------------------------------------------------------------
# The modes: we switch parts of the real graph off
# ---------------------------------------------------------------

def silent_llm(text, checks="none", knowledge="none", model=None):
    # A "model" that never helps: what remains is the work of the rules alone.
    return Verdict(label="safe", risk_score=0, reasons=[], indicators=[])


def configure(mode: str, corroborate: bool):
    # The graph looks these names up at call time, so replacing them changes its behaviour.
    if mode == "rules":
        g.ask_llm = silent_llm
        g.retrieve = lambda q, k=3: []
    elif mode == "llm":
        g.check_url = lambda *a, **k: []
        g.check_email = lambda *a, **k: []
        g.check_content = lambda *a, **k: []
        g.retrieve = lambda q, k=3: []
    elif mode == "nokb":
        g.retrieve = lambda q, k=3: []
    # "full": nothing is switched off
    if corroborate:
        g.REQUIRE_CORROBORATION = True


def run_case(case):
    if case["kind"] == "eml":
        return g.run(filename=f"{case['id']}.eml", data=case["text"].encode())
    return g.run(text=case["text"])


def result_name(mode: str, tag: str, holdout: bool) -> str:
    name = f"{mode}_{tag}" if tag else mode
    return f"{name}_holdout" if holdout else name


def run_mode(mode: str, limit, tag: str, holdout: bool, corroborate: bool):
    configure(mode, corroborate)
    cases = HOLDOUT if holdout else CASES
    name = result_name(mode, tag, holdout)
    path = OUT / f"{name}.json"
    results = json.loads(path.read_text()) if path.exists() else {}
    todo = [c for c in cases if c["id"] not in results][:limit]
    print(f"run '{name}': {len(results)} already done, {len(todo)} to run now")

    for case in todo:
        start = time.time()
        try:
            report = run_case(case)
            entry = {"label": report.verdict.label, "score": report.verdict.risk_score,
                     "model": report.model}
        except Exception as exc:                       # one bad case must not stop the run
            entry = {"label": "error", "score": 0, "error": str(exc)[:200]}
        entry["seconds"] = round(time.time() - start, 1)
        results[case["id"]] = entry
        path.write_text(json.dumps(results, indent=1))  # saved after every case
        print(f"  {case['id']} truth={case['label']:8} -> {entry['label']:10} "
              f"score={entry['score']:3} {entry['seconds']:6.1f}s")
    return name


# ---------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------

def is_alert(label: str) -> bool:
    # "suspicious" counts as an alert: an analyst would look at it.
    return label in ("phishing", "suspicious")


def correct(case, r) -> bool:
    return is_alert(r["label"]) == (case["label"] == "phishing")


def load(name: str) -> dict:
    path = OUT / f"{name}.json"
    return json.loads(path.read_text()) if path.exists() else {}


def metrics(results: dict, cases: list) -> dict:
    tp = fp = fn = tn = 0
    seconds = []
    for case in cases:
        r = results.get(case["id"])
        if not r or r["label"] == "error":
            continue
        seconds.append(r["seconds"])
        positive = case["label"] == "phishing"
        alert = is_alert(r["label"])
        if positive and alert:
            tp += 1
        elif positive:
            fn += 1
        elif alert:
            fp += 1
        else:
            tn += 1
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "done": tp + fp + fn + tn,
            "avg": sum(seconds) / len(seconds) if seconds else 0.0}


def pct(num: int, den: int) -> str:
    return "n/a" if den == 0 else f"{num / den:.0%}"


def run_names() -> list[str]:
    names = [p.stem for p in OUT.glob("*.json")]
    order = lambda n: (n.endswith("_holdout"),
                       MODES.index(n.split("_")[0]) if n.split("_")[0] in MODES else 99, n)
    return sorted(names, key=order)


def report(show=()):
    names = run_names()
    if not names:
        print("No results yet. Run: python evaluate.py rules")
        return

    print(f"\n{'run':16} {'done':>4} {'TP':>3} {'FP':>3} {'FN':>3} {'TN':>3} "
          f"{'precision':>10} {'recall':>7} {'false alarms':>13} {'avg s':>6}")
    for name in names:
        m = metrics(load(name), cases_for(name))
        print(f"{name:16} {m['done']:>4} {m['tp']:>3} {m['fp']:>3} {m['fn']:>3} {m['tn']:>3} "
              f"{pct(m['tp'], m['tp'] + m['fp']):>10} {pct(m['tp'], m['tp'] + m['fn']):>7} "
              f"{pct(m['fp'], m['fp'] + m['tn']):>13} {m['avg']:>6.1f}")

    for name in show:
        results = load(name)
        print(f"\nMistakes in '{name}':")
        wrong = 0
        for case in cases_for(name):
            r = results.get(case["id"])
            if r and r["label"] != "error" and not correct(case, r):
                wrong += 1
                print(f"  {case['id']} [{case['tag']}] truth={case['label']} "
                      f"predicted={r['label']} ({r['score']})")
        if wrong == 0:
            print("  none")


def diff(a: str, b: str):
    if cases_for(a) is not cases_for(b):
        print("Both runs must use the same set of cases (dev or hold-out).")
        return
    ra, rb = load(a), load(b)
    missing = [name for name, r in ((a, ra), (b, rb)) if not r]
    if missing:
        print(f"No results for: {', '.join(missing)}. Run it first, then compare.")
        return
    print(f"\nChanges from '{a}' to '{b}':")
    changes = 0
    for case in cases_for(a):
        x, y = ra.get(case["id"]), rb.get(case["id"])
        if not x or not y or "error" in (x["label"], y["label"]):
            continue
        if correct(case, x) != correct(case, y):
            changes += 1
            word = "FIXED " if correct(case, y) else "BROKEN"
            print(f"  {word} {case['id']} [{case['tag']}] {x['label']} -> {y['label']}")
    if changes == 0:
        print("  no case changed")
    total = lambda r: sum(v["seconds"] for v in r.values() if "seconds" in v)
    print(f"\nTotal time: {a} = {total(ra):.0f}s, {b} = {total(rb):.0f}s")


def main():
    args = sys.argv[1:]
    cmd = args[0] if args else ""
    if cmd in MODES:
        limit = int(args[args.index("--limit") + 1]) if "--limit" in args else None
        tag = args[args.index("--tag") + 1] if "--tag" in args else ""
        holdout = "--set" in args and args[args.index("--set") + 1] == "holdout"
        corroborate = "--corroborate" in args
        name = run_mode(cmd, limit, tag, holdout, corroborate)
        report(show=[name])
    elif cmd == "report":
        report(show=args[1:])
    elif cmd == "diff" and len(args) == 3:
        diff(args[1], args[2])
    else:
        print(__doc__)


if __name__ == "__main__":
    main()