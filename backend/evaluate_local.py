"""Measured offline regression of V2 rules only, with the same local tools as the graph.
No Ollama, embeddings or graph execution. Existing development and previously seen holdout cases.
"""
import json
import time
from pathlib import Path
from app.checks import collect_findings
from app.extractors import extract
from app.guardrails import run_input_guardrails
from app.risk import assess
from app.schemas import Extracted
from eval_cases import CASES, HOLDOUT
from app.diagnostics import metrics


def run_case(case):
    text = case['text']
    extracted = extract('email' if case['kind'] == 'eml' else 'text', text.encode())
    # Match the graph's URL-only branch.
    import re
    if case['kind'] != 'eml' and re.fullmatch(r'https?://\S+', text.strip(), re.I):
        extracted = Extracted(source='url', text=f'Submitted URL to inspect (no message body): {text.strip()}', links=[text.strip()])
    extracted, guard = run_input_guardrails(extracted)
    score, label, _, _ = assess(guard + collect_findings(extracted), partial=len(extracted.links) > 20)
    return {'label': label, 'score': score, 'model': 'v2-local-rules'}


def main():
    for name, cases in [('rules_v2_local', CASES), ('rules_v2_local_holdout', HOLDOUT)]:
        rows = {}
        for case in cases:
            start = time.perf_counter()
            try:
                entry = run_case(case)
            except Exception as exc:
                entry = {'label': 'error', 'error': str(exc)[:200]}
            entry['seconds'] = round(time.perf_counter() - start, 6)
            rows[case['id']] = entry
        path = Path(__file__).resolve().parent / 'eval_results' / f'{name}.json'
        path.write_text(json.dumps(rows, indent=2))
        print(name, json.dumps(metrics(rows, cases), indent=2))


if __name__ == '__main__':
    main()
