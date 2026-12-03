"""Read-only local service checks and evaluation summaries."""
import json
import shutil
import subprocess
from pathlib import Path
import httpx
from . import store
from .config import MODEL, BIG_MODEL, EMBED_MODEL, OLLAMA_URL, BASE_DIR


def services():
    result = {'FastAPI': 'Reachable'}
    try:
        with store.db() as conn:
            conn.execute('SELECT count(*) FROM scans').fetchone()
        result['SQLite'] = 'Readable'
    except Exception:
        result['SQLite'] = 'Unavailable'
    try:
        response = httpx.get(f'{OLLAMA_URL}/api/tags', timeout=3)
        response.raise_for_status()
        installed = {m.get('name', m.get('model')) for m in response.json()['models']}
        result['Ollama'] = 'Reachable'
        for model in (MODEL, BIG_MODEL, EMBED_MODEL):
            result[model] = 'Installed' if model in installed or model + ':latest' in installed else 'Not installed'
    except Exception:
        result['Ollama'] = 'Unavailable'
        for model in (MODEL, BIG_MODEL, EMBED_MODEL):
            result[model] = 'Unknown'
    try:
        import chromadb
        from .rag import COLLECTION
        from .config import CHROMA_DIR
        if not Path(CHROMA_DIR).is_dir():
            raise RuntimeError("Index directory missing")
        client = chromadb.PersistentClient(path=CHROMA_DIR)
        count = client.get_collection(COLLECTION).count()
        result['RAG index'] = f'{count} notes indexed' if count else 'Empty; ingest required'
    except Exception:
        result['RAG index'] = 'Unavailable or not built'
    try:
        command = shutil.which('tesseract')
        if not command:
            raise RuntimeError('missing OCR')
        langs = subprocess.run([command, '--list-langs'], capture_output=True, text=True, check=True, timeout=3).stdout.splitlines()
        result['OCR'] = 'English/French available' if {'eng', 'fra'} <= set(langs) else 'Installed; eng/fra language packs incomplete'
    except Exception:
        result['OCR'] = 'Unavailable'
    return result


def metrics(rows, cases):
    pairs = [(c['label'], rows[c['id']]) for c in cases if c['id'] in rows and rows[c['id']].get('label') in ('safe','suspicious','phishing')]
    if not pairs and not any(c['id'] in rows for c in cases):
        return None
    # Alert detection: suspicious counts as an alert, not exact phishing classification.
    tp = sum(a != 'safe' and r['label'] != 'safe' for a,r in pairs)
    fp = sum(a == 'safe' and r['label'] != 'safe' for a,r in pairs)
    fn = sum(a != 'safe' and r['label'] == 'safe' for a,r in pairs)
    precision = tp/(tp+fp) if tp+fp else None
    recall = tp/(tp+fn) if tp+fn else None
    f1 = 2*precision*recall/(precision+recall) if precision is not None and recall is not None and precision+recall else (0 if precision is not None and recall is not None else None)
    seconds = [r['seconds'] for _,r in pairs if isinstance(r.get('seconds'),(int,float))]
    return dict(samples=len(pairs), expected=len(cases), errors=sum(rows.get(c['id'], {}).get('label') == 'error' for c in cases), accuracy=sum(a==r['label'] for a,r in pairs)/len(pairs) if pairs else None, precision=precision, recall=recall, f1=f1, mean_seconds=sum(seconds)/len(seconds) if seconds else None, tp=tp, fp=fp, fn=fn)


def evaluations():
    from eval_cases import CASES, HOLDOUT
    result = []
    for path in sorted((Path(BASE_DIR)/'eval_results').glob('*.json')):
        try:
            data = metrics(json.loads(path.read_text()), HOLDOUT if path.stem.endswith('_holdout') else CASES)
            if data:
                result.append(dict(name=path.stem, provenance='V2 local tools only, no model' if 'v2_local' in path.stem else 'Recorded evaluation; see run name, not live performance', **data))
        except (ValueError, TypeError, KeyError, AttributeError):
            continue
    return result
