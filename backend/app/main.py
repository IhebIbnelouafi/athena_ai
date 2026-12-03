from threading import Lock
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import pytesseract
from fastapi import FastAPI, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from langchain_core.exceptions import OutputParserException
from pydantic import ValidationError
from ollama import ResponseError

from . import store
from .config import EXTENSION_KINDS
from .graph import UnreadableFile, run
from .schemas import AnalyzeRequest, Report


@asynccontextmanager
async def lifespan(app: FastAPI):
    store.init_db()
    # Models load on demand to avoid simultaneous residency on 16 GB RAM.
    yield


app = FastAPI(title="Athena AI", version="2.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

MAX_BYTES = 10 * 1024 * 1024  # 10 MB
SIGNATURES = {
    ".pdf": b"%PDF",
    ".png": b"\x89PNG\r\n\x1a\n",
    ".jpg": b"\xff\xd8\xff",
    ".jpeg": b"\xff\xd8\xff",
}


def signature_ok(ext: str, data: bytes) -> bool:
    if ext in (".eml", ".txt"):
        return b"\x00" not in data[:1024]  # text files have no NUL bytes
    return data.startswith(SIGNATURES[ext])


def run_graph(**inputs) -> Report:
    # One place that turns graph errors into clean HTTP answers.
    try:
        return run(**inputs)
    except UnreadableFile as e:
        raise HTTPException(status_code=422, detail=str(e))
    except pytesseract.TesseractNotFoundError:
        raise HTTPException(status_code=503, detail="The OCR engine (Tesseract) is not installed.")
    except httpx.TimeoutException:
        raise HTTPException(status_code=504, detail="The AI engine took too long to answer. Try again.")
    except (httpx.ConnectError, ConnectionError):
        raise HTTPException(status_code=503, detail="The AI engine (Ollama) is not running.")
    except ResponseError:
        raise HTTPException(status_code=503, detail="Ollama returned an error. Verify the configured model is installed and available.")
    except (ValidationError, OutputParserException):
        raise HTTPException(status_code=502, detail="The AI returned an invalid answer.")


_analysis_lock = Lock()

def analyze_cached(**inputs) -> Report:
    with _analysis_lock:
        return _analyze_cached(**inputs)

def _analyze_cached(**inputs) -> Report:
    # Layer 6: look in the cache BEFORE running the graph. Only successful analyses are stored.
    key = store.cache_key(inputs.get("filename", ""), inputs.get("data", b""), inputs.get("text", ""))
    hit = store.get_cached(key)
    if hit is not None and hit.coverage != "partial" and not any("unavailable" in x.lower() for x in hit.limitations):
        return hit
    report = run_graph(**inputs)
    store.save_scan(key, report)
    return report


# ---------- Endpoints ----------
@app.get("/health")
def health():
    return {"status": "ok", "service": "athena-ai", "pipeline": store.PIPELINE_VERSION}


@app.post("/api/analyze-text", response_model=Report)
def analyze(req: AnalyzeRequest):
    return analyze_cached(text=req.text)  # a message, or just a URL: the graph decides


@app.post("/api/analyze-file", response_model=Report)
def analyze_file(file: UploadFile):
    name = file.filename or "unknown"
    ext = Path(name).suffix.lower()

    if ext not in EXTENSION_KINDS:
        raise HTTPException(status_code=415, detail="Unsupported file type.")

    data = file.file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(status_code=413, detail="File too large (10 MB maximum).")

    if not signature_ok(ext, data):
        raise HTTPException(status_code=400, detail="File content does not match its extension.")

    return analyze_cached(filename=name, data=data)


@app.get("/api/history")
def history(limit: int = 50):
    return store.list_scans(min(max(limit, 1), 200))


@app.get("/api/history/{scan_id}", response_model=Report)
def history_item(scan_id: int):
    report = store.get_scan(scan_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return report


@app.get("/api/stats")
def stats():
    return store.stats()

@app.get('/api/system')
def system_status():
    from .diagnostics import services
    return services()


@app.get('/api/evaluations')
def evaluation_results():
    from .diagnostics import evaluations
    return evaluations()


@app.post('/api/report/pdf')
def export_pdf(report: Report):
    from fastapi.responses import Response
    from .pdf_report import render_pdf
    return Response(render_pdf(report), media_type='application/pdf',
                    headers={'Content-Disposition': 'attachment; filename="athena-report.pdf"'})


@app.get('/api/knowledge')
def knowledge_catalog():
    from .rag import load_chunks, COLLECTION
    from .risk import GROUPS
    return {"collection": COLLECTION, "notes": [d.metadata for d in load_chunks()],
            "risk_rules": [{"tool": tool, "category": category, "maximum": maximum} for tool, (category, maximum) in GROUPS.items()]}
