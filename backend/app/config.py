from pathlib import Path

OLLAMA_URL = "http://localhost:11434"
MODEL = "llama3.2:3b"
VISION_MODEL = ""   # empty = vision disabled

EXTENSION_KINDS = {
    ".eml": "email",
    ".pdf": "pdf",
    ".png": "image",
    ".jpg": "image",
    ".jpeg": "image",
    ".txt": "text",
}

# ---- RAG ----
BASE_DIR = Path(__file__).resolve().parent.parent     # the backend/ folder
KB_FILE = BASE_DIR / "knowledge" / "phishing_playbook.md"
CHROMA_DIR = str(BASE_DIR / "chroma_db")
EMBED_MODEL = "nomic-embed-text"
MAX_DISTANCE = 0.75   # temporary value: we calibrate it in step 7
BIG_MODEL = "qwen2.5:7b"  # empty = no second opinion. Example: "qwen2.5:7b" (needs about 8 GB of free RAM)
DB_PATH = str(BASE_DIR / "athena.db")
KEEP_ALIVE = 0   # unload after each request to reduce simultaneous model residency
AI_CONTEXT = 8192
AI_MAX_TEXT = 12000
AI_MAX_CHECKS = 4000
AI_MAX_KNOWLEDGE = 2500