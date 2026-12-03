import hashlib
import os
import re
os.environ.setdefault("ANONYMIZED_TELEMETRY", "False")
from langchain_chroma import Chroma
from langchain_core.documents import Document
from langchain_ollama import OllamaEmbeddings
from .config import CHROMA_DIR, EMBED_MODEL, KB_FILE, KEEP_ALIVE, MAX_DISTANCE, OLLAMA_URL
from .schemas import Intel

COLLECTION = "athena_kb_" + hashlib.sha256(KB_FILE.read_bytes()).hexdigest()[:12]


class PrefixedEmbeddings(OllamaEmbeddings):
    
    def embed_documents(self, texts):
        return super().embed_documents([f"search_document: {t}" for t in texts])

    def embed_query(self, text):
        return super().embed_query(f"search_query: {text}")


def _make_store() -> Chroma:
    return Chroma(
        collection_name=COLLECTION,
        embedding_function=PrefixedEmbeddings(model=EMBED_MODEL, base_url=OLLAMA_URL, keep_alive=KEEP_ALIVE),
        persist_directory=CHROMA_DIR,          # the index is saved on disk
    )


def load_chunks() -> list[Document]:
    # Chunking by structure: one "## KB-xx: title" section = one chunk = one idea.
    raw = KB_FILE.read_text(encoding="utf-8")
    docs = []
    for block in re.split(r"^## ", raw, flags=re.MULTILINE)[1:]:   # [0] is the text before the first "## "
        head, _, body = block.partition("\n")
        match = re.match(r"(KB-\d+):\s*(.+)", head.strip())
        if not match or not body.strip():
            continue
        kb_id, title = match.group(1), match.group(2).strip()
        body = " ".join(body.split())                              # one clean paragraph
        docs.append(Document(
            page_content=f"{title}. {body}",                       # what gets embedded
            metadata={"id": kb_id, "title": title, "body": body},  # what we show to the user
        ))
    return docs


def build_index() -> int:
    docs = load_chunks()
    store = _make_store()
    # New collection name per KB content. Upsert is idempotent for the same version.
    store.add_documents(docs, ids=[d.metadata["id"] for d in docs])
    return len(docs)


def retrieve(query: str, k: int = 3, max_distance: float = MAX_DISTANCE) -> list[Intel]:
    # Smaller distance = closer meaning. Notes that are too far away are dropped.
    store = _make_store()
    if not store.get(limit=1).get("ids"):
        raise RuntimeError("Knowledge index missing: run python rag_cli.py ingest")
    results = store.similarity_search_with_score(query[:2000], k=max(k, 10))
    # Rank : donc vectors doit etre egale ou tres proche : pour ressemble smilaire 
    terms = set(re.findall(r"[a-z0-9]{3,}", query.lower()))
    candidates = [(doc, score) for doc, score in results if score <= max_distance]
    candidates.sort(key=lambda pair: float(pair[1]) - 0.015 * min(10, len(terms & set(re.findall(r"[a-z0-9]{3,}", pair[0].page_content.lower())))))
    return [Intel(id=doc.metadata["id"], title=doc.metadata["title"],
                  text=doc.metadata["body"], distance=round(float(score), 3))
            for doc, score in candidates[:k]]



def keep_valid_sources(sources: list[str], intel: list[Intel]) -> list[str]:
    # A model can invent a citation. We keep only ids that were really given to it.
    valid = {i.id for i in intel}
    return [s for s in dict.fromkeys(sources) if s in valid]