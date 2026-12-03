import time
from functools import lru_cache

import httpx

from langchain_core.prompts import ChatPromptTemplate
from langchain_ollama import ChatOllama

from .config import EMBED_MODEL, KEEP_ALIVE, MODEL, OLLAMA_URL, AI_CONTEXT
from .prompts import SYSTEM_PROMPT
from .schemas import Verdict

# Same prompt for all models
prompt = ChatPromptTemplate.from_messages(
    [
        ("system", SYSTEM_PROMPT),
        (
            "human",
            "<email>\n{text}\n</email>\n\n"
            "<automated_checks>\n{checks}\n</automated_checks>\n\n"
            "<knowledge>\n{knowledge}\n</knowledge>",
        ),
    ]
)


@lru_cache(maxsize=4)
def _chain(model: str):
    # One chain per model name
    llm = ChatOllama(
        model=model,
        base_url=OLLAMA_URL,
        temperature=0,
        num_ctx=AI_CONTEXT,
        num_predict=768,
        keep_alive=KEEP_ALIVE,            # unload on completion for constrained RAM
        client_kwargs={"timeout": 300},   # a big model on a CPU can be slow
    )
    return prompt | llm.with_structured_output(Verdict)


def analyze_text(text: str, checks: str = "none", knowledge: str = "none",
                 model: str = MODEL) -> Verdict:
    return _chain(model).invoke({"text": text, "checks": checks, "knowledge": knowledge})


def warm_up() -> float:
    """Load both models into memory now, so the first real request does not pay the cold start
    (measured: about 220 s of a 373 s evaluation run). Failures are ignored: Ollama may be off,
    and the real request will then report it properly."""
    started = time.perf_counter()
    requests = (
        ("/api/generate", {"model": MODEL, "prompt": "", "keep_alive": KEEP_ALIVE}),
        ("/api/embed", {"model": EMBED_MODEL, "input": "warm up", "keep_alive": KEEP_ALIVE}),
    )
    for path, payload in requests:
        try:
            httpx.post(f"{OLLAMA_URL}{path}", json=payload, timeout=300)
        except Exception:
            pass
    return time.perf_counter() - started