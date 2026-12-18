"""retrieve(query, language, k): hybrid search on Azure AI Search, or local BM25 fallback."""
from __future__ import annotations

import math
import re
import time
from collections import Counter
from functools import lru_cache

from common import metrics, tracing
from common.config import get_settings
from common.logging_utils import get_logger
from rag.ingest import load_chunks

log = get_logger("rag")
_TOKEN = re.compile(r"[a-z0-9]+")


def _tok(t: str) -> list[str]:
    return _TOKEN.findall(t.lower())


class _BM25:
    def __init__(self, docs: list[dict], k1: float = 1.5, b: float = 0.75):
        self.docs = docs
        self.tf = [Counter(_tok(d["content"] + " " + d["cwe_id"] + " " + d["owasp_id"] + " " + d["topic"])) for d in docs]
        self.len = [sum(t.values()) for t in self.tf]
        self.avg = sum(self.len) / max(1, len(self.len))
        df = Counter(w for t in self.tf for w in t)
        n = len(docs)
        self.idf = {w: math.log(1 + (n - c + 0.5) / (c + 0.5)) for w, c in df.items()}
        self.k1, self.b = k1, b

    def search(self, q: str, k: int) -> list[tuple[float, dict]]:
        terms = _tok(q)
        scored = []
        for i, tf in enumerate(self.tf):
            s = sum(self.idf.get(w, 0) * tf[w] * (self.k1 + 1) /
                    (tf[w] + self.k1 * (1 - self.b + self.b * self.len[i] / self.avg)) for w in terms if w in tf)
            if s > 0:
                scored.append((s, self.docs[i]))
        return sorted(scored, key=lambda x: -x[0])[:k]


@lru_cache
def _local_index() -> _BM25:
    return _BM25(load_chunks())


def retrieve(query: str, language: str | None = None, k: int | None = None, cwe: str | None = None) -> list[dict]:
    """Return passages [{content, source, cwe_id, owasp_id, score}] most relevant to the query."""
    index = "azure" if get_settings().azure_search_endpoint else "local"
    t0 = time.perf_counter()
    with tracing.span("rag.retrieve", **{"cg.index": index, "cg.k": k or get_settings().rag_top_k}) as sp:
        out = _retrieve(query, language, k, cwe)
        sp.set_attribute("cg.hits", len(out))
    metrics.RAG_LATENCY.labels(index).observe((time.perf_counter() - t0) * 1000)
    if not out:
        metrics.RAG_EMPTY.labels(index).inc()
    return out


def _retrieve(query: str, language: str | None, k: int | None, cwe: str | None) -> list[dict]:
    s = get_settings()
    k = k or s.rag_top_k
    if s.azure_search_endpoint:
        try:
            return _azure_retrieve(query, language, k)
        except Exception as e:  # pragma: no cover
            metrics.RETRIES.labels("rag", "SEARCH_FALLBACK").inc()
            log.warning(f"Azure AI Search failed, using local index: {e}")
    q = f"{query} {cwe or ''}"
    res = _local_index().search(q, k * 3)
    out = []
    for score, d in res:
        if language and d["language"] not in ("any", language, ""):
            continue
        if cwe and d["cwe_id"] == cwe:
            score *= 2
        out.append({**{x: d[x] for x in ("content", "source", "cwe_id", "owasp_id", "title")}, "score": round(score, 3)})
    return sorted(out, key=lambda x: -x["score"])[:k]


def _azure_retrieve(query: str, language: str | None, k: int) -> list[dict]:  # pragma: no cover
    from azure.search.documents import SearchClient
    from azure.search.documents.models import VectorizedQuery

    from common.config import search_credential
    from common.llm import get_embeddings

    s = get_settings()
    client = SearchClient(s.azure_search_endpoint, s.azure_search_index, search_credential())
    vec = get_embeddings().embed_query(query)
    flt = f"language eq '{language}' or language eq 'any'" if language else None
    results = client.search(search_text=query, vector_queries=[VectorizedQuery(
        vector=vec, k_nearest_neighbors=k, fields="content_vector")], filter=flt, top=k)
    return [{"content": r["content"], "source": r["source"], "cwe_id": r.get("cwe_id"), "owasp_id": r.get("owasp_id"),
             "title": r.get("title"), "score": r["@search.score"]} for r in results]


def security_knowledge_search_tool():
    """LangChain tool wrapper so agents can call the knowledge base."""
    from langchain_core.tools import tool

    @tool
    def security_knowledge_search(query: str, language: str = "python") -> str:
        """Search OWASP, CWE, secure-coding and organisation standards. Returns passages with sources."""
        return "\n\n".join(f"[{p['source']}]\n{p['content']}" for p in retrieve(query, language))

    return security_knowledge_search
