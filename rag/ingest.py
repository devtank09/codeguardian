"""RAG ingestion: chunk knowledge documents (heading-level, with metadata) and upload them to
Azure AI Search with embeddings. `load_chunks()` is also used by the local fallback retriever.

Usage: python -m rag.ingest            (requires AZURE_SEARCH_ENDPOINT + Azure OpenAI)
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

KNOWLEDGE_DIR = Path(__file__).parent / "knowledge"
MAX_CHARS = 3000  # ~750 tokens
OVERLAP = 400  # ~12%


def _split(text: str) -> list[str]:
    if len(text) <= MAX_CHARS:
        return [text]
    out, i = [], 0
    while i < len(text):
        out.append(text[i:i + MAX_CHARS])
        i += MAX_CHARS - OVERLAP
    return out


def load_chunks(directory: Path = KNOWLEDGE_DIR) -> list[dict]:
    chunks = []
    for f in sorted(directory.glob("*.md")):
        text = f.read_text(encoding="utf-8")
        m = re.search(r"^---\s*\nsource:\s*(.+?)\n---", text, re.S)
        source = m.group(1).strip() if m else f.name
        for sec in re.split(r"^## ", text, flags=re.M)[1:]:
            heading, _, body = sec.partition("\n")
            meta = {}
            mm = re.search(r"<!--\s*meta:(.*?)-->", body)
            if mm:
                for kv in mm.group(1).split(";"):
                    if "=" in kv:
                        k, v = kv.split("=", 1)
                        meta[k.strip()] = v.strip()
                body = body.replace(mm.group(0), "")
            for j, part in enumerate(_split(body.strip())):
                cid = hashlib.md5(f"{f.name}:{heading}:{j}".encode(), usedforsecurity=False).hexdigest()
                chunks.append({
                    "id": cid, "title": heading.strip(), "content": f"{heading.strip()}\n{part}",
                    "source": f"{source} — {heading.strip()}", "topic": meta.get("topic", ""),
                    "language": meta.get("language", "any"), "cwe_id": meta.get("cwe_id", ""),
                    "owasp_id": meta.get("owasp_id", ""), "rule_id": meta.get("rule_id", ""),
                    "mandatory": meta.get("mandatory", "false") == "true",
                })
    return chunks


def create_index_and_upload() -> int:  # pragma: no cover - needs Azure
    from azure.search.documents import SearchClient
    from azure.search.documents.indexes import SearchIndexClient
    from azure.search.documents.indexes.models import (
        HnswAlgorithmConfiguration, SearchableField, SearchField, SearchFieldDataType, SearchIndex,
        SimpleField, VectorSearch, VectorSearchProfile)

    from common.config import get_settings
    from common.llm import get_embeddings

    s = get_settings()
    from common.config import search_credential
    cred = search_credential()
    emb = get_embeddings()
    chunks = load_chunks()
    vectors = emb.embed_documents([c["content"] for c in chunks])
    dims = len(vectors[0])
    fields = [
        SimpleField(name="id", type=SearchFieldDataType.String, key=True),
        SearchableField(name="content", type=SearchFieldDataType.String),
        SearchableField(name="title", type=SearchFieldDataType.String),
        SimpleField(name="source", type=SearchFieldDataType.String),
        SimpleField(name="topic", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="language", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="cwe_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="owasp_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="rule_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="mandatory", type=SearchFieldDataType.Boolean, filterable=True),
        SearchField(name="content_vector", type=SearchFieldDataType.Collection(SearchFieldDataType.Single),
                    searchable=True, vector_search_dimensions=dims, vector_search_profile_name="hnsw"),
    ]
    index = SearchIndex(name=s.azure_search_index, fields=fields, vector_search=VectorSearch(
        algorithms=[HnswAlgorithmConfiguration(name="algo")],
        profiles=[VectorSearchProfile(name="hnsw", algorithm_configuration_name="algo")]))
    SearchIndexClient(s.azure_search_endpoint, cred).create_or_update_index(index)
    client = SearchClient(s.azure_search_endpoint, s.azure_search_index, cred)
    docs = [{**c, "content_vector": v} for c, v in zip(chunks, vectors)]
    for i in range(0, len(docs), 100):
        client.upload_documents(docs[i:i + 100])
    return len(docs)


if __name__ == "__main__":
    print(f"uploaded {create_index_and_upload()} chunks")
