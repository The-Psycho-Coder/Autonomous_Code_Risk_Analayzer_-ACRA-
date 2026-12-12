"""FAISS-backed retrieval over the curated local security pattern set."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


class KnowledgeBaseError(Exception):
    """Raised when the OWASP reference set cannot be embedded or searched."""


class KnowledgeBase:
    """Embed reference patterns once and retrieve nearest examples with FAISS."""

    def __init__(self, client: Any, patterns_path: Path) -> None:
        try:
            import faiss
            import numpy as np
        except ImportError as exc:
            raise KnowledgeBaseError(
                "AI retrieval requires the optional FAISS and NumPy packages. "
                "Install requirements-ai.txt or use the Docker image."
            ) from exc

        try:
            patterns = json.loads(patterns_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise KnowledgeBaseError(f"Could not load security patterns: {exc}") from exc
        if not isinstance(patterns, list) or not patterns:
            raise KnowledgeBaseError("The security pattern file is empty or invalid.")

        self.client = client
        self.faiss = faiss
        self.numpy = np
        self.patterns = patterns
        texts = [
            f"{item['category']}: {item['description']}\n"
            f"Vulnerable example: {item['bad_code_pattern']}\n"
            f"Suggested fix: {item['fix']}"
            for item in patterns
        ]
        from openai import OpenAIError

        try:
            response = client.embeddings.create(
                model="text-embedding-3-small",
                input=texts,
            )
        except OpenAIError as exc:
            raise KnowledgeBaseError(f"Could not embed security references: {exc}") from exc

        vectors = np.asarray([item.embedding for item in response.data], dtype="float32")
        if vectors.ndim != 2 or vectors.shape[0] != len(patterns):
            raise KnowledgeBaseError("The embeddings provider returned an invalid vector set.")
        faiss.normalize_L2(vectors)
        self.index = faiss.IndexFlatIP(vectors.shape[1])
        self.index.add(vectors)

    def search(self, query: str, limit: int = 3) -> list[dict[str, Any]]:
        """Return the closest reference patterns for a code chunk."""
        from openai import OpenAIError

        try:
            response = self.client.embeddings.create(
                model="text-embedding-3-small",
                input=[query],
            )
        except OpenAIError as exc:
            raise KnowledgeBaseError(f"Could not embed source for retrieval: {exc}") from exc

        vector = self.numpy.asarray([response.data[0].embedding], dtype="float32")
        self.faiss.normalize_L2(vector)
        scores, indexes = self.index.search(vector, min(limit, len(self.patterns)))
        return [
            {**self.patterns[index], "similarity_score": float(score)}
            for score, index in zip(scores[0], indexes[0])
            if index >= 0
        ]
