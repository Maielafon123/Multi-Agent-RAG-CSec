"""Эмбеддинги CodeRankEmbed с CLS-пулингом."""

from __future__ import annotations

from functools import lru_cache

from sentence_transformers.base.modules import Transformer
from sentence_transformers.sentence_transformer.modules import Pooling
from sentence_transformers import SentenceTransformer

from csec.config import EMBEDDING_MODEL


@lru_cache(maxsize=1)
def get_model() -> SentenceTransformer:
    """Лениво загрузить модель эмбеддингов (один раз за процесс)."""
    encoder = Transformer(EMBEDDING_MODEL, model_kwargs={"add_pooling_layer": False})
    pooling = Pooling(encoder.get_embedding_dimension(), pooling_mode="cls")
    return SentenceTransformer(modules=[encoder, pooling])


def embed_documents(texts: list[str]) -> list[list[float]]:
    """
    Закодировать документы для записи в Qdrant.
    Векторы нормализуются для поиска по косинусному сходству.
    """
    model = get_model()
    vectors = model.encode(texts, normalize_embeddings=True, show_progress_bar=True)
    return [v.tolist() for v in vectors]


def embed_query(text: str) -> list[float]:
    """
    Закодировать поисковый запрос (код пользователя).
    """
    model = get_model()
    vector = model.encode(text, normalize_embeddings=True)
    return vector.tolist()
