"""Общие настройки MVP: Qdrant, эмбеддинги и стратегии чанкинга."""

from pathlib import Path

from langchain_text_splitters import RecursiveCharacterTextSplitter

# Подключение к локальному Qdrant (Docker).
QDRANT_HOST = "localhost"
QDRANT_PORT = 6333

# Имена коллекций для Сканера и Критика.
COLLECTION_EXPLOITS = "exploits_coderank"
COLLECTION_FALSE_POSITIVES = "false_positives_coderank"

# Размер вектора должен совпадать с размерностью коллекций CodeRankEmbed.
EMBEDDING_MODEL = "nomic-ai/CodeRankEmbed"
VECTOR_SIZE = 768

# Сбалансированный датасет Насти (bad/good по 5 CWE).
PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = PROJECT_ROOT / "data" / "dataset.jsonl"
METADATA_PATH = PROJECT_ROOT / "data" / "metadata_balanced.jsonl"

# Пустой set = брать все CWE из jsonl. Пример: {"CWE78", "CWE134"}.
MVP_CWES: set[str] = set()

# None = загрузить все подходящие строки; число = ограничить размер ingest.
MVP_MAX_SAMPLES: int | None = None

# Exploits: мелкие чанки, чтобы не размыть уязвимый паттерн.
EXPLOIT_SPLITTER = RecursiveCharacterTextSplitter(
    chunk_size=512,
    chunk_overlap=128,
    separators=["\n\n", "\n", ";", "{", "}", " "],
)

# False positives: крупнее, чтобы сохранить контекст «почему код безопасен».
FP_SPLITTER = RecursiveCharacterTextSplitter(
    chunk_size=1024,
    chunk_overlap=256,
    separators=["\n\n", "\n", "class ", "void ", "int ", "char ", " "],
)
