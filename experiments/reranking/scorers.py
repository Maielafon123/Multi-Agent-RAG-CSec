"""Deterministic test scorer and lazy optional Sentence Transformers adapter."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from importlib.metadata import PackageNotFoundError, version
from inspect import signature
from time import perf_counter

from .core import Pair, validate_scores

DEFAULT_MODEL = "cross-encoder/ms-marco-MiniLM-L6-v2"
DEFAULT_REVISION = "233902d25c440f23af6f7d6e94d2946bac0bee0a"


class DeterministicScorer:
    """Inject test-only scores keyed by exact text pairs; does not use qrels."""
    kind = "deterministic_fixture"

    def __init__(self, scores: Mapping[Pair, float]):
        self._scores = dict(scores)

    def __call__(self, pairs: Sequence[Pair]) -> list[float]:
        return [self._scores[pair] for pair in pairs]


class CrossEncoderScorer:
    """One lazy model instance, raw scalar logits, explicit device and limits."""
    kind = "cross_encoder"

    def __init__(self, model_id: str = DEFAULT_MODEL, *, revision: str | None = None,
                 device: str = "cpu", batch_size: int = 16, max_length: int = 256,
                 local_files_only: bool = True):
        for label, value in (("batch_size", batch_size), ("max_length", max_length)):
            if type(value) is not int or value <= 0:
                raise ValueError(f"{label} must be a positive integer")
        if not isinstance(model_id, str) or not model_id.strip():
            raise ValueError("model_id must be non-empty")
        if not isinstance(device, str) or not device.strip():
            raise ValueError("device must be non-empty")
        self.model_id = model_id
        self.revision = DEFAULT_REVISION if revision is None and model_id == DEFAULT_MODEL else revision
        self.device = device
        self.batch_size = batch_size
        self.max_length = max_length
        self.local_files_only = local_files_only
        self.load_ms: float | None = None
        self.package_version: str | None = None
        self.resolved_revision: str | None = None
        self._model = None
        self._predict_kwargs = None
        self._load_error: str | None = None

    def load(self) -> None:
        """Check runtime API before model construction; never silently drop settings."""
        if self._model is not None:
            return
        if self._load_error is not None:
            raise RuntimeError(self._load_error)
        started = perf_counter()
        try:
            try:
                self.package_version = version("sentence-transformers")
            except PackageNotFoundError:
                pass
            from sentence_transformers import CrossEncoder
            from torch.nn import Identity

            constructor = signature(CrossEncoder).parameters
            kwargs = {
                "device": self.device, "max_length": self.max_length,
                "revision": self.revision, "local_files_only": self.local_files_only,
                "trust_remote_code": False,
            }
            unsupported = set(kwargs) - set(constructor)
            if unsupported:
                raise RuntimeError(f"CrossEncoder constructor missing settings: {sorted(unsupported)}; sentence-transformers={self.package_version}")
            parameters = signature(CrossEncoder.predict).parameters
            activation = ("activation_fn" if "activation_fn" in parameters
                          else "activation_fct" if "activation_fct" in parameters else None)
            if activation is None:
                raise RuntimeError("CrossEncoder.predict does not expose a logit activation override")
            predict_kwargs = {
                "batch_size": self.batch_size, "show_progress_bar": False,
                "convert_to_numpy": True, "apply_softmax": False, activation: Identity(),
            }
            unsupported = set(predict_kwargs) - set(parameters)
            if unsupported:
                raise RuntimeError(f"CrossEncoder.predict missing settings: {sorted(unsupported)}; sentence-transformers={self.package_version}")
            model = CrossEncoder(self.model_id, **kwargs)
            model_config = getattr(getattr(model, "model", None), "config", None)
            self.resolved_revision = getattr(model_config, "_commit_hash", None)
            self._predict_kwargs = predict_kwargs
            self._model = model
        except Exception as exc:
            self._load_error = f"{type(exc).__name__}: {exc}"
            raise RuntimeError(self._load_error) from exc
        finally:
            self.load_ms = (perf_counter() - started) * 1000

    def __call__(self, pairs: Sequence[Pair]) -> list[float]:
        if not pairs:
            return []
        self.load()
        # predict batches internally; passing every pair as text only.
        raw = self._model.predict(list(pairs), **self._predict_kwargs)
        return validate_scores(raw, len(pairs))
