"""Optional transformer classifier (env DETECTOR_MODEL). Needs requirements-ml.txt; env DETECTOR_DEVICE=cuda runs it on a GPU."""
from __future__ import annotations

import logging
import os
import threading

log = logging.getLogger("detector.ml")

INJECTION_LABELS = {"injection", "jailbreak", "label_1", "malicious", "unsafe", "1"}


class Classifier:
    def __init__(self, model_id: str, max_chars: int = 4000):
        self.name = model_id.rsplit("/", 1)[-1]
        self.model_id = model_id
        self.max_chars = max_chars
        self._pipe = None
        self._lock = threading.Lock()
        self.error: str | None = None

    def load(self) -> None:
        with self._lock:
            if self._pipe is not None:
                return
            try:
                from transformers import pipeline  # imported lazily: optional dependency
                device = os.environ.get("DETECTOR_DEVICE") or "cpu"  # transformers takes "cpu", "cuda", "cuda:1"
                self._pipe = pipeline("text-classification", model=self.model_id, device=device, truncation=True,
                                      max_length=512)
                log.info("loaded %s on %s", self.model_id, device)
            except Exception as e:  # missing package, no network, bad model id
                self.error = f"{type(e).__name__}: {e}"
                log.error("model load failed: %s", self.error)
                raise

    @property
    def ready(self) -> bool:
        return self._pipe is not None

    def score(self, text: str) -> float:
        if self._pipe is None:
            return 0.0
        out = self._pipe(text[: self.max_chars])[0]
        label = str(out["label"]).lower()
        return float(out["score"]) if label in INJECTION_LABELS else 1.0 - float(out["score"])
