"""Multi-source AI detection engine (pure-NumPy IsolationForest + TF-IDF LogisticRegression)."""

from __future__ import annotations
import numpy as np
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

import  joblib


from .data_generator import generate_training_data
from .features import (
    extract_auth_features,
    extract_cloud_features,
    extract_database_features,
    extract_text_payload,
)
from .schema import ExplanationFactor, LogSource, NormalizedLog, ScoredLog

DEFAULT_ANOMALY_THRESHOLD = 0.60
_EULER_GAMMA = 0.5772156649
_WORD_RE = re.compile(r"[a-z0-9_./:=<>'-]+")

_NUMERIC_EXTRACTORS: dict[str, Callable[[NormalizedLog], list[float]]] = {
    "auth_logs": extract_auth_features,
    "cloud_logs": extract_cloud_features,
    "database_logs": extract_database_features,
}

_FEATURE_NAMES: dict[str, tuple[str, ...]] = {
    "auth_logs": (
        "login_hour_utc",
        "off_hours_flag",
        "foreign_location_flag",
        "failed_login_flag",
        "failed_attempt_count",
        "success_after_failures",
        "suspicious_auth_context",
    ),
    "cloud_logs": (
        "off_hours_flag",
        "foreign_location_flag",
        "policy_or_iam_change",
        "bucket_made_public",
        "logging_tamper_flag",
        "status_severity_level",
    ),
    "database_logs": (
        "off_hours_flag",
        "rows_returned",
        "export_volume_mb",
        "select_star_flag",
        "sensitive_table_flag",
        "bulk_export_flag",
        "status_severity_level",
    ),
}


def _avg_path_length(n: int) -> float:
    """Average path length of unsuccessful search in a BST (Liu, Ting & Zhou, 2008)."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1) + _EULER_GAMMA) - (2.0 * (n - 1) / n)


@dataclass
class _IsolationNode:
    """Node in a single Isolation Tree."""

    size: int
    split_feature: int | None = None
    split_value: float | None = None
    left: "_IsolationNode | None" = None
    right: "_IsolationNode | None" = None


def _build_tree(X: np.ndarray, depth: int, max_depth: int, rng: np.random.Generator) -> _IsolationNode:
    n_samples, n_features = X.shape
    if depth >= max_depth or n_samples <= 1:
        return _IsolationNode(size=n_samples)

    col_mins = X.min(axis=0)
    col_maxs = X.max(axis=0)
    valid_cols = np.where(col_maxs > col_mins)[0]
    if len(valid_cols) == 0:
        return _IsolationNode(size=n_samples)

    feat = int(rng.choice(valid_cols))
    threshold = float(rng.uniform(col_mins[feat], col_maxs[feat]))
    left_mask = X[:, feat] < threshold
    return _IsolationNode(
        size=n_samples,
        split_feature=feat,
        split_value=threshold,
        left=_build_tree(X[left_mask], depth + 1, max_depth, rng),
        right=_build_tree(X[~left_mask], depth + 1, max_depth, rng),
    )


def _path_length(x: np.ndarray, node: _IsolationNode, depth: int) -> float:
    if node.split_feature is None or node.left is None or node.right is None:
        return float(depth) + _avg_path_length(node.size)
    if x[node.split_feature] < float(node.split_value):
        return _path_length(x, node.left, depth + 1)
    return _path_length(x, node.right, depth + 1)


@dataclass
class CalibratedIsolationModel:
    """Z-score standardized IsolationForest + baseline deviation anomaly scorer."""

    mean: np.ndarray
    scale: np.ndarray
    trees: list[_IsolationNode]
    sample_size: int
    score_midpoint: float
    rms_baseline_p98: float
    steepness: float = 18.0

    def _raw_iforest_score(self, x_scaled: np.ndarray) -> float:
        c_n = _avg_path_length(self.sample_size)
        if c_n <= 0:
            return 0.5
        avg_depth = sum(_path_length(x_scaled, tree, 0) for tree in self.trees) / len(self.trees)
        return 2.0 ** (-avg_depth / c_n)

    def score(self, features: list[float]) -> float:
        """Score a single feature vector in [0.0, 1.0] combining tree depth and baseline Z-deviation."""
        arr = np.asarray(features, dtype=float)
        scaled = (arr - self.mean) / self.scale

        raw = self._raw_iforest_score(scaled)
        exponent = max(-30.0, min(30.0, -self.steepness * (raw - self.score_midpoint)))
        p_iforest = 1.0 / (1.0 + math.exp(exponent))

        rms_z = float(np.sqrt(np.mean(scaled ** 2)))
        excess = max(0.0, rms_z - self.rms_baseline_p98)
        p_zdev = 1.0 - math.exp(-0.55 * (excess ** 2))

        combined = 1.0 - (1.0 - p_iforest) * (1.0 - p_zdev)
        return round(min(0.9999, max(0.0, combined)), 4)

    def explain(self, features: list[float], feature_names: tuple[str, ...]) -> list[ExplanationFactor]:
        """Return top standardized feature deviations driving the anomaly score."""
        arr = np.asarray(features, dtype=float)
        z_vals = (arr - self.mean) / self.scale
        ranked = sorted(
            zip(feature_names, arr, z_vals),
            key=lambda item: abs(float(item[2])),
            reverse=True,
        )
        factors: list[ExplanationFactor] = []
        for name, raw_val, z in ranked[:4]:
            az = abs(float(z))
            if az < 1.0 and factors:
                continue
            impact = "high" if az >= 3.0 else ("medium" if az >= 1.5 else "low")
            factors.append(
                ExplanationFactor(
                    factor=name,
                    value=f"{raw_val:g} (z={z:+.1f}σ)",
                    impact=impact,
                )
            )
        return factors


def _fit_isolation_model(
    logs: list[NormalizedLog],
    extractor: Callable[[NormalizedLog], list[float]],
    n_estimators: int = 150,
    seed: int = 42,
) -> CalibratedIsolationModel:
    """Fit IsolationForest on normal baseline logs and calibrate score midpoint."""
    X = np.asarray([extractor(log) for log in logs], dtype=float)
    mean = X.mean(axis=0)
    std = X.std(axis=0)
    # Use a 0.25 floor so rare binary/policy flags turning from 0 -> 1 stand out clearly
    scale = np.maximum(std, 0.25)
    X_scaled = (X - mean) / scale

    n_samples = X_scaled.shape[0]
    psi = min(256, n_samples)
    max_depth = math.ceil(math.log2(max(psi, 2)))
    rng = np.random.default_rng(seed)

    trees: list[_IsolationNode] = []
    for _ in range(n_estimators):
        idx = rng.choice(n_samples, size=psi, replace=False)
        trees.append(_build_tree(X_scaled[idx], 0, max_depth, rng))

    c_n = _avg_path_length(psi)
    baseline_raw = np.array([
        2.0 ** (-(sum(_path_length(row, t, 0) for t in trees) / len(trees)) / c_n)
        for row in X_scaled
    ])
    p98 = float(np.percentile(baseline_raw, 98))
    baseline_rms = np.sqrt(np.mean(X_scaled ** 2, axis=1))
    rms_p98 = float(np.percentile(baseline_rms, 98))

    return CalibratedIsolationModel(
        mean=mean,
        scale=scale,
        trees=trees,
        sample_size=psi,
        score_midpoint=p98 + 0.03,
        rms_baseline_p98=rms_p98,
    )


def _tokenize(text: str, use_char_ngrams: bool) -> list[str]:
    words = _WORD_RE.findall(text.lower())
    tokens = list(words)
    tokens.extend(f"{words[i]}_{words[i + 1]}" for i in range(len(words) - 1))
    if use_char_ngrams:
        cleaned = f" {text.lower()} "
        for n in (3, 4):
            tokens.extend(f"c:{cleaned[i:i + n]}" for i in range(max(0, len(cleaned) - n + 1)))
    return tokens


@dataclass
class NumpyTfidfLogisticClassifier:
    """Lightweight TF-IDF + L2-regularized LogisticRegression classifier in NumPy."""

    use_char_ngrams: bool = False
    max_features: int = 3000
    vocab: dict[str, int] = field(default_factory=dict)
    idf: np.ndarray = field(default_factory=lambda: np.array([]))
    weights: np.ndarray = field(default_factory=lambda: np.array([]))
    bias: float = 0.0

    def _vectorize(self, texts: list[str]) -> np.ndarray:
        X = np.zeros((len(texts), len(self.vocab)), dtype=float)
        for row_idx, text in enumerate(texts):
            counts = Counter(_tokenize(text, self.use_char_ngrams))
            for tok, cnt in counts.items():
                col_idx = self.vocab.get(tok)
                if col_idx is not None:
                    X[row_idx, col_idx] = (1.0 + math.log(cnt)) * self.idf[col_idx]
        norms = np.linalg.norm(X, axis=1, keepdims=True)
        return np.where(norms > 0, X / np.maximum(norms, 1e-12), 0.0)

    def fit(self, texts: list[str], labels: list[int]) -> "NumpyTfidfLogisticClassifier":
        n_docs = len(texts)
        df: Counter[str] = Counter()
        total_tf: Counter[str] = Counter()
        for text in texts:
            toks = _tokenize(text, self.use_char_ngrams)
            total_tf.update(toks)
            df.update(set(toks))

        top_tokens = [tok for tok, _ in total_tf.most_common(self.max_features)]
        self.vocab = {tok: i for i, tok in enumerate(top_tokens)}
        self.idf = np.array([math.log((1.0 + n_docs) / (1.0 + df[tok])) + 1.0 for tok in top_tokens], dtype=float)

        X = self._vectorize(texts)
        y = np.asarray(labels, dtype=float)
        n_pos = max(1.0, float(y.sum()))
        n_neg = max(1.0, float(n_docs - y.sum()))
        sample_weights = np.where(y > 0.5, n_docs / (2.0 * n_pos), n_docs / (2.0 * n_neg))

        self.weights = np.zeros(X.shape[1], dtype=float)
        self.bias = 0.0
        lr = 2.0
        reg = 1e-3

        for _ in range(450):
            logits = np.clip(X @ self.weights + self.bias, -30.0, 30.0)
            probs = 1.0 / (1.0 + np.exp(-logits))
            err = (probs - y) * sample_weights
            grad_w = (X.T @ err) / n_docs + reg * self.weights
            grad_b = float(err.mean())
            self.weights -= lr * grad_w
            self.bias -= lr * grad_b

        return self

    def predict_proba(self, texts: list[str]) -> np.ndarray:
        X = self._vectorize(texts)
        logits = np.clip(X @ self.weights + self.bias, -30.0, 30.0)
        p1 = 1.0 / (1.0 + np.exp(-logits))
        return np.column_stack([1.0 - p1, p1])

    def explain_text(self, text: str) -> list[ExplanationFactor]:
        """Return top weighted TF-IDF tokens contributing to the prediction."""
        if not self.vocab:
            return []
        inv_vocab = {idx: tok for tok, idx in self.vocab.items()}
        vec = self._vectorize([text])[0]
        contribs = vec * self.weights
        nonzero = np.where(contribs > 0.005)[0]
        ranked = sorted(nonzero, key=lambda idx: float(contribs[idx]), reverse=True)
        factors: list[ExplanationFactor] = []
        for idx in ranked:
            tok = inv_vocab[int(idx)]
            if tok.startswith("c:"):
                continue
            val = float(contribs[idx])
            factors.append(
                ExplanationFactor(
                    factor=f"token:{tok}",
                    value=f"{val:+.2f} weight",
                    impact="high" if val >= 0.35 else "medium",
                )
            )
            if len(factors) >= 4:
                break
        return factors


def _fit_text_classifier(logs: list[NormalizedLog], labels: list[int], use_char_ngrams: bool) -> NumpyTfidfLogisticClassifier:
    texts = [extract_text_payload(log) for log in logs]
    return NumpyTfidfLogisticClassifier(use_char_ngrams=use_char_ngrams).fit(texts, labels)


def _explain_score(log: NormalizedLog, score: float) -> str:
    """Produce a concise human-readable explanation for why a log was scored as it was."""
    if score < DEFAULT_ANOMALY_THRESHOLD:
        return f"Normal baseline behavior for {log.source}"

    reasons: list[str] = []
    details_l = log.details.lower()
    if log.source == "auth_logs":
        if "fail" in log.event.lower() or "fail" in log.status.lower():
            reasons.append("multiple failed login attempts")
        if "unusual" in details_l or (log.location and not log.location.upper().endswith(", IN")):
            reasons.append(f"unusual location ({log.location})")
        if log.timestamp.hour < 6 or log.timestamp.hour >= 19:
            reasons.append("off-hours access")
    elif log.source == "web_logs":
        reasons.append(f"suspicious HTTP pattern ({log.event}, {log.status})")
    elif log.source == "endpoint_logs":
        if "lateral" in log.event.lower() or any(t in details_l for t in ("psexec", "invoke-command", "wmic /node", "ssh ")):
            reasons.append(f"lateral movement activity ({log.event})")
        else:
            reasons.append(f"high-risk endpoint command ({log.event})")
    elif log.source == "cloud_logs":
        if "public" in details_l:
            reasons.append("storage visibility changed to PUBLIC")
        else:
            reasons.append(f"sensitive cloud policy action ({log.event})")
    elif log.source == "database_logs":
        if "select *" in details_l or "bulk" in log.event.lower():
            reasons.append("large bulk data export from sensitive table")
        else:
            reasons.append("abnormal database query volume")

    return "; ".join(reasons) if reasons else f"Anomalous deviation detected in {log.source}"


class MultiSourceDetector:
    """Orchestrates the 5 specialized per-source AI detectors."""

    def __init__(self, threshold: float = DEFAULT_ANOMALY_THRESHOLD) -> None:
        self.threshold = threshold
        self.numeric_models: dict[LogSource, CalibratedIsolationModel] = {}
        self.text_models: dict[LogSource, NumpyTfidfLogisticClassifier] = {}
        self.trained_samples: dict[str, int] = {}

    def train(self, extra_feedback: list[tuple[NormalizedLog, int]] | None = None) -> dict[str, int]:
        """Train all 5 models on generated baseline/synthetic data plus optional analyst feedback."""
        dataset = generate_training_data()
        return self.train_from_dataset(dataset, extra_feedback=extra_feedback)

    def train_from_dataset(
        self,
        dataset: dict[str, tuple[list[NormalizedLog], list[int]]],
        extra_feedback: list[tuple[NormalizedLog, int]] | None = None,
    ) -> dict[str, int]:
        """Train all 5 models from a provided per-source (logs, labels) dataset."""
        if extra_feedback:
            for log, label in extra_feedback:
                logs_list, labels_list = dataset[log.source]
                for _ in range(5):
                    logs_list.append(log)
                    labels_list.append(label)

        for source, extractor in _NUMERIC_EXTRACTORS.items():
            logs, labels = dataset[source]
            normal_only = [log for log, lbl in zip(logs, labels) if lbl == 0]
            self.numeric_models[source] = _fit_isolation_model(normal_only, extractor)
            self.trained_samples[source] = len(normal_only)

        for source, use_char in (("web_logs", True), ("endpoint_logs", False)):
            logs, labels = dataset[source]
            self.text_models[source] = _fit_text_classifier(logs, labels, use_char_ngrams=use_char)
            self.trained_samples[source] = len(logs)

        return dict(self.trained_samples)

    def score_log(self, log: NormalizedLog) -> ScoredLog:
        """Route a normalized log to its matching AI model and return its anomaly score."""
        if log.source in self.numeric_models:
            extractor = _NUMERIC_EXTRACTORS[log.source]
            feats = extractor(log)
            model = self.numeric_models[log.source]
            score = model.score(feats)
            factors = model.explain(feats, _FEATURE_NAMES[log.source]) if score >= self.threshold else []
            model_name = "IsolationForest (Calibrated)"
        elif log.source in self.text_models:
            text = extract_text_payload(log)
            clf = self.text_models[log.source]
            score = round(float(clf.predict_proba([text])[0][1]), 4)
            factors = clf.explain_text(text) if score >= self.threshold else []
            model_name = "TF-IDF + LogisticRegression"
        else:
            raise ValueError(f"No model registered for source: {log.source}")

        return ScoredLog(
            log=log,
            anomaly_score=score,
            is_anomalous=score >= self.threshold,
            model_name=model_name,
            reason=_explain_score(log, score),
            explanation_factors=factors,
        )

    def save(self, path: str | Path) -> Path:
        """Persist trained models and metadata to disk."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, target)
        return target

    @classmethod
    def load_or_train(cls, path: str | Path) -> "MultiSourceDetector":
        """Load persisted models from disk, or train and save if absent."""
        target = Path(path)
        if target.exists():
            return joblib.load(target)
        detector = cls()
        detector.train()
        detector.save(target)
        return detector
