"""Training, model comparison, and evaluation pipeline for Phishing Email Detection."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

os.environ.setdefault("MPLCONFIGDIR", "/tmp/matplotlib")

import joblib
import matplotlib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.svm import LinearSVC

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from features import FEATURE_NAMES, build_pipeline  # noqa: E402

BASE_DIR = Path(__file__).resolve().parent
DATA_PATH = BASE_DIR / "data" / "emails_dataset.csv"
MODEL_DIR = BASE_DIR / "model"
MODEL_PATH = MODEL_DIR / "phishing_model.joblib"
ARTIFACTS_DIR = BASE_DIR / "artifacts"
CONFUSION_MATRIX_PATH = ARTIFACTS_DIR / "confusion_matrix.png"
FEATURE_IMPORTANCE_PATH = ARTIFACTS_DIR / "feature_importance.png"
REPORT_JSON_PATH = ARTIFACTS_DIR / "evaluation_report.json"
REPORT_MD_PATH = ARTIFACTS_DIR / "evaluation_report.md"


def get_feature_names(pipeline: Any) -> list[str]:
    """Retrieve labeled feature names from the fitted FeatureUnion pipeline."""
    union = pipeline.named_steps["features"]
    numeric_names = [f"[STRUCT] {name}" for name in FEATURE_NAMES]
    tfidf_vec = union.named_transformers["tfidf"].named_steps["vectorizer"]
    tfidf_names = [f"[TEXT] {tok}" for tok in tfidf_vec.get_feature_names_out()]
    return numeric_names + tfidf_names


def extract_top_features(pipeline: Any, top_n: int = 16) -> list[dict[str, Any]]:
    """Extract top influential features from the fitted classifier."""
    names = get_feature_names(pipeline)
    clf = pipeline.named_steps["clf"]

    weights: np.ndarray | None = None
    is_signed = True

    if hasattr(clf, "coef_"):
        weights = np.asarray(clf.coef_[0], dtype=float)
    elif hasattr(clf, "calibrated_classifiers_"):
        coefs = []
        for cal in clf.calibrated_classifiers_:
            est = getattr(cal, "estimator", None)
            if est is not None and hasattr(est, "coef_"):
                coefs.append(np.asarray(est.coef_[0], dtype=float))
        if coefs:
            weights = np.mean(coefs, axis=0)
    elif hasattr(clf, "feature_importances_"):
        weights = np.asarray(clf.feature_importances_, dtype=float)
        is_signed = False

    if weights is None:
        return []

    if is_signed:
        # Pick top positive (Phishing) and top negative (Safe) drivers
        half = max(1, top_n // 2)
        pos_idx = np.argsort(weights)[::-1][:half]
        neg_idx = np.argsort(weights)[:half]
        chosen = list(pos_idx) + list(reversed(neg_idx))
        # Deduplicate while preserving order
        seen: set[int] = set()
        ordered: list[int] = []
        for idx in chosen:
            if int(idx) not in seen:
                seen.add(int(idx))
                ordered.append(int(idx))
        ordered.sort(key=lambda i: abs(weights[i]), reverse=True)
    else:
        ordered = [int(i) for i in np.argsort(weights)[::-1][:top_n]]

    results: list[dict[str, Any]] = []
    for idx in ordered:
        w = float(weights[idx])
        direction = "Phishing" if (not is_signed or w >= 0) else "Safe"
        results.append(
            {
                "feature": names[idx],
                "weight": round(w, 4),
                "abs_weight": round(abs(w), 4),
                "direction": direction,
            }
        )
    return results


def plot_confusion_matrix(cm: np.ndarray, output_path: Path, model_name: str) -> None:
    """Save a styled confusion matrix chart as PNG."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(6.4, 5.2), dpi=150)
    fig.patch.set_facecolor("#0f172a")
    ax.set_facecolor("#1e293b")

    im = ax.imshow(cm, interpolation="nearest", cmap="Blues")
    cbar = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    cbar.ax.tick_params(colors="#cbd5e1")

    labels = ["Safe (0)", "Phishing (1)"]
    ax.set(
        xticks=np.arange(len(labels)),
        yticks=np.arange(len(labels)),
        xticklabels=labels,
        yticklabels=labels,
        ylabel="Actual Label",
        xlabel="Predicted Label",
        title=f"Confusion Matrix — {model_name}",
    )
    ax.title.set_color("#f1f5f9")
    ax.title.set_fontsize(12)
    ax.title.set_fontweight("bold")
    ax.xaxis.label.set_color("#cbd5e1")
    ax.yaxis.label.set_color("#cbd5e1")
    ax.tick_params(colors="#e2e8f0")

    thresh = cm.max() / 2.0 if cm.size else 0
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            color = "#0f172a" if cm[i, j] > thresh else "#f8fafc"
            ax.text(
                j,
                i,
                f"{cm[i, j]}",
                ha="center",
                va="center",
                color=color,
                fontsize=15,
                fontweight="bold",
            )

    for spine in ax.spines.values():
        spine.set_edgecolor("#334155")

    plt.tight_layout()
    fig.savefig(output_path, facecolor=fig.get_facecolor())
    plt.close(fig)


def plot_feature_importance(
    top_features: list[dict[str, Any]], output_path: Path, model_name: str
) -> None:
    """Save a horizontal bar chart of top phishing & safe feature weights."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if not top_features:
        return

    # Sort by signed weight for clear visual separation
    ordered = sorted(top_features, key=lambda item: item["weight"])
    labels = [item["feature"] for item in ordered]
    values = [item["weight"] for item in ordered]
    colors = ["#ef4444" if v >= 0 else "#22c55e" for v in values]

    fig, ax = plt.subplots(figsize=(8.6, 5.8), dpi=150)
    fig.patch.set_facecolor("#0f172a")
    ax.set_facecolor("#1e293b")

    y_pos = np.arange(len(labels))
    ax.barh(y_pos, values, color=colors, edgecolor="#0f172a", height=0.68)
    ax.axvline(0, color="#64748b", linewidth=1.0, linestyle="--")
    ax.set_yticks(y_pos)
    ax.set_yticklabels(labels, fontsize=9, color="#e2e8f0")
    ax.set_xlabel("Model Weight / Contribution (Negative = Safe, Positive = Phishing)", color="#cbd5e1")
    ax.set_title(f"Top Discriminative Features — {model_name}", color="#f1f5f9", fontsize=12, fontweight="bold")
    ax.tick_params(axis="x", colors="#cbd5e1")
    ax.grid(axis="x", color="#334155", alpha=0.5, linestyle=":")

    for spine in ax.spines.values():
        spine.set_edgecolor("#334155")

    plt.tight_layout()
    fig.savefig(output_path, facecolor=fig.get_facecolor())
    plt.close(fig)


def train_and_evaluate(
    data_path: Path = DATA_PATH,
    model_path: Path = MODEL_PATH,
    artifacts_dir: Path = ARTIFACTS_DIR,
    test_size: float = 0.2,
    random_state: int = 42,
) -> dict[str, Any]:
    """Train candidate pipelines, select the best model, evaluate, and save artifacts."""
    df = pd.read_csv(data_path)
    df["subject"] = df["subject"].fillna("")
    df["sender"] = df["sender"].fillna("")
    df["body"] = df["body"].fillna("")

    X = df[["subject", "sender", "body"]]
    y = (df["label"].str.strip().str.lower() == "phishing").astype(int).to_numpy()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, stratify=y, random_state=random_state
    )

    candidates: dict[str, Any] = {
        "LogisticRegression": LogisticRegression(max_iter=2000, C=2.0, random_state=random_state),
        "LinearSVC_Calibrated": CalibratedClassifierCV(
            LinearSVC(max_iter=4000, C=1.0, random_state=random_state), cv=5
        ),
        "RandomForest": RandomForestClassifier(
            n_estimators=250, max_depth=None, random_state=random_state
        ),
    }

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=random_state)
    comparison: list[dict[str, Any]] = []
    fitted_models: dict[str, Any] = {}

    for name, clf in candidates.items():
        pipeline = build_pipeline(clf)
        cv_f1 = cross_val_score(pipeline, X_train, y_train, cv=cv, scoring="f1")
        pipeline.fit(X_train, y_train)

        y_pred = pipeline.predict(X_test)
        y_prob = pipeline.predict_proba(X_test)[:, 1]
        cm = confusion_matrix(y_test, y_pred, labels=[0, 1])

        metrics = {
            "model_name": name,
            "cv_f1_mean": round(float(np.mean(cv_f1)), 4),
            "cv_f1_std": round(float(np.std(cv_f1)), 4),
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(y_test, y_prob)), 4),
            "confusion_matrix": cm.tolist(),
        }
        comparison.append(metrics)
        fitted_models[name] = pipeline

    # Select best model by test F1, then accuracy, then CV F1, then ROC-AUC
    best_metrics = max(
        comparison,
        key=lambda m: (m["f1_score"], m["accuracy"], m["cv_f1_mean"], m["roc_auc"]),
    )
    best_name = best_metrics["model_name"]
    best_pipeline = fitted_models[best_name]

    y_best_pred = best_pipeline.predict(X_test)
    best_cm = confusion_matrix(y_test, y_best_pred, labels=[0, 1])
    cls_report_text = classification_report(
        y_test, y_best_pred, target_names=["Safe", "Phishing"], digits=4
    )
    cls_report_dict = classification_report(
        y_test, y_best_pred, target_names=["Safe", "Phishing"], output_dict=True
    )
    top_features = extract_top_features(best_pipeline, top_n=16)

    # Persist model & charts
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(best_pipeline, model_path)

    artifacts_dir.mkdir(parents=True, exist_ok=True)
    cm_path = artifacts_dir / "confusion_matrix.png"
    fi_path = artifacts_dir / "feature_importance.png"
    plot_confusion_matrix(best_cm, cm_path, best_name)
    plot_feature_importance(top_features, fi_path, best_name)

    report_payload: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "path": str(data_path),
            "total_emails": int(len(df)),
            "phishing_count": int(np.sum(y == 1)),
            "safe_count": int(np.sum(y == 0)),
            "train_size": int(len(X_train)),
            "test_size": int(len(X_test)),
        },
        "best_model": best_name,
        "metrics": best_metrics,
        "classification_report": cls_report_dict,
        "classification_report_text": cls_report_text,
        "model_comparison": comparison,
        "top_features": top_features,
        "feature_names": list(FEATURE_NAMES),
    }

    report_json_path = artifacts_dir / "evaluation_report.json"
    report_json_path.write_text(json.dumps(report_payload, indent=2), encoding="utf-8")

    tn, fp, fn, tp = best_cm.ravel()
    md_lines = [
        "# Task 3 — Phishing Email Detection Evaluation Report",
        "",
        f"- **Best Model**: `{best_name}`",
        f"- **Dataset**: `{len(df)}` emails (`{int(np.sum(y == 1))}` Phishing, `{int(np.sum(y == 0))}` Safe)",
        f"- **Train / Test Split**: `{len(X_train)}` train / `{len(X_test)}` test (stratified 80/20)",
        "",
        "## Best Model Test Metrics",
        "",
        "| Metric | Score |",
        "| --- | ---: |",
        f"| Accuracy | {best_metrics['accuracy'] * 100:.2f}% |",
        f"| Precision (Phishing) | {best_metrics['precision'] * 100:.2f}% |",
        f"| Recall (Phishing) | {best_metrics['recall'] * 100:.2f}% |",
        f"| F1-Score (Phishing) | {best_metrics['f1_score'] * 100:.2f}% |",
        f"| ROC-AUC | {best_metrics['roc_auc']:.4f} |",
        f"| 5-Fold CV F1 (Train) | {best_metrics['cv_f1_mean'] * 100:.2f}% (+/- {best_metrics['cv_f1_std'] * 100:.2f}%) |",
        "",
        "## Confusion Matrix (Test Set)",
        "",
        "| Actual \\ Predicted | Safe | Phishing |",
        "| --- | ---: | ---: |",
        f"| **Safe** | {tn} | {fp} |",
        f"| **Phishing** | {fn} | {tp} |",
        "",
        "## Classifier Comparison",
        "",
        "| Model | CV F1 (Train) | Test Accuracy | Test Precision | Test Recall | Test F1 | ROC-AUC |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for m in comparison:
        md_lines.append(
            f"| {m['model_name']} | {m['cv_f1_mean'] * 100:.2f}% | {m['accuracy'] * 100:.2f}% | "
            f"{m['precision'] * 100:.2f}% | {m['recall'] * 100:.2f}% | {m['f1_score'] * 100:.2f}% | {m['roc_auc']:.4f} |"
        )

    md_lines.extend(
        [
            "",
            "## Classification Report",
            "",
            "```text",
            cls_report_text.rstrip(),
            "```",
            "",
            "## Artifacts",
            "- Confusion Matrix Chart: `artifacts/confusion_matrix.png`",
            "- Feature Importance Chart: `artifacts/feature_importance.png`",
            "- Serialized Pipeline: `model/phishing_model.joblib`",
        ]
    )

    report_md_path = artifacts_dir / "evaluation_report.md"
    report_md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    return report_payload


def print_summary(report: dict[str, Any]) -> None:
    """Print concise training and evaluation summary to stdout."""
    ds = report["dataset"]
    bm = report["metrics"]
    print("=== Phishing Email Detection Training Complete ===")
    print(
        f"Dataset: {ds['total_emails']} emails "
        f"({ds['phishing_count']} Phishing, {ds['safe_count']} Safe) | "
        f"Split: {ds['train_size']} train / {ds['test_size']} test"
    )
    print("\nModel Comparison:")
    for m in report["model_comparison"]:
        marker = "*" if m["model_name"] == report["best_model"] else " "
        print(
            f" {marker} {m['model_name']:<22} "
            f"CV_F1={m['cv_f1_mean']*100:6.2f}%  "
            f"Acc={m['accuracy']*100:6.2f}%  "
            f"Prec={m['precision']*100:6.2f}%  "
            f"Rec={m['recall']*100:6.2f}%  "
            f"F1={m['f1_score']*100:6.2f}%  "
            f"AUC={m['roc_auc']:.4f}"
        )

    print(f"\nBest Model: {report['best_model']}")
    print("Confusion Matrix [[TN, FP], [FN, TP]]:", bm["confusion_matrix"])
    print("\nClassification Report:")
    print(report["classification_report_text"])
    print(f"Saved model   -> {MODEL_PATH}")
    print(f"Saved report  -> {REPORT_JSON_PATH}")
    print(f"Saved charts  -> {CONFUSION_MATRIX_PATH}, {FEATURE_IMPORTANCE_PATH}")


if __name__ == "__main__":
    summary = train_and_evaluate()
    print_summary(summary)
