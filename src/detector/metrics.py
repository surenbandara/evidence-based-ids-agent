"""Detector metrics (spec 7.8): accuracy, precision, recall, F1, confusion matrix, benign false-positive rate."""
from collections.abc import Sequence
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support  # noqa: E402

from detector.config import CLASSES  # noqa: E402


def evaluate(y_true: Sequence[str], y_pred: Sequence[str]) -> dict:
    labels = list(CLASSES)
    p, r, f, s = precision_recall_fscore_support(y_true, y_pred, labels=labels, zero_division=0)
    counts = confusion_matrix(y_true, y_pred, labels=labels)
    support = counts.sum(axis=1, keepdims=True)
    normalised = np.divide(counts, support, out=np.zeros(counts.shape), where=support > 0)
    benign = labels.index("benign")
    benign_total = int(counts[benign].sum())
    return {
        "accuracy": float(np.trace(counts) / counts.sum()) if counts.sum() else 0.0,
        "macro": {"precision": float(p.mean()), "recall": float(r.mean()), "f1": float(f.mean())},
        "per_class": {c: {"precision": float(p[i]), "recall": float(r[i]), "f1": float(f[i]), "support": int(s[i])}
                      for i, c in enumerate(labels)},
        "confusion_matrix": {"labels": labels, "counts": counts.astype(int).tolist(),
                             "row_normalised": normalised.tolist()},
        "benign_fpr": float((benign_total - counts[benign, benign]) / benign_total) if benign_total else 0.0,
    }


def metrics_markdown(results: dict[str, dict]) -> str:
    lines: list[str] = []
    for name, m in results.items():
        lines += [f"### {name}", "",
                  f"Accuracy {m['accuracy']:.4f} · macro precision {m['macro']['precision']:.4f} · "
                  f"macro recall {m['macro']['recall']:.4f} · macro F1 {m['macro']['f1']:.4f} · "
                  f"benign false-positive rate {m['benign_fpr']:.4f}", "",
                  "| Class | Precision | Recall | F1 | Support |", "|---|---|---|---|---|"]
        for c, v in m["per_class"].items():
            lines.append(f"| {c} | {v['precision']:.4f} | {v['recall']:.4f} | {v['f1']:.4f} | {v['support']} |")
        labels = m["confusion_matrix"]["labels"]
        lines += ["", "Confusion matrix (rows: true class, columns: predicted class)", "",
                  "| true \\ predicted | " + " | ".join(labels) + " |", "|---" * (len(labels) + 1) + "|"]
        for c, row in zip(labels, m["confusion_matrix"]["counts"]):
            lines.append(f"| {c} | " + " | ".join(str(x) for x in row) + " |")
        lines.append("")
    return "\n".join(lines)


def plot_confusion(result: dict, title: str, path: Path) -> None:
    cm = result["confusion_matrix"]
    norm, counts, labels = np.array(cm["row_normalised"]), cm["counts"], cm["labels"]
    fig, ax = plt.subplots(figsize=(6, 5))
    ax.imshow(norm, cmap="Blues", vmin=0, vmax=1)
    ax.set_xticks(range(len(labels)), labels, rotation=30, ha="right")
    ax.set_yticks(range(len(labels)), labels)
    ax.set_xlabel("Predicted class")
    ax.set_ylabel("True class")
    ax.set_title(title)
    for i in range(len(labels)):
        for j in range(len(labels)):
            ax.text(j, i, f"{counts[i][j]}\n{norm[i, j]:.1%}", ha="center", va="center",
                    color="white" if norm[i, j] > 0.5 else "black", fontsize=8)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
