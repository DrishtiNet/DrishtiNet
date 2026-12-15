"""
[INPUT]: Uses an ordered class vocabulary and aligned observed and predicted labels.
[OUTPUT]: Provides compute_multiclass_metrics for the offline evaluation report.
[POS]: Computes class decisions and abstention coverage for one model step.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

from collections.abc import Iterable, Sequence
from math import fsum


def compute_multiclass_metrics(
    class_labels: Sequence[str],
    observations: Iterable[str],
    predictions: Iterable[str | None],
    *,
    benign_label: str,
) -> dict:
    """Evaluate one step against a nonempty, ordered vocabulary of unique labels.

    Observations and predictions must have equal lengths and use known labels.
    A prediction of None records an abstention. Invalid labels or lengths raise
    ValueError. The benign label must be in the vocabulary.

    Confusion rows are observations and columns are predictions, both in
    vocabulary order. The matrix counts scored predictions. Class support
    includes every observation of that class, including abstentions.
    Precision divides true positives by predictions of the class. Recall
    divides true positives by support. F1 divides twice the true positives
    by support plus predictions of the class. Macro F1 averages defined
    class F1 values equally. The benign false-alert rate divides non-benign
    predictions on benign observations by all benign observations, including
    abstentions. A zero denominator yields None (JSON null).
    """
    if not isinstance(class_labels, Sequence) or isinstance(class_labels, str):
        raise ValueError("Class labels must be an ordered sequence")
    labels = list(class_labels)
    if not labels or any(not isinstance(label, str) or not label for label in labels):
        raise ValueError("Class labels must be nonempty strings")
    label_indices = {label: index for index, label in enumerate(labels)}
    if len(label_indices) != len(labels):
        raise ValueError("Class labels must be unique")
    if not isinstance(benign_label, str) or benign_label not in label_indices:
        raise ValueError("Benign label must be in the class vocabulary")

    confusion_matrix = [[0] * len(labels) for _ in labels]
    abstentions = [0] * len(labels)
    for index, (observed, predicted) in enumerate(zip(observations, predictions, strict=True)):
        if not isinstance(observed, str) or observed not in label_indices:
            raise ValueError(f"Unknown observation label at index {index}")
        observed_index = label_indices[observed]
        if predicted is None:
            abstentions[observed_index] += 1
            continue
        if not isinstance(predicted, str) or predicted not in label_indices:
            raise ValueError(f"Unknown prediction label at index {index}")
        confusion_matrix[observed_index][label_indices[predicted]] += 1

    prediction_counts = [sum(column) for column in zip(*confusion_matrix, strict=True)]
    per_class = {}
    f1_scores = []
    for index, label in enumerate(labels):
        true_positives = confusion_matrix[index][index]
        support = sum(confusion_matrix[index]) + abstentions[index]
        prediction_count = prediction_counts[index]
        f1_denominator = support + prediction_count
        f1 = 2 * true_positives / f1_denominator if f1_denominator else None
        if f1 is not None:
            f1_scores.append(f1)
        per_class[label] = {
            "support": support,
            "abstentions": abstentions[index],
            "precision": true_positives / prediction_count if prediction_count else None,
            "recall": true_positives / support if support else None,
            "f1": f1,
        }

    benign_index = label_indices[benign_label]
    benign_row = confusion_matrix[benign_index]
    benign_false_alert_count = sum(benign_row) - benign_row[benign_index]
    benign_support = per_class[benign_label]["support"]
    scored_count = sum(prediction_counts)
    abstention_count = sum(abstentions)
    return {
        "labels": labels,
        "benign_label": benign_label,
        "count": scored_count + abstention_count,
        "scored_count": scored_count,
        "abstentions": abstention_count,
        "confusion_matrix": confusion_matrix,
        "per_class": per_class,
        "macro_f1": fsum(f1_scores) / len(f1_scores) if f1_scores else None,
        "benign_false_alert_count": benign_false_alert_count,
        "benign_false_alert_rate": benign_false_alert_count / benign_support if benign_support else None,
    }
