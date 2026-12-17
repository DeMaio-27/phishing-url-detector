import numpy as np
import pandas as pd

from src.train import DotsRule, fold_metrics, phishing_scores


def test_fold_metrics_on_known_predictions():
    y_true = np.array([0, 0, 1, 1])
    y_pred = np.array([0, 1, 1, 0])
    scores = np.array([0.1, 0.6, 0.9, 0.4])

    m = fold_metrics(y_true, y_pred, scores)

    assert m["precision"] == 0.5
    assert m["recall"] == 0.5
    assert m["fp_rate"] == 0.5
    assert m["roc_auc"] == 0.75
    assert 0 <= m["pr_auc"] <= 1


def test_phishing_scores_uses_dots_for_the_rule():
    X = pd.DataFrame({"dots": [1, 3]})
    assert list(phishing_scores(DotsRule(), X)) == [1, 3]


def test_phishing_scores_uses_probabilities(tiny_bundle):
    X = pd.DataFrame([{f: 0 for f in tiny_bundle["feature_names"]}])
    scores = phishing_scores(tiny_bundle["model"], X)
    assert scores.shape == (1,)
    assert 0 <= scores[0] <= 1
