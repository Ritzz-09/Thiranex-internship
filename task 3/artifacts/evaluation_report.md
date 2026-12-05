# Task 3 — Phishing Email Detection Evaluation Report

- **Best Model**: `LogisticRegression`
- **Dataset**: `240` emails (`120` Phishing, `120` Safe)
- **Train / Test Split**: `192` train / `48` test (stratified 80/20)

## Best Model Test Metrics

| Metric | Score |
| --- | ---: |
| Accuracy | 100.00% |
| Precision (Phishing) | 100.00% |
| Recall (Phishing) | 100.00% |
| F1-Score (Phishing) | 100.00% |
| ROC-AUC | 1.0000 |
| 5-Fold CV F1 (Train) | 100.00% (+/- 0.00%) |

## Confusion Matrix (Test Set)

| Actual \ Predicted | Safe | Phishing |
| --- | ---: | ---: |
| **Safe** | 24 | 0 |
| **Phishing** | 0 | 24 |

## Classifier Comparison

| Model | CV F1 (Train) | Test Accuracy | Test Precision | Test Recall | Test F1 | ROC-AUC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| LogisticRegression | 100.00% | 100.00% | 100.00% | 100.00% | 100.00% | 1.0000 |
| LinearSVC_Calibrated | 100.00% | 100.00% | 100.00% | 100.00% | 100.00% | 1.0000 |
| RandomForest | 100.00% | 97.92% | 100.00% | 95.83% | 97.87% | 1.0000 |

## Classification Report

```text
              precision    recall  f1-score   support

        Safe     1.0000    1.0000    1.0000        24
    Phishing     1.0000    1.0000    1.0000        24

    accuracy                         1.0000        48
   macro avg     1.0000    1.0000    1.0000        48
weighted avg     1.0000    1.0000    1.0000        48
```

## Artifacts
- Confusion Matrix Chart: `artifacts/confusion_matrix.png`
- Feature Importance Chart: `artifacts/feature_importance.png`
- Serialized Pipeline: `model/phishing_model.joblib`
