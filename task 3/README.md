# Task 3 — Phishing Email Detection Model

A Scikit-learn machine learning pipeline, CLI tool, and dark-slate Web Dashboard for classifying emails as **Phishing** or **Safe** by combining 15 explicit URL/structural/keyword security features with TF-IDF n-gram text representations.

## Key Features

1. **Balanced Email Dataset (`data/emails_dataset.csv`, `data/generate_dataset.py`)**
   - **240 realistic emails** (`120 Phishing`, `120 Safe`) with `subject`, `sender`, `body`, and `label` columns.
   - **Phishing vectors covered**: credential harvesting (Microsoft 365, Okta, Google, VPN), urgent bank/payment suspension lures, invoice/wire fraud, IP-literal URLs, suspicious TLDs (`.xyz`, `.tk`, `.top`, `.ru`, `.click`, etc.), URL shorteners (`bit.ly`, `tinyurl.com`, `rb.gy`, etc.), `@` credential/host spoofing in URLs, mismatched sender domains, and HTML `<form>`/`<iframe>` lures.
   - **Legitimate emails covered**: e-commerce order receipts, calendar/meeting invites, GitHub/CI/Jira notifications, HR/payroll memos, password reset confirmations from verified domains, and technical newsletters.

2. **Hybrid Feature Engineering (`features.py`)**
   - **`EmailFeatureExtractor`** (`BaseEstimator`, `TransformerMixin`) extracts 15 numeric structural and lexical signals:
     - `url_count`, `ip_url_count`, `suspicious_tld_count`, `url_shortener_count`, `at_in_url_count`, `max_url_length`, `http_only_url_count`, `sender_link_mismatch`
     - `urgency_keyword_count`, `financial_credential_keyword_count`
     - `exclamation_count`, `uppercase_ratio`, `digit_ratio`, `html_tag_count`, `body_length`
   - Combined with **`TfidfVectorizer`** (unigrams & bigrams over `subject + sender + body`) via **`FeatureUnion`** inside a Scikit-learn **`Pipeline`**.

3. **Training, Classifier Comparison & Evaluation (`train.py`)**
   - Stratified 80/20 split (`192 train` / `48 test`) with 5-fold stratified cross-validation on the training set.
   - Compares `LogisticRegression`, `LinearSVC` (via `CalibratedClassifierCV`), and `RandomForestClassifier`, selecting the top pipeline and persisting `model/phishing_model.joblib`.
   - Exports `artifacts/evaluation_report.json`, `artifacts/evaluation_report.md`, `artifacts/confusion_matrix.png`, and `artifacts/feature_importance.png`.

4. **CLI & Web Dashboard (`predictor.py`, `cli.py`, `web_app.py`, `static/index.html`)**
   - **CLI**: Classify custom emails (`--subject`, `--sender`, `--body`), built-in samples (`--sample phishing|safe`), or print model evaluation metrics (`--eval`).
   - **Web UI** (`http://127.0.0.1:8003`): Live email inspector with preset Phishing/Safe examples, probability bar, threat indicator breakdown, extracted structural features, classifier comparison table, and confusion matrix visualization.

## Evaluation Results

Evaluated on the held-out stratified 20% test split (`48` emails: `24 Safe`, `24 Phishing`):

| Model | 5-Fold CV F1 (Train) | Test Accuracy | Test Precision | Test Recall | Test F1 | ROC-AUC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **LogisticRegression** (Selected) | 100.00% | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **1.0000** |
| LinearSVC_Calibrated | 100.00% | 100.00% | 100.00% | 100.00% | 100.00% | 1.0000 |
| RandomForest | 100.00% | 97.92% | 100.00% | 95.83% | 97.87% | 1.0000 |

### Confusion Matrix (`LogisticRegression`)

| Actual \ Predicted | Safe (0) | Phishing (1) |
| --- | ---: | ---: |
| **Safe (0)** | 24 (TN) | 0 (FP) |
| **Phishing (1)** | 0 (FN) | 24 (TP) |

![Confusion Matrix](artifacts/confusion_matrix.png)
![Top Discriminative Features](artifacts/feature_importance.png)

## Usage

### Train & Evaluate Model
```bash
cd "task 3"
MPLCONFIGDIR=/tmp/matplotlib /home/ritzz/Documents/thiranex/.venv/bin/python train.py
```

### Run Unit Tests
```bash
cd "task 3"
MPLCONFIGDIR=/tmp/matplotlib /home/ritzz/Documents/thiranex/.venv/bin/python -m unittest discover -s tests -v
```

### Run CLI
```bash
cd "task 3"
# Built-in samples
/home/ritzz/Documents/thiranex/.venv/bin/python cli.py --sample phishing
/home/ritzz/Documents/thiranex/.venv/bin/python cli.py --sample safe

# View evaluation metrics
/home/ritzz/Documents/thiranex/.venv/bin/python cli.py --eval

# Custom email inspection
/home/ritzz/Documents/thiranex/.venv/bin/python cli.py \
  --subject "URGENT: Verify Account Password" \
  --sender "Support <alerts@bank-verify.xyz>" \
  --body "Confirm your PIN immediately at http://192.168.10.5/login"
```

### Run Web UI
```bash
cd "task 3"
/home/ritzz/Documents/thiranex/.venv/bin/python web_app.py
# Open http://127.0.0.1:8003
```

## Screenshots & Verification

### Web UI
- **Phishing Email Detection & Threat Signal Breakdown**
  ![Phishing Email Detection](screenshots/01_phishing_detection.png)
- **Safe Email Verification & Model Metrics Dashboard**
  ![Safe Email and Model Metrics](screenshots/02_safe_email_and_metrics.png)

### Unit Tests & CLI Verification Log
All 10 unit tests in `tests/test_model.py` verify dataset integrity, URL/keyword feature extraction, end-to-end training & accuracy (`>= 90%`), unseen Phishing vs Safe inference, and the Web UI HTTP API endpoints. Full test and CLI verification output is saved in [verification_log.txt](reports/verification_log.txt) along with [evaluation_report.md](artifacts/evaluation_report.md) and [evaluation_report.json](artifacts/evaluation_report.json).
