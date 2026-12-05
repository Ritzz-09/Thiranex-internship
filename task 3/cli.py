"""Command-line interface for the Phishing Email Detection Model."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from predictor import SAMPLE_EMAILS, PhishingPredictor, get_evaluation_report


def _print_prediction(subject: str, sender: str, result: dict[str, Any]) -> None:
    label = result["label"]
    verdict_tag = "[PHISHING]" if label == "Phishing" else "[SAFE]"

    print("=" * 68)
    print(f" Verdict      : {verdict_tag} {label} ({result['confidence']:.2f}% confidence)")
    print(f" Risk Level   : {result['risk_level']}")
    print(
        f" Probabilities: Phishing={result['phishing_probability']:.2f}% | "
        f"Safe={result['safe_probability']:.2f}%"
    )
    print("-" * 68)
    print(f" Subject : {subject}")
    print(f" Sender  : {sender}")
    print("-" * 68)

    feats = result["features"]
    print(" Extracted URL & Structural Features:")
    print(
        f"   URLs={int(feats['url_count'])} | IP_URLs={int(feats['ip_url_count'])} | "
        f"Suspicious_TLDs={int(feats['suspicious_tld_count'])} | "
        f"Shorteners={int(feats['url_shortener_count'])} | @_in_URL={int(feats['at_in_url_count'])}"
    )
    print(
        f"   HTTP_Only={int(feats['http_only_url_count'])} | Max_URL_Len={int(feats['max_url_length'])} | "
        f"Sender_Link_Mismatch={int(feats['sender_link_mismatch'])} | HTML_Tags={int(feats['html_tag_count'])}"
    )
    print(
        f"   Urgency_KW={int(feats['urgency_keyword_count'])} | "
        f"Financial_KW={int(feats['financial_credential_keyword_count'])} | "
        f"Exclamations={int(feats['exclamation_count'])} | "
        f"Upper_Ratio={feats['uppercase_ratio']:.3f} | Digit_Ratio={feats['digit_ratio']:.3f} | "
        f"Body_Len={int(feats['body_length'])}"
    )

    print("\n Top Contributing Indicators:")
    for ind in result["top_indicators"]:
        tag = {"danger": "[HIGH]", "warn": "[WARN]", "ok": "[SAFE]"}.get(ind["severity"], "[INFO]")
        print(f"   {tag} {ind['signal']}")

    if result["model_contributions"]:
        print("\n Top Model Feature Weights (Per-Email Contribution):")
        for item in result["model_contributions"][:6]:
            sign = "+" if item["contribution"] >= 0 else ""
            print(
                f"   {item['feature']:<42} {sign}{item['contribution']:>7.4f} -> {item['direction']}"
            )
    print("=" * 68)


def _print_eval() -> int:
    report = get_evaluation_report()
    if report is None:
        print("Evaluation report not found. Run `python train.py` first.", file=sys.stderr)
        return 1

    ds = report["dataset"]
    bm = report["metrics"]
    print("=" * 68)
    print(" Phishing Email Detection — Model Evaluation Summary")
    print("=" * 68)
    print(
        f" Dataset    : {ds['total_emails']} emails "
        f"({ds['phishing_count']} Phishing, {ds['safe_count']} Safe)"
    )
    print(f" Split      : {ds['train_size']} train / {ds['test_size']} test (stratified 80/20)")
    print(f" Best Model : {report['best_model']}")
    print(
        f" Metrics    : Accuracy={bm['accuracy']*100:.2f}% | "
        f"Precision={bm['precision']*100:.2f}% | "
        f"Recall={bm['recall']*100:.2f}% | "
        f"F1={bm['f1_score']*100:.2f}% | "
        f"AUC={bm['roc_auc']:.4f}"
    )
    print(f" Confusion Matrix [[TN, FP], [FN, TP]]: {bm['confusion_matrix']}")
    print("\n Classifier Comparison:")
    for m in report["model_comparison"]:
        marker = "*" if m["model_name"] == report["best_model"] else " "
        print(
            f" {marker} {m['model_name']:<22} "
            f"Acc={m['accuracy']*100:6.2f}%  "
            f"Prec={m['precision']*100:6.2f}%  "
            f"Rec={m['recall']*100:6.2f}%  "
            f"F1={m['f1_score']*100:6.2f}%  "
            f"CV_F1={m['cv_f1_mean']*100:6.2f}%"
        )
    print("=" * 68)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Phishing Email Detection CLI")
    parser.add_argument("--subject", default="", help="Email subject line")
    parser.add_argument("--sender", default="", help="Email sender header (e.g. 'Name <addr@domain>')")
    parser.add_argument("--body", default="", help="Email body text or HTML")
    parser.add_argument(
        "--sample",
        choices=sorted(SAMPLE_EMAILS.keys()),
        help="Run prediction on a built-in sample email (e.g. phishing, safe)",
    )
    parser.add_argument("--eval", action="store_true", help="Display saved model evaluation metrics")
    parser.add_argument("--json", action="store_true", help="Output result as JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.eval:
        if args.json:
            report = get_evaluation_report()
            if report is None:
                print(json.dumps({"error": "Evaluation report not found"}))
                return 1
            print(json.dumps(report, indent=2))
            return 0
        return _print_eval()

    if args.sample:
        preset = SAMPLE_EMAILS[args.sample]
        subject = preset["subject"]
        sender = preset["sender"]
        body = preset["body"]
    elif args.subject or args.sender or args.body:
        subject = args.subject
        sender = args.sender
        body = args.body
    else:
        print("Interactive Phishing Email Detector (Ctrl+C to exit)")
        subject = input("Subject : ").strip()
        sender = input("Sender  : ").strip()
        body = input("Body    : ").strip()

    predictor = PhishingPredictor()
    result = predictor.predict(subject=subject, sender=sender, body=body)

    if args.json:
        print(json.dumps({"subject": subject, "sender": sender, "result": result}, indent=2))
    else:
        _print_prediction(subject, sender, result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
