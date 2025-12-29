import pandas as pd
import numpy as np
import joblib

# =========================
# 1. LOAD MODEL + ALERTS
# =========================

print("[INFO] Loading RF model, feature names, and hybrid alerts ...")

rf = joblib.load("models/rf_baseline.pkl")
feature_names = joblib.load("models/feature_names.pkl")

alerts = pd.read_csv("logs/hybrid_alerts_sample.csv")

print("[INFO] Alerts shape:", alerts.shape)

# =========================
# 2. FEATURE IMPORTANCE (GLOBAL)
# =========================

importances = rf.feature_importances_
feat_imp = pd.Series(importances, index=feature_names).sort_values(ascending=False)

print("[INFO] Top 10 global important features:")
print(feat_imp.head(10))
print()

# =========================
# 3. SIMPLE PER-ALERT EXPLANATION
# =========================
# For each alert row: pick top features that are both
# globally important and have high value in this row.

TOP_K = 3  # how many features to show per alert

def explain_alert(row_features: pd.Series):
    # row_features only has feature columns (same order as feature_names)
    contrib = row_features.values * importances
    # higher contribution = more influential (rough heuristic)
    contrib_series = pd.Series(contrib, index=feature_names)
    top_feats = contrib_series.sort_values(ascending=False).head(TOP_K)
    return top_feats

# Take a small subset of alerts for demo (e.g., first 20)
max_alerts_to_show = 20
alerts_subset = alerts.head(max_alerts_to_show).copy()

explanations = []

for idx, row in alerts_subset.iterrows():
    # Extract only feature columns in correct order
    row_feats = row[feature_names]
    top_feats = explain_alert(row_feats)

    # Build a human-readable reason text
    reason_parts = []
    for fname, val in top_feats.items():
        # use original value from row for readability
        reason_parts.append(f"{fname}={row[fname]:.3f}")
    reason_text = "; ".join(reason_parts)

    explanations.append({
        "risk": row["risk"],
        "ml_prob": row["ml_prob"],
        "rule_score": row["rule_score"],
        "true_label": row["true_label"],
        "hybrid_pred": row["hybrid_pred"],
        "top_features": list(top_feats.index),
        "reason_text": reason_text,
    })

explain_df = pd.DataFrame(explanations)
explain_df.to_csv("logs/hybrid_alerts_with_explanations.csv", index=False)

print("[INFO] Saved explanations to logs/hybrid_alerts_with_explanations.csv")
print("[INFO] Sample rows:")
print(explain_df.head())
print()

# =========================
# 4. SIMPLE CONSOLE FEEDBACK LOOP (DEMO)
# =========================

# take just first few alerts for interactive marking
feedback_sample = explain_df.head(5).copy()

feedback_rows = []

print("\n[INFO] Starting simple console feedback demo (5 alerts max).")
print("Type 'T' for True Attack, 'F' for False Positive, or just Enter to skip.\n")

for i, row in feedback_sample.iterrows():
    print("----------------------------------------------------")
    print(f"Risk score : {row['risk']:.3f}")
    print(f"ML prob    : {row['ml_prob']:.3f}")
    print(f"Rule score : {row['rule_score']}")
    print(f"Pred label : {int(row['hybrid_pred'])} (1=Attack, 0=Benign)")
    print(f"Top feats  : {row['top_features']}")
    print(f"Reason     : {row['reason_text']}")
    user = input("Mark this alert as [T]rue attack / [F]alse positive / [Enter=skip]: ").strip().upper()

    if user in ["T", "F"]:
        feedback_rows.append({
            "risk": row["risk"],
            "ml_prob": row["ml_prob"],
            "rule_score": row["rule_score"],
            "pred_label": int(row["hybrid_pred"]),
            "true_label": int(row["true_label"]),
            "user_feedback": user,
        })

if feedback_rows:
    fb_df = pd.DataFrame(feedback_rows)
    # append mode
    try:
        old_fb = pd.read_csv("logs/feedback_log.csv")
        fb_df = pd.concat([old_fb, fb_df], ignore_index=True)
    except FileNotFoundError:
        pass

    fb_df.to_csv("logs/feedback_log.csv", index=False)
    print("\n[INFO] Saved feedback to logs/feedback_log.csv")
else:
    print("\n[INFO] No feedback entered.")
print("[INFO] Feedback demo completed.")