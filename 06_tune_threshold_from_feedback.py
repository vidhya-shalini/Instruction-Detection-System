import pandas as pd
import numpy as np

FEEDBACK_FILE = "logs/feedback_log.csv"
THRESHOLD_FILE = "models/hybrid_threshold.txt"

print("[INFO] Loading feedback from", FEEDBACK_FILE)

try:
    fb = pd.read_csv(FEEDBACK_FILE)
except FileNotFoundError:
    print("[WARN] feedback_log.csv not found. Run 05_explain_feedback.py and give some feedback first.")
    exit(0)

print("[INFO] Feedback shape:", fb.shape)
print(fb['user_feedback'].value_counts())
print()

# Expecting columns: risk, ml_prob, rule_score, pred_label, true_label, user_feedback
# Convert user_feedback into numeric label:
# T => True Attack
# F => False Positive
fb['is_fp'] = (fb['user_feedback'] == 'F').astype(int)
fb['is_tp'] = (fb['user_feedback'] == 'T').astype(int)

# Basic stats
print("[INFO] Avg risk of False Positives (user=F):")
fp_risk_mean = fb.loc[fb['is_fp'] == 1, 'risk'].mean()
print(fp_risk_mean)

print("[INFO] Avg risk of True Attacks (user=T):")
tp_risk_mean = fb.loc[fb['is_tp'] == 1, 'risk'].mean()
print(tp_risk_mean)

# Simple rule to update threshold:
# - If we have both FP and TP samples, set new threshold halfway between means.
# - Else, use a default.

if not np.isnan(fp_risk_mean) and not np.isnan(tp_risk_mean):
    new_threshold = (fp_risk_mean + tp_risk_mean) / 2.0
else:
    print("[WARN] Not enough feedback to compute both FP/TP means. Using default 0.6.")
    new_threshold = 0.6

print(f"[INFO] Suggested new hybrid threshold: {new_threshold:.3f}")

# Save to file so hybrid script can read next time
with open(THRESHOLD_FILE, "w") as f:
    f.write(str(new_threshold))

print(f"[INFO] Saved new threshold to {THRESHOLD_FILE}")
