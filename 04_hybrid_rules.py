import pandas as pd
import numpy as np
import joblib

# =========================
# 1. LOAD DATA + MODEL
# =========================

print("[INFO] Loading X_test, y_test and RF model ...")
X_test = pd.read_csv("data/X_test.csv")
y_test = pd.read_csv("data/y_test.csv").squeeze()

rf = joblib.load("models/rf_baseline.pkl")
feature_names = joblib.load("models/feature_names.pkl")

print("[INFO] Shapes:", X_test.shape, y_test.shape)

# =========================
# 2. ML PREDICTIONS
# =========================

print("[INFO] Getting ML probabilities ...")
y_prob = rf.predict_proba(X_test)[:, 1]  # prob(Attack=1)

# =========================
# 3. SIMPLE RULE FUNCTION
# =========================
# Example rules (tune later):
# - High Flow Packets/s  -> suspicious
# - High Bwd Packets/s   -> suspicious
# - Uncommon Destination Port with high packet rate -> suspicious

def apply_rules(row):
    score = 0

    # Note: columns must exist; if not, adjust names
    if 'Flow Packets/s' in row.index:
        if row['Flow Packets/s'] > 1e5:
            score += 1

    if 'Bwd Packets/s' in row.index:
        if row['Bwd Packets/s'] > 1e5:
            score += 1

    if 'Destination Port' in row.index and 'Flow Packets/s' in row.index:
        # uncommon high port with high activity
        if row['Destination Port'] > 1024 and row['Flow Packets/s'] > 5e4:
            score += 1

    return score

print("[INFO] Applying rules on X_test ...")
rule_scores = X_test.apply(apply_rules, axis=1)

print("[INFO] Rule score distribution:")
print(rule_scores.value_counts())
print()

# Normalize rule scores to 0-1 (if max>0)
if rule_scores.max() > 0:
    rule_norm = rule_scores / rule_scores.max()
else:
    rule_norm = rule_scores * 0.0  # all zeros

# =========================
# 4. HYBRID RISK SCORE
# =========================

alpha = 0.7  # weight for ML
beta = 0.3   # weight for rules

risk_scores = alpha * y_prob + beta * rule_norm.values

# Simple threshold; tune later
threshold = 0.6
hybrid_pred = (risk_scores >= threshold).astype(int)

# =========================
# 5. EVALUATION
# =========================

from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

print("[INFO] Evaluating hybrid model ...")
acc = accuracy_score(y_test, hybrid_pred)
prec = precision_score(y_test, hybrid_pred, zero_division=0)
rec = recall_score(y_test, hybrid_pred, zero_division=0)
f1 = f1_score(y_test, hybrid_pred, zero_division=0)
cm = confusion_matrix(y_test, hybrid_pred)

print(f"[HYBRID] Accuracy : {acc:.4f}")
print(f"[HYBRID] Precision: {prec:.4f}")
print(f"[HYBRID] Recall   : {rec:.4f}")
print(f"[HYBRID] F1-score : {f1:.4f}")
print()
print("[HYBRID] Confusion Matrix (rows=true, cols=pred):")
print(cm)

# =========================
# 6. SAVE SAMPLE ALERTS WITH RISK & RULE SCORE
# =========================

sample = X_test.copy()
sample['true_label'] = y_test.values
sample['ml_prob'] = y_prob
sample['rule_score'] = rule_scores
sample['rule_norm'] = rule_norm
sample['risk'] = risk_scores
sample['hybrid_pred'] = hybrid_pred

# only suspicious rows
alerts = sample[sample['hybrid_pred'] == 1].copy()
alerts.to_csv("logs/hybrid_alerts_sample.csv", index=False)
print("[INFO] Saved sample hybrid alerts to logs/hybrid_alerts_sample.csv")
print("[INFO] Hybrid ML + Rules IDS completed.")