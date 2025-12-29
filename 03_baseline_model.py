import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
)
import joblib

# =========================
# 1. LOAD PREPROCESSED DATA
# =========================

print("[INFO] Loading preprocessed train/test CSVs ...")
X_train = pd.read_csv("data/X_train.csv")
X_test = pd.read_csv("data/X_test.csv")
y_train = pd.read_csv("data/y_train.csv").squeeze()  # Series
y_test = pd.read_csv("data/y_test.csv").squeeze()

print("[INFO] X_train:", X_train.shape)
print("[INFO] X_test :", X_test.shape)
print("[INFO] y_train distribution:")
print(y_train.value_counts())
print()
print("[INFO] y_test distribution:")
print(y_test.value_counts())
print()

# =========================
# 2. DEFINE & TRAIN RANDOM FOREST
# =========================

print("[INFO] Training RandomForestClassifier (baseline) ...")

rf = RandomForestClassifier(
    n_estimators=100,
    max_depth=None,
    n_jobs=-1,
    random_state=42,
    class_weight="balanced"  # attacks usually minority
)

rf.fit(X_train, y_train)

print("[INFO] Training completed.")

# =========================
# 3. EVALUATE ON TEST SET
# =========================

print("[INFO] Evaluating on test data ...")
y_pred = rf.predict(X_test)
y_prob = rf.predict_proba(X_test)[:, 1]  # probability of Attack=1

acc = accuracy_score(y_test, y_pred)
prec = precision_score(y_test, y_pred, zero_division=0)
rec = recall_score(y_test, y_pred, zero_division=0)
f1 = f1_score(y_test, y_pred, zero_division=0)
cm = confusion_matrix(y_test, y_pred)

print(f"[RESULT] Accuracy : {acc:.4f}")
print(f"[RESULT] Precision: {prec:.4f}")
print(f"[RESULT] Recall   : {rec:.4f}")
print(f"[RESULT] F1-score : {f1:.4f}")
print()
print("[RESULT] Confusion Matrix (rows=true, cols=pred):")
print(cm)
print()
print("[RESULT] Classification Report:")
print(classification_report(y_test, y_pred, zero_division=0))

# =========================
# 4. SAVE MODEL & IMPORTANT OBJECTS
# =========================

joblib.dump(rf, "models/rf_baseline.pkl")
joblib.dump(X_train.columns.tolist(), "models/feature_names.pkl")

print("[INFO] Saved model to models/rf_baseline.pkl")
print("[INFO] Saved feature names to models/feature_names.pkl")
print("[INFO] Baseline ML IDS (RandomForest) completed.")
