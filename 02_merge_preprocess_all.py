import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split

# =========================
# 1. FILE LIST (archive folder)
# =========================

file_list = [
    r"data\archive\Monday-WorkingHours.pcap_ISCX.csv",
    r"data\archive\Tuesday-WorkingHours.pcap_ISCX.csv",
    r"data\archive\Wednesday-workingHours.pcap_ISCX.csv",
    r"data\archive\Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    r"data\archive\Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    r"data\archive\Friday-WorkingHours-Morning.pcap_ISCX.csv",
    r"data\archive\Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    r"data\archive\Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
]

dfs = []

print("[INFO] Loading & concatenating all day CSVs ...")

for fp in file_list:
    print(f"[INFO] Reading: {fp}")
    df_day = pd.read_csv(fp)
    df_day.columns = df_day.columns.str.strip()      # strip spaces
    dfs.append(df_day)

full_df = pd.concat(dfs, ignore_index=True)
print("[INFO] Combined shape:", full_df.shape)

# =========================
# 2. LABEL & BASIC INFO
# =========================

full_df.columns = full_df.columns.str.strip()

if 'Label' not in full_df.columns:
    raise ValueError(f"'Label' column not found. Available: {full_df.columns}")

print("[INFO] Label value counts (multi-class):")
print(full_df['Label'].value_counts())
print()

# Binary Attack label
full_df['Attack'] = (full_df['Label'] != 'BENIGN').astype(int)

print("[INFO] Binary Attack value counts (0=Benign, 1=Attack):")
print(full_df['Attack'].value_counts())
print()

# =========================
# 3. DROP UNWANTED COLUMNS
# =========================

cols_to_drop = ['Flow ID', 'Source IP', 'Destination IP', 'Timestamp']
for col in cols_to_drop:
    if col in full_df.columns:
        print(f".[INFO] Dropping: {col}")
        full_df = full_df.drop(columns=[col])

print("[INFO] Shape after dropping unwanted columns:", full_df.shape)

# =========================
# 4. HANDLE INF & MISSING VALUES
# =========================

# Replace inf / -inf with NaN
full_df = full_df.replace([np.inf, -np.inf], np.nan)

total_na = full_df.isna().sum().sum()
print("[INFO] Total missing (including inf->NaN) before dropna:", total_na)

if total_na > 0:
    full_df = full_df.dropna()
    print("[INFO] Shape after dropna:", full_df.shape)
else:
    print("[INFO] No missing values.")
print()

# =========================
# 5. NUMERIC FEATURES + SPLIT
# =========================

target_col = 'Attack'

df_numeric = full_df.select_dtypes(include=['int64', 'float64'])

if target_col not in df_numeric.columns:
    raise ValueError("Attack column missing in numeric dataframe; check dtypes.")

X = df_numeric.drop(columns=[target_col])
y = df_numeric[target_col]

print("[INFO] Final X shape:", X.shape)
print("[INFO] Final y length:", y.shape)
print()

X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.3,
    stratify=y,
    random_state=42
)

print("[INFO] Train X shape:", X_train.shape)
print("[INFO] Test  X shape:", X_test.shape)
print("[INFO] Train y distribution:")
print(y_train.value_counts())
print()
print("[INFO] Test y distribution:")
print(y_test.value_counts())
print()

# Optional: save processed splits for later use
X_train.to_csv("data/X_train.csv", index=False)
X_test.to_csv("data/X_test.csv", index=False)
y_train.to_csv("data/y_train.csv", index=False)
y_test.to_csv("data/y_test.csv", index=False)
print("[INFO] Saved processed train/test CSVs in data/ folder.")
