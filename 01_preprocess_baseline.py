import pandas as pd
from sklearn.model_selection import train_test_split

file_path = r"data\archive\Monday-WorkingHours.pcap_ISCX.csv"

print("[INFO] Loading CSV ...")
df = pd.read_csv(file_path)
print("[INFO] Loaded shape:", df.shape)

# ----- NEW: strip spaces in column names -----
df.columns = df.columns.str.strip()

print("[INFO] First 5 rows:")
print(df.head())
print()

print("[INFO] Columns:")
print(df.columns)
print()

# =========================
# 2. LABEL CHECK & BINARY LABEL
# =========================

if 'Label' not in df.columns:
    raise ValueError(f"Label column 'Label' not found. Available columns: {df.columns}")

print("[INFO] Original Label value counts:")
print(df['Label'].value_counts())
print()

df['Attack'] = (df['Label'] != 'BENIGN').astype(int)

print("[INFO] Binary Attack value counts (0=Benign, 1=Attack):")
print(df['Attack'].value_counts())
print()
