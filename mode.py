import csv
import numpy as np
import xgboost as xgb
from sklearn.model_selection import train_test_split

# ==========================================
# BIT ENCODING
# ==========================================
def int_to_bits(value, num_bits):
    return [(value >> i) & 1 for i in range(num_bits)]

# ==========================================
# DATA LOADING
# ==========================================
def load_data(csv_file):
    X, y = [], []
    with open(csv_file, 'r') as f:
        reader = csv.reader(f)
        for row in reader:
            proto = int(row[1])
            src_ip = int(row[7])
            dst_ip = int(row[11])
            sport = int(row[12])
            dport = int(row[13])

            total_bytes = int(row[19])

            features = (
                int_to_bits(proto, 8) +
                int_to_bits(src_ip, 32) +
                int_to_bits(dst_ip, 32) +
                int_to_bits(sport, 16) +
                int_to_bits(dport, 16)
            )

            X.append(features)
            y.append(total_bytes)

    return np.array(X, dtype=np.float32), np.array(y, dtype=np.float32)

# ==========================================
# LABEL NORMALIZATION (SQUARED_CLIP)
# ==========================================
def normalize_labels(y):
    y = y.astype(np.float64)
    y = (y ** 2) / 1_000_000_000
    y = np.clip(y, 0, 1)
    return y.astype(np.float32)

# ==========================================
# BALANCING
# ==========================================
def balance_dataset(X, y, ratio=0.1):
    size = int(len(X) * ratio)
    idx = np.argsort(-y)

    X_sorted = X[idx]
    y_sorted = y[idx]
    half = size // 2

    top_X = X_sorted[:half]
    top_y = y_sorted[:half]
    rest_X = X_sorted[half:]
    rest_y = y_sorted[half:]

    rand_idx = np.random.choice(len(rest_X), half, replace=False)

    X_bal = np.vstack([top_X, rest_X[rand_idx]])
    y_bal = np.hstack([top_y, rest_y[rand_idx]])

    return X_bal, y_bal

# ==========================================
# TRAINING (XGBOOST)
# ==========================================
def train_xgboost(X_train, y_train):
    # n_estimators is like "epochs". max_depth controls how complex the trees get.
    model = xgb.XGBRegressor(
        n_estimators=300,        # Number of trees
        learning_rate=0.05,      # Step size shrinkage
        max_depth=8,             # Deep trees work well for tabular bit data
        objective='reg:absoluteerror', # Matches the paper's L1Loss/MAE
        n_jobs=-1,               # Use all available CPU cores
        random_state=42
    )

    print("Fitting XGBoost model (this might take a minute)...")
    model.fit(X_train, y_train)
    return model

# ==========================================
# EVALUATION (FRAMEWORK AGNOSTIC)
# ==========================================
def evaluate_curve(model, X_test, y_test_raw):
    # XGBoost outputs numpy arrays natively, no PyTorch tensors needed
    preds = model.predict(X_test)
    preds = np.clip(preds, 0, 1)

    sorted_idx = np.argsort(-preds)
    total_traffic = np.sum(y_test_raw)

    print("\n" + "="*65)
    print(f"{'Top % Included':<16} | {'Coverage %':<12} | {'Reduction Multiplier':<22} | {'Reduction %':<12}")
    print("="*65)

    steps = [0.01, 0.02, 0.04, 0.06, 0.08, 0.10, 0.12, 0.15, 0.20, 0.30]

    for pct in steps:
        k = int(len(y_test_raw) * pct)
        if k == 0: continue

        selected = sorted_idx[:k]
        coverage = np.sum(y_test_raw[selected]) / total_traffic
        reduction_mult = len(y_test_raw) / k
        reduction_pct = (1.0 - (k / len(y_test_raw))) * 100

        print(f"{pct*100:>13.1f}%  | {coverage*100:>9.2f}%   | {reduction_mult:>19.1f}x | {reduction_pct:>10.2f}%")

# ==========================================
# MAIN EXECUTION
# ==========================================
if __name__ == "__main__":
    print("Loading data...")
    X, y = load_data("real_flows.csv")

    print("Splitting data...")
    X_train, X_test, y_train, y_test_raw = train_test_split(
        X, y, test_size=0.2, random_state=42
    )

    # You can easily change this back to 0.06 to mimic their "best" configuration
    print("Balancing training dataset...")
    X_train_bal, y_train_bal = balance_dataset(X_train, y_train, ratio=0.1)

    print("Normalizing labels...")
    y_train_norm = normalize_labels(y_train_bal)

    print("Training model...")
    model = train_xgboost(X_train_bal, y_train_norm)

    print("Evaluating...")
    evaluate_curve(model, X_test, y_test_raw)

def evaluate_curve_new(model, X_test, y_test_raw):
    """
    Evaluates the model's performance on traffic coverage and flow table reduction.
    Make sure y_test_raw contains the ORIGINAL byte sizes, not the normalized labels!
    """
    model.eval()
    X_t = torch.tensor(X_test)

    with torch.no_grad():
        preds = model(X_t).numpy().flatten()

    # Sort indices by the predicted flow size (descending)
    sorted_idx = np.argsort(-preds)
    total_traffic = np.sum(y_test_raw)

    print("\n" + "="*65)
    print(f"{'Top % Included':<16} | {'Coverage %':<12} | {'Reduction Multiplier':<22} | {'Reduction %':<12}")
    print("="*65)

    # Expanded steps to find the 80% coverage sweet spot more accurately
    steps = [0.01, 0.02, 0.04, 0.06, 0.08, 0.10, 0.12, 0.15, 0.20, 0.30]

    for pct in steps:
        k = int(len(y_test_raw) * pct)
        if k == 0:
            continue

        selected = sorted_idx[:k]

        # Calculate coverage using actual bytes
        coverage = np.sum(y_test_raw[selected]) / total_traffic

        # Calculate multiplier (e.g., 10x smaller table) - Used in paper's Figures
        reduction_mult = len(y_test_raw) / k

        # Calculate percentage (e.g., table is 90% smaller)
        reduction_pct = (1.0 - (k / len(y_test_raw))) * 100

        print(f"{pct*100:>13.1f}%  | {coverage*100:>9.2f}%   | {reduction_mult:>19.1f}x | {reduction_pct:>10.2f}%")
evaluate_curve_new(model, X_test, y_test_raw)