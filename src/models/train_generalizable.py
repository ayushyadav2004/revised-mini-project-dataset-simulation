from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler


FLOW_FEATURES = [
    "duration", "packet_count", "total_bytes", "byte_rate", "packet_rate",
    "mean_packet_size", "min_packet_size", "max_packet_size", "dst_port",
]
TEMPORAL_FEATURES = ["flow_iat_mean", "flow_iat_std", "mean_interarrival", "packets_per_sec", "active_time"]
PACKET_FEATURES = [
    "pkt_len_mean", "pkt_len_std", "syn_flag_count", "ack_flag_count",
    "rst_flag_count", "tcp_flag_syn", "tcp_flag_ack", "tcp_flag_rst",
]
ANOMALY_FEATURES = FLOW_FEATURES + TEMPORAL_FEATURES + PACKET_FEATURES


def train_generalizable_models(
    csv_path: str | Path = "data_release/generalizable_train.csv",
    output_dir: str | Path = "artifacts/generalizable",
    random_state: int = 42,
) -> dict:
    frame = pd.read_csv(csv_path)
    if "label" not in frame:
        raise ValueError("Training file is missing label")
    missing = sorted(set(ANOMALY_FEATURES) - set(frame.columns))
    if missing:
        raise ValueError(f"Training file is missing anomaly features: {missing}")

    if set(frame["label"].dropna().unique()).issubset({0, 1, "0", "1"}):
        frame["label"] = frame["label"].astype(int)
    else:
        frame["label"] = frame["label"].map({"benign": 0, "malicious": 1})
    normal = frame.loc[frame["label"] == 0, ANOMALY_FEATURES]
    if len(normal) < 1:
        raise AssertionError("No normal baseline rows found")

    X_normal = normal.astype(float).to_numpy()
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X_normal)

    isolation = IsolationForest(
        n_estimators=250,
        contamination=0.05,
        random_state=random_state,
        n_jobs=-1,
    )
    isolation.fit(X_scaled)

    autoencoder = MLPRegressor(
        hidden_layer_sizes=(32, 12, 32),
        activation="relu",
        solver="adam",
        max_iter=40,
        batch_size=512,
        learning_rate_init=0.001,
        early_stopping=True,
        validation_fraction=0.05,
        random_state=random_state,
    )
    autoencoder.fit(X_scaled, X_scaled)

    reconstruction = np.asarray(autoencoder.predict(X_scaled))
    reconstruction_error = np.mean((reconstruction - X_scaled) ** 2, axis=1)

    random_forest = RandomForestClassifier(
        n_estimators=200,
        max_depth=None,
        class_weight="balanced",
        random_state=random_state,
        n_jobs=-1,
    )
    rf_y = frame["attack_family"].astype(str).where(frame["label"] == 1, "normal")
    random_forest.fit(frame[ANOMALY_FEATURES].astype(float).to_numpy(), rf_y)

    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    joblib.dump({
        "model": random_forest,
        "scaler": scaler,
        "features": ANOMALY_FEATURES,
    }, output / "generalizable_random_forest.joblib")
    joblib.dump({
        "model": isolation,
        "scaler": scaler,
        "features": ANOMALY_FEATURES,
    }, output / "generalizable_isolation_forest.joblib")
    joblib.dump({
        "model": autoencoder,
        "scaler": scaler,
        "features": ANOMALY_FEATURES,
        "normal_reconstruction_mean": float(reconstruction_error.mean()),
        "normal_reconstruction_std": float(reconstruction_error.std()),
    }, output / "generalizable_autoencoder.joblib")

    metadata = {
        "training_rows": len(frame),
        "normal_baseline_rows": len(normal),
        "normal_only_anomaly_training": True,
        "attack_rows": int((frame["label"] == "malicious").sum()),
        "features": ANOMALY_FEATURES,
        "isolation_forest": "fitted only on normal baseline",
        "autoencoder": "fitted only on normal baseline",
        "normal_reconstruction_mean": float(reconstruction_error.mean()),
        "normal_reconstruction_std": float(reconstruction_error.std()),
    }
    (output / "generalizable_training_metadata.json").write_text(json.dumps(metadata, indent=2))
    return metadata
