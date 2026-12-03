from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd


SCHEMA_VERSION = "3.0"


def _base_frame(rng: np.random.Generator, row_count: int, scenario: str) -> pd.DataFrame:
    indices = np.arange(row_count)
    return pd.DataFrame(
        {
            "simulation_run_id": np.full(row_count, scenario, dtype=object),
            "flow_id": [f"{scenario}-flow-{index:06d}" for index in indices],
            "network_flow_key": [f"synthetic|{scenario}|{index}" for index in indices],
            "scenario_id": np.full(row_count, scenario, dtype=object),
            "packet_indexes": "none",
            "timestamp": rng.uniform(1767225600.0, 1767226600.0, row_count),
        }
    )


def _finish_flow(frame: pd.DataFrame, rng: np.random.Generator) -> pd.DataFrame:
    count = len(frame)
    fwd = frame["forward_packets"].to_numpy(dtype=float)
    bwd = frame["reverse_packets"].to_numpy(dtype=float)
    frame["packet_count"] = np.rint(fwd + bwd).astype(int)
    frame["total_bytes"] = np.rint(frame["byte_rate"].to_numpy() * frame["duration"].to_numpy()).astype(int)
    frame["total_bytes"] = np.maximum(frame["total_bytes"], 1)
    frame["forward_bytes"] = np.rint(frame["total_bytes"] * rng.uniform(0.45, 0.55, count)).astype(int)
    frame["reverse_bytes"] = frame["total_bytes"] - frame["forward_bytes"]
    frame["packet_rate"] = frame["packet_count"] / frame["duration"]
    frame["byte_rate"] = frame["total_bytes"] / frame["duration"]
    if "scenario_2" in frame["scenario_id"].iloc[0]:
        frame["byte_rate"] = frame["byte_rate"].clip(500.0, 1200.0)
        frame["total_bytes"] = np.rint(frame["byte_rate"] * frame["duration"]).astype(int).clip(lower=1)
        frame["forward_bytes"] = np.rint(frame["total_bytes"] * 0.5).astype(int)
        frame["reverse_bytes"] = frame["total_bytes"] - frame["forward_bytes"]
    frame["mean_interarrival"] = frame["flow_iat_mean"]
    frame["mean_packet_size"] = frame["pkt_len_mean"]
    frame["min_packet_size"] = np.maximum(20, np.rint(frame["pkt_len_mean"] - frame["pkt_len_std"] * 2)).astype(int)
    frame["max_packet_size"] = np.rint(frame["pkt_len_mean"] + frame["pkt_len_std"] * 2).astype(int)
    frame["src_port_diversity"] = 1
    frame["dst_port_diversity"] = np.where(frame["dst_port"] == 53, 1, np.where(frame["dst_port"] == 443, 1, 2))
    frame["tcp_flag_syn"] = frame["syn_flag_count"]
    frame["tcp_flag_ack"] = frame["ack_flag_count"]
    frame["tcp_flag_fin"] = frame["ack_flag_count"]
    frame["tcp_flag_rst"] = frame["rst_flag_count"]
    frame["udp_packet_ratio"] = np.where(frame["protocol"] == "UDP", 1.0, 0.0)
    frame["forward_packets"] = fwd.astype(int)
    frame["reverse_packets"] = bwd.astype(int)
    frame["forward_bytes"] = frame["forward_bytes"].astype(int)
    frame["reverse_bytes"] = frame["reverse_bytes"].astype(int)
    if "attack_family" not in frame:
        frame["attack_family"] = np.where(frame["label"] == "malicious", "port_scan" if "scenario_3" in frame["scenario_id"].iloc[0] else "iot_botnet_c2", "benign")
    frame["attack_families_json"] = frame["attack_family"].map(lambda value: json.dumps([value]))
    frame["mixed_label_flow"] = 0
    frame["household_device_type"] = "laptop"
    frame["external_service_type"] = "iot" if frame["dst_port"].eq(53).any() else "web"
    frame["network_direction"] = "lan_to_external"
    frame["mean_wifi_rssi_dbm"] = rng.normal(-55.0, 8.0, count).clip(-72.0, -38.0)
    frame["mean_wifi_snr_db"] = rng.normal(30.0, 5.0, count).clip(18.0, 42.0)
    frame["estimated_wifi_retransmissions"] = rng.integers(0, 4, count)
    frame["device_ids_json"] = "[]"
    frame["traffic_activities_json"] = "[]"

    columns = [
        "simulation_run_id", "flow_id", "network_flow_key", "scenario_id", "packet_indexes",
        "forward_packets", "reverse_packets", "forward_bytes", "reverse_bytes", "packet_count",
        "total_bytes", "duration", "mean_packet_size", "min_packet_size", "max_packet_size",
        "packet_rate", "byte_rate", "mean_interarrival", "tcp_flag_syn", "tcp_flag_ack",
        "tcp_flag_fin", "tcp_flag_rst", "udp_packet_ratio", "src_port_diversity",
        "dst_port_diversity", "label", "attack_family", "attack_families_json", "mixed_label_flow",
        "protocol", "timestamp", "dst_port", "bytes_per_sec", "total_fwd_packets", "total_bwd_packets",
        "packets_per_sec", "flow_iat_mean", "flow_iat_std", "active_time", "syn_flag_count",
        "ack_flag_count", "rst_flag_count", "pkt_len_mean", "pkt_len_std",
        "household_device_type", "external_service_type", "network_direction", "mean_wifi_rssi_dbm",
        "mean_wifi_snr_db", "estimated_wifi_retransmissions", "device_ids_json", "traffic_activities_json",
    ]
    frame = frame.reindex(columns=columns)
    numeric = frame.select_dtypes(include=[np.number])
    frame[numeric.columns] = numeric.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    frame = frame.fillna("none")
    return frame


def scenario_1(rng: np.random.Generator, row_count: int) -> pd.DataFrame:
    normal_count = row_count
    frame = _base_frame(rng, normal_count, "scenario_1")
    video = np.zeros(normal_count, dtype=bool)
    video[rng.choice(normal_count, size=normal_count * 15 // 100, replace=False)] = True

    duration = np.where(video, rng.uniform(300.0, 1800.0, normal_count), rng.uniform(1.0, 180.0, normal_count))
    byte_rate = np.where(video, rng.normal(2_000_000.0, 120_000.0, normal_count).clip(1_500_000.0, 4_000_000.0), rng.normal(180_000.0, 55_000.0, normal_count).clip(20_000.0, 500_000.0))
    pkt_len = np.where(video, rng.normal(1225.0, 45.0, normal_count).clip(1100.0, 1350.0), rng.normal(500.0, 180.0, normal_count).clip(64.0, 900.0))
    pkt_std = np.where(video, rng.normal(25.0, 5.0, normal_count).clip(10.0, 40.0), rng.normal(120.0, 35.0, normal_count).clip(20.0, 220.0))
    iat_mean = np.where(video, rng.normal(0.015, 0.003, normal_count).clip(0.012, 0.018), rng.uniform(0.03, 0.20, normal_count))
    iat_std = np.where(video, rng.normal(0.003, 0.001, normal_count).clip(0.001, 0.006), rng.uniform(0.01, 0.08, normal_count))

    frame["duration"] = duration
    frame["byte_rate"] = byte_rate
    frame["pkt_len_mean"] = pkt_len
    frame["pkt_len_std"] = pkt_std
    frame["flow_iat_mean"] = iat_mean
    frame["flow_iat_std"] = iat_std
    frame["active_time"] = duration
    frame["forward_packets"] = np.maximum(1, np.rint((byte_rate * duration / np.maximum(pkt_len, 1)) * rng.uniform(0.55, 0.70, normal_count)).astype(int))
    frame["reverse_packets"] = np.maximum(1, np.rint((byte_rate * duration / np.maximum(pkt_len, 1)) * rng.uniform(0.30, 0.45, normal_count)).astype(int))
    frame["dst_port"] = np.where(rng.random(normal_count) < 0.5, 443, np.where(rng.random(normal_count) < 0.5, 3478, rng.choice([53, 80, 1883], normal_count)))
    frame["dst_port"] = np.where(video, np.where(rng.random(normal_count) < 0.5, 443, 3478), frame["dst_port"])
    frame["protocol"] = "TCP"
    frame["label"] = "benign"
    frame["attack_family"] = "benign"
    frame["ack_flag_count"] = np.where(video, rng.integers(15, 40, normal_count), rng.integers(1, 12, normal_count))
    frame["syn_flag_count"] = rng.integers(1, 3, normal_count)
    frame["rst_flag_count"] = rng.integers(0, 1, normal_count)
    frame["bytes_per_sec"] = byte_rate
    frame["total_fwd_packets"] = frame["forward_packets"]
    frame["total_bwd_packets"] = frame["reverse_packets"]
    frame["packets_per_sec"] = (frame["forward_packets"] + frame["reverse_packets"]) / duration
    return _finish_flow(frame, rng)


def scenario_2(rng: np.random.Generator, row_count: int) -> pd.DataFrame:
    frame = _base_frame(rng, row_count, "scenario_2")
    attack = np.zeros(row_count, dtype=bool)
    attack[rng.choice(row_count, size=row_count * 15 // 100, replace=False)] = True

    duration = np.where(attack, rng.normal(0.12, 0.04, row_count).clip(0.08, 0.16), rng.normal(0.12, 0.04, row_count).clip(0.08, 0.16))
    byte_rate = np.where(attack, rng.normal(800.0, 250.0, row_count).clip(550.0, 1050.0), rng.normal(800.0, 250.0, row_count).clip(550.0, 1050.0))
    pkt_len = np.where(attack, rng.normal(68.0, 3.0, row_count).clip(56.0, 80.0), rng.normal(350.0, 180.0, row_count).clip(64.0, 1400.0))
    pkt_std = np.where(attack, rng.uniform(0.0, 4.0, row_count), rng.normal(140.0, 45.0, row_count).clip(20.0, 260.0))
    iat_mean = np.where(attack, rng.normal(60.0, 0.05, row_count), rng.uniform(0.01, 0.50, row_count))
    iat_std = np.where(attack, rng.uniform(0.005, 0.024, row_count), rng.normal(0.10, 0.025, row_count).clip(0.07, 0.15))

    frame["duration"] = duration
    frame["byte_rate"] = byte_rate
    frame["pkt_len_mean"] = pkt_len
    frame["pkt_len_std"] = pkt_std
    frame["flow_iat_mean"] = iat_mean
    frame["flow_iat_std"] = iat_std
    frame["active_time"] = duration
    frame["forward_packets"] = np.where(attack, rng.normal(4.0, 1.5, row_count).clip(2, 6).round(), rng.normal(4.0, 1.5, row_count).clip(2, 6).round())
    frame["reverse_packets"] = np.where(attack, rng.normal(1.0, 0.5, row_count).clip(0, 2).round(), rng.normal(1.0, 0.5, row_count).clip(0, 2).round())
    frame["dst_port"] = np.where(attack, rng.choice([443, 8443], row_count), rng.choice([53, 80, 443, 1883], row_count))
    frame["protocol"] = np.where(attack, "TCP", rng.choice(["TCP", "UDP"], row_count))
    frame["label"] = np.where(attack, "malicious", "benign")
    frame["ack_flag_count"] = np.where(attack, rng.integers(0, 2, row_count), rng.integers(1, 10, row_count))
    frame["syn_flag_count"] = np.where(attack, rng.integers(1, 2, row_count), rng.integers(1, 3, row_count))
    frame["rst_flag_count"] = np.where(attack, rng.integers(0, 1, row_count), rng.integers(0, 2, row_count))
    frame["bytes_per_sec"] = byte_rate
    frame["total_fwd_packets"] = frame["forward_packets"]
    frame["total_bwd_packets"] = frame["reverse_packets"]
    frame["packets_per_sec"] = (frame["forward_packets"] + frame["reverse_packets"] ) / duration
    return _finish_flow(frame, rng)


def scenario_3(rng: np.random.Generator, row_count: int) -> pd.DataFrame:
    frame = _base_frame(rng, row_count, "scenario_3")
    attack = np.zeros(row_count, dtype=bool)
    attack[rng.choice(row_count, size=row_count * 30 // 100, replace=False)] = True

    duration = np.where(attack, rng.uniform(0.001, 0.01, row_count), np.where(rng.random(row_count) < 0.55, rng.uniform(0.001, 0.01, row_count), rng.uniform(0.05, 0.50, row_count)))
    pkt_len = np.where(attack, rng.uniform(40.0, 60.0, row_count), rng.normal(420.0, 220.0, row_count).clip(64.0, 1400.0))
    pkt_std = np.where(attack, rng.uniform(0.0, 4.0, row_count), rng.normal(130.0, 50.0, row_count).clip(20.0, 260.0))
    iat_mean = np.where(attack, rng.uniform(0.0002, 0.0019, row_count), rng.uniform(0.01, 0.25, row_count))
    iat_std = np.where(attack, rng.uniform(0.0001, 0.0015, row_count), rng.uniform(0.005, 0.10, row_count))
    packet_count = np.where(attack, rng.integers(1, 3, row_count), np.where(rng.random(row_count) < 0.55, rng.integers(1, 4, row_count), rng.integers(4, 10, row_count)))

    frame["duration"] = duration
    frame["pkt_len_mean"] = pkt_len
    frame["pkt_len_std"] = pkt_std
    frame["flow_iat_mean"] = iat_mean
    frame["flow_iat_std"] = iat_std
    frame["active_time"] = duration
    frame["packet_count"] = packet_count
    frame["forward_packets"] = np.where(attack, packet_count, np.maximum(1, np.rint(packet_count * rng.uniform(0.55, 0.75, row_count))))
    frame["reverse_packets"] = np.where(attack, 0, packet_count - frame["forward_packets"])
    frame["reverse_packets"] = np.maximum(0, frame["reverse_packets"])
    normal_quick = (~attack) & (duration < 0.01)
    frame["byte_rate"] = np.where(attack, rng.normal(20_000.0, 6_000.0, row_count).clip(10_000.0, 30_000.0), np.where(normal_quick, rng.normal(20_000.0, 6_000.0, row_count).clip(10_000.0, 30_000.0), rng.normal(120_000.0, 60_000.0, row_count).clip(10_000.0, 400_000.0)))
    frame["dst_port"] = np.where(attack, rng.choice([21, 22, 23, 80, 443, 445, 3389, 8080], row_count), np.where(normal_quick, rng.choice([53, 80, 443, 445, 3389, 8080], row_count), rng.choice([53, 80, 443, 1883, 3074], row_count)))
    frame["protocol"] = np.where(attack, "TCP", rng.choice(["TCP", "UDP"], row_count))
    frame["label"] = np.where(attack, "malicious", "benign")
    frame["syn_flag_count"] = np.where(attack, rng.integers(1, 4, row_count), rng.integers(0, 3, row_count))
    frame["ack_flag_count"] = np.where(attack, 0, rng.integers(1, 12, row_count))
    frame["rst_flag_count"] = np.where(attack, rng.integers(1, 4, row_count), rng.integers(0, 2, row_count))
    frame["bytes_per_sec"] = frame["byte_rate"]
    frame["total_fwd_packets"] = frame["forward_packets"]
    frame["total_bwd_packets"] = frame["reverse_packets"]
    frame["packets_per_sec"] = np.where(attack, rng.uniform(500.0, 2000.0, row_count), packet_count / duration)
    return _finish_flow(frame, rng)


def generate_vectorized_scenarios(row_count: int = 30000, seed: int = 12345, output: str | Path = "data/scenarios_vectorized") -> dict:
    if row_count < 1:
        raise ValueError("row_count must be positive")
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(seed)
    report = {"row_count_per_scenario": row_count, "schema_version": SCHEMA_VERSION, "scenarios": {}}

    generators = {"scenario_1": scenario_1, "scenario_2": scenario_2, "scenario_3": scenario_3}
    for scenario, generator in generators.items():
        frame = generator(rng, row_count)
        if len(frame) != row_count:
            raise AssertionError(f"{scenario} generated {len(frame)} rows, expected {row_count}")
        if frame.isna().sum().sum() != 0:
            raise AssertionError(f"{scenario} contains missing values")

        path = output / f"{scenario}_flow.csv"
        frame.to_csv(path, index=False)
        report["scenarios"][scenario] = {
            "path": str(path),
            "rows": len(frame),
            "normal_rows": int((frame["label"] == "benign").sum()),
            "attack_rows": int((frame["label"] == "malicious").sum()),
            "nan_values": int(frame.isna().sum().sum()),
        }

    return report
