# Verified 30,000-Row Scenario Data Release

## Files

- `scenario_1.csv`: 30,000 rows
- `scenario_2.csv`: 30,000 rows
- `scenario_3.csv`: 30,000 rows
- `train.csv`: 72,000 rows, 80% stratified combined split
- `test.csv`: 18,000 rows, 20% stratified combined split

The combined train/test split is fixed with `random_state=42` and stratified by both `scenario_id` and `label`.

## Row Counts and Class Ratios

| Dataset | Total Rows | Normal (`benign`) | Attack (`malicious`) | Normal Ratio | Attack Ratio |
|---|---:|---:|---:|---:|---:|
| Scenario 1 | 30,000 | 30,000 | 0 | 100.00% | 0.00% |
| Scenario 2 | 30,000 | 25,500 | 4,500 | 85.00% | 15.00% |
| Scenario 3 | 30,000 | 21,000 | 9,000 | 70.00% | 30.00% |
| Combined train.csv | 72,000 | 61,200 | 10,800 | 85.00% | 15.00% |
| Combined test.csv | 18,000 | 15,300 | 2,700 | 85.00% | 15.00% |

For Scenario 1, there are no attack rows. The combined ratios reflect the mixture of all three scenarios.

## Flow Features

- `duration`
- `forward_packets`
- `reverse_packets`
- `forward_bytes`
- `reverse_bytes`
- `packet_count`
- `total_bytes`
- `mean_packet_size`
- `min_packet_size`
- `max_packet_size`
- `packet_rate`
- `byte_rate`
- `tcp_flag_syn`
- `tcp_flag_ack`
- `tcp_flag_fin`
- `tcp_flag_rst`
- `udp_packet_ratio`
- `src_port_diversity`
- `dst_port_diversity`
- `dst_port`
- `bytes_per_sec`
- `total_fwd_packets`
- `total_bwd_packets`
- `packets_per_sec`

## Temporal Features

- `flow_iat_mean`
- `flow_iat_std`
- `active_time`
- `mean_interarrival`

## Packet Features

- `syn_flag_count`
- `ack_flag_count`
- `rst_flag_count`
- `pkt_len_mean`
- `pkt_len_std`
- `tcp_flag_syn`
- `tcp_flag_ack`
- `tcp_flag_rst`
- `protocol`
- `packet_indexes`

## Target Label

- `label`

## Metadata and Provenance Columns

- `simulation_run_id`
- `flow_id`
- `network_flow_key`
- `scenario_id`
- `timestamp`
- `attack_family`
- `attack_families_json`
- `mixed_label_flow`
- `household_device_type`
- `external_service_type`
- `network_direction`
- `mean_wifi_rssi_dbm`
- `mean_wifi_snr_db`
- `estimated_wifi_retransmissions`
- `device_ids_json`
- `traffic_activities_json`

## In-Scope Custom Scenarios

`training_scope.json` records all 52 CSV columns, pandas data types, valid destination ports, and 1st/99th percentile numeric envelopes. Custom scenarios are clipped to these envelopes and may include a `1e-12` floating-point boundary tolerance.

```powershell
python -m src.cli generate-custom-scenario --normal-mix "1,1,1,1,1,1" --attack-mix "periodic_beacon:0.25;port_scan:0.05;volumetric_flood:0.05;data_exfiltration:0.60;brute_force:0.05" --attack-ratio 0.25 --rows 30000 --intensity 1.0 --iat-jitter 1.0 --seed 12345 --output data_release/scenario_4_stealth_exfil.csv
```

## Reproducibility

The full scenario CSVs are the finalized vectorized 30,000-row datasets. The combined split uses:

```python
train_test_split(
    combined,
    test_size=0.20,
    random_state=42,
    stratify=combined["scenario_id"].astype(str) + "|" + combined["label"].astype(str),
)
```

## Generalizable Training Dataset

`generalizable_train.csv` contains 100,000 rows:

- 70,000 Normal rows across idle IoT, HTTPS browsing, video/WebRTC, cloud backup, gaming/VoIP, and router chatter profiles.
- 30,000 Attack rows across periodic beaconing, port scan/reconnaissance, volumetric flood, data exfiltration, and brute-force primitives.

The file is strictly a training dataset. It is not used as a test holdout.

Isolation Forest and the MLP Autoencoder are trained only on the 70,000 rows where `label == "benign"`. The trained artifacts are stored under `artifacts/generalizable/`.

### Custom Scenario Builder

```python
from src.simulation.generalizable_dataset import generate_custom_scenario

custom = generate_custom_scenario(
    attack_type="periodic_beacon",
    row_count=10000,
    intensity=1.5,
    duration=None,
    packet_size=80,
    iat_jitter=0.5,
    seed=12345,
    output="data_release/custom_scenario.csv",
)
```

Supported `attack_type` values:

- `periodic_beacon`
- `port_scan`
- `volumetric_flood`
- `data_exfiltration`
- `brute_force`

CLI equivalent:

```powershell
python -m src.cli generate-custom-scenario --attack-type port_scan --rows 10000 --intensity 1.5 --packet-size 50 --iat-jitter 1.0 --seed 12345 --output data_release/custom_scenario.csv
```
