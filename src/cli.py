from __future__ import annotations

import argparse
import json
import os
import posixpath
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

import joblib
import pandas as pd
from scapy.all import PcapReader

from src.capture.capture_validator import validate_pcap
from src.datasets.exporter import build_dataset
from src.datasets.validator import validate_dataset
from src.features.flow_features import extract_run_features
from src.models.evaluate import evaluate_models
from src.models.train import train_models
from src.adaptive.sufficiency import assess_sufficiency
from src.adaptive.gap_detector import detect_gaps
from src.adaptive.evidence_controller import select_representations
from src.adaptive.reassessment import reassess
from src.features.schemas import MODEL_COLUMNS
from src.simulation.engine import PortableSimulationEngine
from src.simulation.vectorized_scenarios import generate_vectorized_scenarios
from src.simulation.generalizable_dataset import (
    ATTACK_TYPES,
    NORMAL_PROFILES,
    evaluate_composite_scenario,
    generate_all_threats_showcase,
    generate_composite_scenario,
    generate_custom_scenario,
    generate_generalizable_training,
    generate_leak_free_splits,
    save_training_scope,
)
from src.models.train_generalizable import train_generalizable_models
from src.phase2 import run_phase2_development
from src.phase2_topology_profile import run_topology_profile_pilot
from src.studio import serve_studio


def cmd_check(args: argparse.Namespace) -> int:
    import platform
    import sklearn
    import scapy

    print(
        json.dumps(
            {
                "python": platform.python_version(),
                "platform": platform.platform(),
                "scapy": scapy.__version__,
                "sklearn": sklearn.__version__,
                "backend": "portable-scapy",
                "status": "ready",
            },
            indent=2,
        )
    )
    return 0


def cmd_simulate(args: argparse.Namespace) -> int:
    engine = PortableSimulationEngine(packet_limit=args.packet_limit, scenario=args.scenario)
    for run_index in range(args.runs):
        metadata = engine.simulate_run(run_index, args.seed + run_index)
        print(json.dumps(metadata))
    return 0


def cmd_inspect_pcap(args: argparse.Namespace) -> int:
    pcap_path = Path(args.input)
    if not pcap_path.exists():
        raise FileNotFoundError(pcap_path)

    count = 0
    times = []
    with PcapReader(str(pcap_path)) as reader:
        for packet in reader:
            count += 1
            times.append(float(packet.time))

    ordered = all(a <= b for a, b in zip(times, times[1:]))
    print(
        json.dumps(
            {
                "pcap": str(pcap_path),
                "packet_count": count,
                "timestamp_ordered": ordered,
            }
        )
    )
    return 0


def cmd_extract_features(args: argparse.Namespace) -> int:
    frame = extract_run_features(args.run_id)
    print(json.dumps({"run_id": args.run_id, "flow_records": len(frame)}))
    return 0


def cmd_build_dataset(args: argparse.Namespace) -> int:
    report = build_dataset()
    print(json.dumps(report, indent=2))
    return 0


def cmd_validate_dataset(args: argparse.Namespace) -> int:
    print(json.dumps(validate_dataset(), indent=2))
    return 0


def cmd_train(args: argparse.Namespace) -> int:
    print(json.dumps(train_models(), indent=2))
    return 0


def cmd_evaluate(args: argparse.Namespace) -> int:
    print(json.dumps(evaluate_models(), indent=2))
    return 0


def cmd_live(args: argparse.Namespace) -> int:
    engine = PortableSimulationEngine(packet_limit=args.packet_limit, scenario=args.scenario)
    metadata = engine.simulate_run(0, args.seed)
    print(
        json.dumps(
            {"mode": "bounded-simulated-clock-playback", "episode": metadata}
        )
    )
    return 0


def cmd_detect(args: argparse.Namespace) -> int:
    input_path = Path(args.input)
    if not input_path.exists():
        raise FileNotFoundError(input_path)

    if input_path.suffix.lower() == ".csv":
        frame = pd.read_csv(input_path)
    else:
        frame = pd.read_json(input_path, lines=True)

    artifact = joblib.load(Path("artifacts") / "random_forest.joblib")
    missing = set(MODEL_COLUMNS) - set(frame.columns)
    if missing:
        raise ValueError(f"Missing model features: {sorted(missing)}")

    X = artifact["imputer"].transform(frame[MODEL_COLUMNS])
    probabilities = artifact["model"].predict_proba(X)[:, 1]
    events = []
    log_path = Path("logs") / "adaptive_decisions.jsonl"

    for index, probability in enumerate(probabilities):
        row = frame.iloc[index].to_dict()
        sufficiency = assess_sufficiency(float(probability))
        gaps = detect_gaps(row)
        representations = select_representations(gaps, sufficiency)
        reassessed = reassess(float(probability), representations, row, log_path)
        risk_score = reassessed["reassessed_probability"]

        events.append(
            {
                "simulation_run_id": row.get("simulation_run_id"),
                "flow_id": row.get("flow_id"),
                "timestamp": row.get("timestamp"),
                "risk_score": risk_score,
                "risk_category": (
                    "high"
                    if risk_score >= 0.8
                    else "medium"
                    if risk_score >= 0.5
                    else "low"
                ),
                "sufficiency": sufficiency,
                "gaps": gaps,
                "representations_used": representations,
                "before": reassessed["initial_decision"],
                "after": reassessed["reassessed_decision"],
            }
        )

    print(json.dumps(events, indent=2))
    return 0


def cmd_smoke(args: argparse.Namespace) -> int:
    data_root = Path(args.data_root)
    engine = PortableSimulationEngine(data_root=data_root, packet_limit=40)
    metadata = []

    for index in range(3):
        metadata.append(engine.simulate_run(index, 42 + index))

    for item in metadata:
        run_id = item["simulation_run_id"]
        extract_run_features(run_id, data_root)
        pcap_path = item["pcap_path"]
        metadata_path = data_root / "raw" / f"{run_id}_metadata.json"
        validate_pcap(pcap_path, metadata_path)

    print(json.dumps(build_dataset(data_root), indent=2))
    print(json.dumps(validate_dataset(data_root), indent=2))
    return 0


def cmd_phase2(args: argparse.Namespace) -> int:
    report = run_phase2_development(
        data_root=args.data_root,
        seed_start=args.seed_start,
        packet_limit=args.packet_limit,
    )
    print(json.dumps(report, indent=2))
    return 0


def cmd_topology_profile_pilot(args: argparse.Namespace) -> int:
    report = run_topology_profile_pilot(args.config_directory)
    print(json.dumps(report, indent=2))
    return 0


@dataclass(frozen=True)
class StudioRuntimeConfig:
    host: str
    port: int
    data_root: Path
    username: str | None
    password: str | None = field(repr=False)
    allowed_hosts: tuple[str, ...]


def resolve_studio_runtime_config(
    host: str | None = None,
    port: int | None = None,
    data_root: str | Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> StudioRuntimeConfig:
    environment = os.environ if environ is None else environ
    on_render = environment.get("RENDER", "").strip().lower() == "true"
    username = environment.get("NIDS_STUDIO_USERNAME", "")
    password = environment.get("NIDS_STUDIO_PASSWORD", "")

    if bool(username) != bool(password):
        raise ValueError(
            "NIDS_STUDIO_USERNAME and NIDS_STUDIO_PASSWORD must be set together"
        )

    if username and (":" in username or username != username.strip()):
        raise ValueError(
            "NIDS_STUDIO_USERNAME must not contain ':' or surrounding whitespace"
        )

    if on_render:
        if not username or not password:
            raise ValueError(
                "Set NIDS_STUDIO_USERNAME and NIDS_STUDIO_PASSWORD on Render"
            )

        if len(password) < 16 or not password.strip():
            raise ValueError(
                "NIDS_STUDIO_PASSWORD must contain at least 16 non-whitespace characters"
            )

        if data_root is None and not environment.get("DATA_ROOT"):
            raise ValueError("Set DATA_ROOT to a persistent storage path on Render")

        if not environment.get("PORT"):
            raise ValueError("Render must provide PORT")

        configured_port = environment["PORT"]
        try:
            render_port = int(configured_port)
        except ValueError as exc:
            raise ValueError("PORT must be an integer") from exc

        if not 1 <= render_port <= 65535:
            raise ValueError("PORT must be between 1 and 65535")

        if port is not None and port != render_port:
            raise ValueError("--port must match Render's PORT")

        selected_port = render_port

    else:
        # Validate PORT if present, but preserve the local default of 8765.
        if "PORT" in environment:
            try:
                env_port = int(environment["PORT"])
            except ValueError as exc:
                raise ValueError("PORT must be an integer") from exc

            if not 1 <= env_port <= 65535:
                raise ValueError("PORT must be between 1 and 65535")

        selected_port = port if port is not None else 8765

    selected_root = (
        data_root or environment.get("DATA_ROOT") or "data/simulation_studio"
    )
    if on_render and not posixpath.isabs(str(selected_root)):
        raise ValueError("DATA_ROOT must be an absolute path on Render")

    allowed_hosts = {
        value.strip().lower().rstrip(".")
        for value in (
            environment.get("RENDER_EXTERNAL_HOSTNAME", ""),
            *environment.get("NIDS_ALLOWED_HOSTS", "").split(","),
        )
        if value.strip()
    }

    if on_render and not allowed_hosts:
        raise ValueError(
            "Render did not provide RENDER_EXTERNAL_HOSTNAME; configure NIDS_ALLOWED_HOSTS"
        )

    return StudioRuntimeConfig(
        host=host or ("0.0.0.0" if on_render else "127.0.0.1"),
        port=selected_port,
        data_root=Path(selected_root),
        username=username or None,
        password=password or None,
        allowed_hosts=tuple(sorted(allowed_hosts)),
    )


def cmd_studio(args: argparse.Namespace) -> int:
    runtime = resolve_studio_runtime_config(
        host=args.host,
        port=args.port,
        data_root=args.data_root,
    )

    serve_studio(
        host=runtime.host,
        port=runtime.port,
        data_root=runtime.data_root,
        auth_username=runtime.username,
        auth_password=runtime.password,
        allowed_hosts=runtime.allowed_hosts,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m src.cli")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("check")

    simulate = sub.add_parser("simulate")
    simulate.add_argument("--runs", type=int, default=2)
    simulate.add_argument("--seed", type=int, default=42)
    simulate.add_argument("--packet-limit", type=int, default=250)
    simulate.add_argument("--scenario", choices=("scenario_1", "scenario_2", "scenario_3", "mixed"), default="mixed")

    inspect = sub.add_parser("inspect-pcap")
    inspect.add_argument("--input", required=True)

    extract = sub.add_parser("extract-features")
    extract.add_argument("--run-id", required=True)

    sub.add_parser("build-dataset")
    generalizable = sub.add_parser("generate-generalizable")
    generalizable.add_argument("--seed", type=int, default=12345)
    generalizable.add_argument("--output", default="data_release/generalizable_train.csv")
    sub.add_parser("train-generalizable")
    sub.add_parser("generate-leak-free-splits")
    sub.add_parser("generate-all-threats")
    custom = sub.add_parser("generate-custom-scenario")
    custom.add_argument("--normal-mix", default="1,1,1,1,1,1", help="Comma weights or name:value pairs for the 6 normal profiles")
    custom.add_argument("--attack-mix", default="1,1,1,1,1", help="Comma weights or name:value pairs for the 5 attack primitives")
    custom.add_argument("--attack-ratio", type=float, default=0.20)
    custom.add_argument("--rows", type=int, default=30000)
    custom.add_argument("--intensity", type=float, default=1.0)
    custom.add_argument("--iat-jitter", type=float, default=1.0)
    custom.add_argument("--seed", type=int, default=12345)
    custom.add_argument("--output", default="data_release/scenario_4_stealth_exfil.csv")
    vectorized = sub.add_parser("generate-scenarios")
    vectorized.add_argument("--rows", type=int, default=30000)
    vectorized.add_argument("--seed", type=int, default=12345)
    vectorized.add_argument("--output", default="data/scenarios_vectorized")
    sub.add_parser("validate-dataset")
    sub.add_parser("train")
    sub.add_parser("evaluate")

    live = sub.add_parser("live")
    live.add_argument("--seed", type=int, default=42)
    live.add_argument("--packet-limit", type=int, default=100)
    live.add_argument("--scenario", choices=("scenario_1", "scenario_2", "scenario_3", "mixed"), default="mixed")

    smoke = sub.add_parser("smoke")
    smoke.add_argument("--data-root", default="data/smoke_output")

    phase2 = sub.add_parser("phase2")
    phase2.add_argument("--data-root", default="data/phase2_development_v2")
    phase2.add_argument("--seed-start", type=int, default=2026112700)
    phase2.add_argument("--packet-limit", type=int, default=1200)

    pilot = sub.add_parser("phase2-topology-profile-pilot")
    pilot.add_argument("--config-directory", default="configs")

    studio = sub.add_parser("studio")
    studio.add_argument("--host")
    studio.add_argument("--port", type=int)
    studio.add_argument("--data-root")

    detect = sub.add_parser("detect")
    detect.add_argument("--input", required=True)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "check":
        return cmd_check(args)
    if args.command == "simulate":
        return cmd_simulate(args)
    if args.command == "inspect-pcap":
        return cmd_inspect_pcap(args)
    if args.command == "extract-features":
        return cmd_extract_features(args)
    if args.command == "build-dataset":
        return cmd_build_dataset(args)
    if args.command == "generate-scenarios":
        report = generate_vectorized_scenarios(args.rows, args.seed, args.output)
        print(json.dumps(report, indent=2))
        return 0
    if args.command == "generate-generalizable":
        report = generate_generalizable_training(seed=args.seed, output=args.output)
        scope = save_training_scope(args.output, "data_release/training_scope.json")
        report["scope_path"] = "data_release/training_scope.json"
        report["scope_columns"] = len(scope["columns"])
        print(json.dumps(report, indent=2))
        return 0
    if args.command == "generate-leak-free-splits":
        report = generate_leak_free_splits()
        print(json.dumps(report, indent=2))
        return 0
    if args.command == "generate-custom-scenario":
        def parse_mix(raw: str, names: tuple[str, ...]) -> dict[str, float]:
            if ":" in raw:
                result = {name: 0.0 for name in names}
                for item in raw.split(";"):
                    name, weight = item.split(":", 1)
                    if name not in result:
                        raise ValueError(f"Unknown mix name: {name}")
                    result[name] = float(weight)
                return result
            weights = [float(value) for value in raw.split(",")]
            if len(weights) != len(names):
                raise ValueError(f"Mix must contain {len(names)} comma-separated weights")
            return dict(zip(names, weights))

        report = generate_composite_scenario(
            normal_mix=parse_mix(args.normal_mix, NORMAL_PROFILES),
            attack_mix=parse_mix(args.attack_mix, ATTACK_TYPES),
            attack_ratio=args.attack_ratio,
            row_count=args.rows,
            intensity=args.intensity,
            iat_jitter=args.iat_jitter,
            seed=args.seed,
            output=args.output,
            scope_path="data_release/training_scope.json",
        )
        evaluation = evaluate_composite_scenario(args.output)
        print("In-Scope Verification: " + report["scope_status"])
        print(json.dumps({"generation": report}, indent=2))
        print(json.dumps({"adaptive_evaluation": evaluation}, indent=2))
        return 0
    if args.command == "generate-all-threats":
        report = generate_all_threats_showcase(seed=12345)
        print(json.dumps(report, indent=2))
        return 0
    if args.command == "train-generalizable":
        report = train_generalizable_models()
        print(json.dumps(report, indent=2))
        return 0
    if args.command == "validate-dataset":
        return cmd_validate_dataset(args)
    if args.command == "train":
        return cmd_train(args)
    if args.command == "evaluate":
        return cmd_evaluate(args)
    if args.command == "live":
        return cmd_live(args)
    if args.command == "smoke":
        return cmd_smoke(args)
    if args.command == "phase2":
        return cmd_phase2(args)
    if args.command == "phase2-topology-profile-pilot":
        return cmd_topology_profile_pilot(args)
    if args.command == "studio":
        return cmd_studio(args)
    if args.command == "detect":
        return cmd_detect(args)

    parser.error("Unknown command")
    return 2


if __name__ == "__main__":
    sys.exit(main())
