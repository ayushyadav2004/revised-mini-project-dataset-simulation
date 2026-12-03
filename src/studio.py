from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import logging
import mimetypes
import os
import re
import secrets
import tempfile
import threading
import zipfile
from collections import Counter
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import parse_qs, quote, urlparse

from src.capture.integrity import validate_capture_contract
from src.config.loader import load_yaml
from src.datasets.freshness import (
    validate_feature_artifacts,
    validate_representation_artifacts,
)
from src.features.pipeline import extract_all_representations
from src.simulation.engine import (
    MAX_PACKETS_PER_RUN,
    SUPPORTED_ATTACK_FAMILIES,
    PortableSimulationEngine,
)
from src.simulation.experiment import load_experiment_catalogs, resolve_topology
from src.adaptive_web import evaluate_scenario, list_scenarios
import joblib
import pandas as pd
from src.simulation.generalizable_dataset import (
    ATTACK_TYPES,
    NORMAL_PROFILES,
    evaluate_composite_scenario,
    generate_composite_scenario,
)
from src.simulation.home_wifi import (
    HOME_ATTACK_FAMILIES,
    home_activity_labels,
    home_attack_templates,
    home_benign_templates,
    home_device_coverage_activities,
    load_home_wifi_catalog,
    resolve_home_topology,
)


LOGGER = logging.getLogger(__name__)
PROJECT_ROOT = Path(__file__).resolve().parent.parent
MAX_RUNS_PER_JOB = 16
MAX_REQUEST_BYTES = 64 * 1024
JOB_LOG_LIMIT = 250
DATASET_ID_PATTERN = re.compile(r"^studio-\d{8}T\d{6}Z-[0-9a-f]{8}$")
REPRESENTATION_NAMES = (
    "packet",
    "flow",
    "temporal",
    "host",
    "graph_edges",
    "graph_nodes",
)
PROTECTED_DATASET_DIRS = (
    "datasets",
    "ground_truth",
    "metadata",
    "phase2_dev",
    "phase2_dev_v2",
    "phase2_development",
    "phase2_development_final",
    "phase2_development_v2",
    "phase2_topology_profile_v1",
    "processed",
    "raw",
)


class StudioRequestError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class _DatasetRootLock:
    def __init__(self, data_root: Path):
        self.path = data_root / ".studio-server.lock"
        self.handle = None

    def acquire(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = self.path.open("a+b")
        handle.seek(0, os.SEEK_END)
        if handle.tell() == 0:
            handle.write(b"\0")
            handle.flush()
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            handle.close()
            raise RuntimeError(
                f"Another Simulation Studio server is using {self.path.parent}"
            ) from exc
        self.handle = handle

    def release(self) -> None:
        if self.handle is None:
            return
        self.handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(self.handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
        finally:
            self.handle.close()
            self.handle = None


class StudioJobManager:
    def __init__(
        self,
        data_root: str | Path = "data/simulation_studio",
        config_root: str | Path = "configs",
    ):
        data_path = Path(data_root)
        config_path = Path(config_root)
        self.data_root = (
            data_path if data_path.is_absolute() else PROJECT_ROOT / data_path
        ).resolve()
        for directory in PROTECTED_DATASET_DIRS:
            protected_root = (PROJECT_ROOT / "data" / directory).resolve()
            try:
                self.data_root.relative_to(protected_root)
            except ValueError:
                continue
            raise ValueError(
                f"Studio output cannot be placed inside protected dataset directory "
                f"{protected_root}"
            )
        self.config_root = (
            config_path if config_path.is_absolute() else PROJECT_ROOT / config_path
        ).resolve()
        self._lock = threading.RLock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._active_job_id: str | None = None
        self._worker: threading.Thread | None = None
        self._shutdown_requested = threading.Event()
        self._integrity_cache: dict[str, tuple[tuple, dict]] = {}

    def recover_interrupted_jobs(self) -> list[str]:
        self.data_root.mkdir(parents=True, exist_ok=True)
        recovered = []
        for dataset_root in self.data_root.iterdir():
            if (
                not dataset_root.is_dir()
                or not self._valid_dataset_id(dataset_root.name)
            ):
                continue
            manifest_path = self._manifest_path(dataset_root)
            if not manifest_path.is_file():
                continue
            try:
                manifest = _read_json(manifest_path)
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                LOGGER.exception(
                    "Could not inspect dataset manifest during recovery: %s",
                    manifest_path,
                )
                continue
            if not isinstance(manifest, dict) or manifest.get("status") not in {
                "queued",
                "running",
            }:
                continue
            message = (
                "Studio stopped before this job completed; partial artifacts are "
                "preserved and are not downloadable."
            )
            manifest.update(
                {
                    "status": "failed",
                    "finished_at": _utc_now(),
                    "error": message,
                }
            )
            _atomic_json(manifest_path, manifest)
            recovered.append(dataset_root.name)
            LOGGER.warning("Marked interrupted Studio job %s as failed", dataset_root.name)
        return recovered

    def shutdown(self) -> None:
        self._shutdown_requested.set()
        with self._lock:
            worker = self._worker
        if worker is not None and worker is not threading.current_thread():
            worker.join()

    def _catalogs(self) -> tuple[dict, dict, dict]:
        return load_experiment_catalogs(self.config_root)

    def options(self) -> dict:
        groups, templates, _ = self._catalogs()
        home_catalog = load_home_wifi_catalog(self.config_root)
        topology_options = []
        for topology in groups["topologies"]:
            resolved = resolve_topology(topology)
            topology_options.append(
                {
                    "id": topology["id"],
                    "client_count": len(resolved["clients"]),
                    "service_count": len(resolved["services"]),
                }
            )
        return {
            "simulation_modes": ["standard", "home_wifi"],
            "topologies": topology_options,
            "traffic_profiles": [
                {
                    "id": profile["id"],
                    "benign_ratio": profile["benign_ratio"],
                    "template_set": profile["template_set"],
                }
                for profile in groups["traffic_profiles"]
            ],
            "template_sets": {
                template_set_id: sorted(template_set["benign"])
                for template_set_id, template_set in templates["template_sets"].items()
            },
            "benign_applications": sorted(
                {
                    application
                    for template_set in templates["template_sets"].values()
                    for application in template_set["benign"]
                }
            ),
            "attack_families": sorted(SUPPORTED_ATTACK_FAMILIES),
            "home_wifi": {
                "template_set_id": "home_synthetic_v1",
                "household_profiles": [
                    {
                        "id": profile_id,
                        "display_name": profile["display_name"],
                        "description": profile["description"],
                        "device_count": sum(profile["devices"].values()),
                        "device_counts": profile["devices"],
                        "supported_applications": sorted(
                            {
                                activity
                                for device in resolve_home_topology(
                                    home_catalog, profile_id
                                )["home_wifi"]["devices"]
                                for activity in device["supported_activities"]
                            }
                        ),
                    }
                    for profile_id, profile in home_catalog[
                        "household_profiles"
                    ].items()
                ],
                "traffic_profiles": [
                    {
                        "id": profile_id,
                        "display_name": profile["display_name"],
                        "benign_ratio": profile["benign_ratio"],
                        "benign_weights": profile["benign_weights"],
                        "activity_gap_seconds": profile["activity_gap_seconds"],
                    }
                    for profile_id, profile in home_catalog[
                        "traffic_profiles"
                    ].items()
                ],
                "benign_applications": home_activity_labels(),
                "attack_families": sorted(HOME_ATTACK_FAMILIES),
                "device_types": [
                    {
                        "id": device_type,
                        "display_name": definition["display_name"],
                        "activities": definition["activities"],
                    }
                    for device_type, definition in home_catalog[
                        "device_types"
                    ].items()
                ],
            },
            "limits": {
                "minimum_packet_limit": 40,
                "maximum_packet_limit": MAX_PACKETS_PER_RUN,
                "maximum_runs": MAX_RUNS_PER_JOB,
            },
        }

    def validate_configuration(self, value: object) -> dict:
        if not isinstance(value, dict):
            raise StudioRequestError(400, "Configuration must be a JSON object")
        allowed = {
            "mode",
            "topology_ids",
            "traffic_profile_ids",
            "device_counts",
            "template_set_id",
            "benign_applications",
            "attack_families",
            "seed",
            "runs",
            "packet_limit",
        }
        unknown = set(value) - allowed
        missing = (allowed - {"mode", "device_counts"}) - set(value)
        if unknown or missing:
            parts = []
            if missing:
                parts.append(f"missing fields: {sorted(missing)}")
            if unknown:
                parts.append(f"unknown fields: {sorted(unknown)}")
            raise StudioRequestError(400, "; ".join(parts))

        mode = value.get("mode", "standard")
        if not isinstance(mode, str) or mode not in {"standard", "home_wifi"}:
            raise StudioRequestError(400, "mode must be standard or home_wifi")
        topology_ids = self._string_selection(value["topology_ids"], "topology_ids")
        profile_ids = self._string_selection(
            value["traffic_profile_ids"], "traffic_profile_ids"
        )
        if mode == "home_wifi":
            home_catalog = load_home_wifi_catalog(self.config_root)
            topology_catalog = home_catalog["household_profiles"]
            profile_catalog = home_catalog["traffic_profiles"]
            if set(topology_ids) - set(topology_catalog):
                raise StudioRequestError(400, "Select only available household profiles")
            if set(profile_ids) - set(profile_catalog):
                raise StudioRequestError(400, "Select only available home traffic profiles")
            template_set_id = value["template_set_id"]
            if template_set_id != "home_synthetic_v1":
                raise StudioRequestError(400, "Select the available Home Wi-Fi template set")
            available_applications = set(home_activity_labels())
            attack_template_catalog = home_attack_templates(home_catalog)
            device_counts = value.get("device_counts")
            if device_counts is not None:
                if not isinstance(device_counts, dict):
                    raise StudioRequestError(400, "device_counts must be an object")
                unknown_devices = set(device_counts) - set(
                    home_catalog["device_types"]
                )
                if unknown_devices:
                    raise StudioRequestError(
                        400,
                        f"Unsupported household device types: {sorted(unknown_devices)}",
                    )
                normalized_device_counts = {}
                for device_type, count in device_counts.items():
                    count = self._integer(
                        count, f"device_counts.{device_type}"
                    )
                    if not 0 <= count <= 8:
                        raise StudioRequestError(
                            400,
                            f"device_counts.{device_type} must be between 0 and 8",
                        )
                    normalized_device_counts[device_type] = count
                device_counts = normalized_device_counts
        else:
            if "device_counts" in value:
                raise StudioRequestError(
                    400, "device_counts is only available in Home Wi-Fi mode"
                )
            device_counts = None
            groups, templates, _ = self._catalogs()
            topology_catalog = {item["id"]: item for item in groups["topologies"]}
            profile_catalog = {
                item["id"]: item for item in groups["traffic_profiles"]
            }
            if set(topology_ids) - set(topology_catalog):
                raise StudioRequestError(400, "Select only available topology groups")
            if set(profile_ids) - set(profile_catalog):
                raise StudioRequestError(400, "Select only available traffic profiles")
            template_set_id = value["template_set_id"]
            template_sets = templates["template_sets"]
            if not isinstance(template_set_id, str) or template_set_id not in template_sets:
                raise StudioRequestError(400, "Select an available benign template set")
            available_applications = set(template_sets[template_set_id]["benign"])
            attack_template_catalog = template_sets[template_set_id]["attacks"]
        template_set_id = value["template_set_id"]
        benign_applications = self._string_selection(
            value["benign_applications"], "benign_applications"
        )
        if set(benign_applications) - available_applications:
            raise StudioRequestError(
                400, "Selected benign applications are not in the chosen template set"
            )
        attack_families = self._string_selection(
            value["attack_families"], "attack_families"
        )
        if set(attack_families) - SUPPORTED_ATTACK_FAMILIES:
            raise StudioRequestError(400, "Select only supported synthetic attack families")

        seed = self._integer(value["seed"], "seed")
        runs = self._integer(value["runs"], "runs")
        packet_limit = self._integer(value["packet_limit"], "packet_limit")
        if seed < 0 or seed > 2**32 - 1:
            raise StudioRequestError(400, "seed must be between 0 and 4294967295")
        if runs < 1 or runs > MAX_RUNS_PER_JOB:
            raise StudioRequestError(
                400, f"runs must be between 1 and {MAX_RUNS_PER_JOB}"
            )
        if seed + runs - 1 > 2**32 - 1:
            raise StudioRequestError(400, "seed plus run count exceeds the supported range")
        if packet_limit < 40 or packet_limit > MAX_PACKETS_PER_RUN:
            raise StudioRequestError(
                400,
                f"packet_limit must be between 40 and {MAX_PACKETS_PER_RUN}",
            )
        if not attack_families:
            raise StudioRequestError(
                400, "Select at least one synthetic attack-pattern family"
            )
        if not benign_applications:
            raise StudioRequestError(400, "Select at least one benign application")
        combinations = len(topology_ids) * len(profile_ids)
        if combinations > runs:
            raise StudioRequestError(
                400,
                "Run count must cover every selected topology/profile combination",
            )
        required_application_packets = sum(
            2 if name in {"dns", "dns_resolution"} else 6
            for name in benign_applications
        )
        required_attack_packets = sum(
            int(attack_template_catalog[name]["scenario_packets"])
            for name in attack_families
        )
        for profile_id in profile_ids:
            profile = profile_catalog[profile_id]
            if set(benign_applications) - set(profile["benign_weights"]):
                raise StudioRequestError(
                    400,
                    f"Traffic profile {profile_id} does not support all selected "
                    "benign applications",
                )
            required_benign_packets = required_application_packets
            if mode == "home_wifi":
                device_coverage_packets = 0
                for topology_id in topology_ids:
                    resolved = resolve_home_topology(
                        home_catalog, topology_id, device_counts
                    )
                    coverage = home_device_coverage_activities(
                        resolved["home_wifi"],
                        benign_applications,
                        profile["benign_weights"],
                    )
                    device_coverage_packets = max(
                        device_coverage_packets,
                        sum(
                            2 if activity in {"dns", "dns_resolution"} else 6
                            for _, activity in coverage
                        ),
                    )
                required_benign_packets += device_coverage_packets
            benign_budget = round(packet_limit * float(profile["benign_ratio"]))
            attack_budget = packet_limit - benign_budget
            if benign_budget < required_benign_packets:
                raise StudioRequestError(
                    400,
                    f"Packet limit is too small to include the selected benign "
                    f"applications for profile {profile_id}",
                )
            if attack_budget < required_attack_packets:
                raise StudioRequestError(
                    400,
                    f"Packet limit is too small to include every selected attack "
                    f"pattern for profile {profile_id}",
                )
        if mode == "standard":
            service_for_application = {
                "dns": "dns",
                "http": "web",
                "ftp": "file",
                "tcp": "monitor",
                "monitor": "monitor",
            }
            for topology_id in topology_ids:
                topology = resolve_topology(topology_catalog[topology_id])
                reachable_services = {
                    service
                    for services in topology["client_services"].values()
                    for service in services
                }
                required_services = {
                    service_for_application[name] for name in benign_applications
                } | {"web"}
                missing_services = required_services - reachable_services
                if missing_services:
                    raise StudioRequestError(
                        400,
                        f"Topology {topology_id} cannot reach selected services: "
                        f"{sorted(missing_services)}",
                    )
        else:
            for household_profile_id in topology_ids:
                try:
                    topology = resolve_home_topology(
                        home_catalog,
                        household_profile_id,
                        device_counts,
                    )
                except ValueError as exc:
                    raise StudioRequestError(400, str(exc)) from exc
                supported = {
                    activity
                    for device in topology["home_wifi"]["devices"]
                    for activity in device["supported_activities"]
                }
                if set(benign_applications) - supported:
                    raise StudioRequestError(
                        400,
                        f"Household profile {household_profile_id} has no device "
                        "for every selected application",
                    )

        result = {
            "mode": mode,
            "topology_ids": topology_ids,
            "traffic_profile_ids": profile_ids,
            "template_set_id": template_set_id,
            "benign_applications": benign_applications,
            "attack_families": attack_families,
            "seed": seed,
            "runs": runs,
            "packet_limit": packet_limit,
        }
        if device_counts is not None:
            result["device_counts"] = device_counts
        return result

    @staticmethod
    def _string_selection(value: object, field: str) -> list[str]:
        if (
            not isinstance(value, list)
            or not value
            or any(not isinstance(item, str) or not item for item in value)
        ):
            raise StudioRequestError(400, f"{field} must be a non-empty list of strings")
        if len(set(value)) != len(value):
            raise StudioRequestError(400, f"{field} must not contain duplicates")
        return value

    @staticmethod
    def _integer(value: object, field: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise StudioRequestError(400, f"{field} must be an integer")
        return value

    def submit(self, value: object) -> dict:
        config = self.validate_configuration(value)
        with self._lock:
            if self._active_job_id is not None:
                active = self._jobs[self._active_job_id]
                if active["status"] in {"queued", "running"}:
                    raise StudioRequestError(
                        409, "A simulation job is already running"
                    )

            self.data_root.mkdir(parents=True, exist_ok=True)
            dataset_id = self._new_dataset_id()
            dataset_root = self.data_root / dataset_id
            dataset_root.mkdir(exist_ok=False)
            (dataset_root / "metadata").mkdir()
            created_at = _utc_now()
            job = {
                "job_id": dataset_id,
                "dataset_id": dataset_id,
                "dataset_path": str(dataset_root),
                "status": "queued",
                "phase": "queued",
                "progress": 0,
                "completed_runs": 0,
                "total_runs": config["runs"],
                "current_run": None,
                "error": None,
                "created_at": created_at,
                "updated_at": created_at,
                "configuration": config,
                "logs": [],
            }
            self._jobs[dataset_id] = job
            self._active_job_id = dataset_id
            self._append_log_locked(job, "Simulation job queued")
            _atomic_json(
                self._manifest_path(dataset_root),
                {
                    "schema_version": "1.0",
                    "application": "Intelligent-NIDS Simulation Studio",
                    "dataset_id": dataset_id,
                    "status": "queued",
                    "created_at": created_at,
                    "configuration": config,
                    "runs": [],
                },
            )
            worker = threading.Thread(
                target=self._run_job,
                args=(dataset_id, config),
                name=f"studio-{dataset_id}",
                daemon=True,
            )
            try:
                self._worker = worker
                worker.start()
            except Exception as exc:
                self._worker = None
                self._active_job_id = None
                job.update(
                    {
                        "status": "failed",
                        "phase": "failed",
                        "error": str(exc),
                    }
                )
                self._append_log_locked(job, f"Could not start worker: {exc}", "error")
                manifest_path = self._manifest_path(dataset_root)
                manifest = _read_json(manifest_path)
                manifest.update(
                    {
                        "status": "failed",
                        "finished_at": _utc_now(),
                        "error": str(exc),
                    }
                )
                _atomic_json(manifest_path, manifest)
                raise
            return _copy_job(job)

    @staticmethod
    def _new_dataset_id() -> str:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        return f"studio-{stamp}-{secrets.token_hex(4)}"

    @staticmethod
    def _manifest_path(dataset_root: Path) -> Path:
        return dataset_root / "metadata" / "studio_dataset_manifest.json"

    def _append_log_locked(self, job: dict, message: str, level: str = "info") -> None:
        job["logs"].append(
            {"timestamp": _utc_now(), "level": level, "message": message}
        )
        del job["logs"][:-JOB_LOG_LIMIT]
        job["updated_at"] = _utc_now()

    def _log(self, job_id: str, message: str, level: str = "info") -> None:
        with self._lock:
            job = self._jobs[job_id]
            self._append_log_locked(job, message, level)

    def _update_job(self, job_id: str, **updates: Any) -> None:
        with self._lock:
            job = self._jobs[job_id]
            job.update(updates)
            job["updated_at"] = _utc_now()

    def _run_job(self, job_id: str, config: dict) -> None:
        try:
            self._execute_job(job_id, config)
        except Exception as exc:
            LOGGER.exception("Simulation job %s failed", job_id)
            self._update_job(
                job_id,
                status="failed",
                phase="failed",
                error=str(exc),
                current_run=None,
            )
            self._log(job_id, f"Generation failed: {exc}", "error")
            dataset_root = self.data_root / job_id
            try:
                manifest = _read_json(self._manifest_path(dataset_root))
                manifest.update(
                    {
                        "status": "failed",
                        "finished_at": _utc_now(),
                        "error": str(exc),
                    }
                )
                _atomic_json(self._manifest_path(dataset_root), manifest)
            except Exception:
                LOGGER.exception("Could not persist failed dataset status for %s", job_id)
        finally:
            with self._lock:
                if self._active_job_id == job_id:
                    self._active_job_id = None
                if self._worker is threading.current_thread():
                    self._worker = None

    def _execute_job(self, job_id: str, config: dict) -> None:
        dataset_root = self.data_root / job_id
        manifest_path = self._manifest_path(dataset_root)
        manifest = _read_json(manifest_path)
        manifest["status"] = "running"
        manifest["started_at"] = _utc_now()
        _atomic_json(manifest_path, manifest)
        self._update_job(job_id, status="running", phase="preparing")

        simulation_config = load_yaml(self.config_root / "simulation.yaml")
        if config["mode"] == "home_wifi":
            home_catalog = load_home_wifi_catalog(self.config_root)
            topology_catalog = home_catalog["household_profiles"]
            profile_catalog = home_catalog["traffic_profiles"]
            template_catalog = {
                "benign": {
                    name: home_benign_templates()[name]
                    for name in config["benign_applications"]
                },
                "attacks": {
                    name: home_attack_templates(home_catalog)[name]
                    for name in config["attack_families"]
                },
            }
            source_config_paths = {
                "home_wifi.yaml": self.config_root / "home_wifi.yaml",
                "simulation.yaml": self.config_root / "simulation.yaml",
            }
            resolved_topologies = {
                topology_id: resolve_home_topology(
                    home_catalog,
                    topology_id,
                    config.get("device_counts"),
                )
                for topology_id in config["topology_ids"]
            }
        else:
            groups, templates, _ = self._catalogs()
            topology_catalog = {item["id"]: item for item in groups["topologies"]}
            profile_catalog = {
                item["id"]: item for item in groups["traffic_profiles"]
            }
            selected_template_set = templates["template_sets"][
                config["template_set_id"]
            ]
            template_catalog = {
                "benign": {
                    name: selected_template_set["benign"][name]
                    for name in config["benign_applications"]
                },
                "attacks": {
                    name: selected_template_set["attacks"][name]
                    for name in config["attack_families"]
                },
            }
            source_config_paths = {
                "topology_profile_groups.yaml": self.config_root
                / "topology_profile_groups.yaml",
                "scenario_templates.yaml": self.config_root
                / "scenario_templates.yaml",
                "simulation.yaml": self.config_root / "simulation.yaml",
            }
            resolved_topologies = {
                topology_id: resolve_topology(topology_catalog[topology_id])
                for topology_id in config["topology_ids"]
            }
        source_config_files = {
            name: {"path": str(path), "sha256": _sha256_file(path)}
            for name, path in source_config_paths.items()
        }
        resolved_configuration = {
            "simulation": {
                "flow_timeout_seconds": float(
                    simulation_config["flow_timeout_seconds"]
                ),
                "temporal_window_seconds": float(
                    simulation_config.get("temporal_window_seconds", 1.0)
                ),
                "transmit_packets": False,
            },
            "topologies": {
                topology_id: resolved_topologies[topology_id]
                for topology_id in config["topology_ids"]
            },
            "traffic_profiles": {
                profile_id: profile_catalog[profile_id]
                for profile_id in config["traffic_profile_ids"]
            },
            "template_set_id": config["template_set_id"],
            "templates": template_catalog,
        }
        manifest["source_config_files"] = source_config_files
        manifest["resolved_configuration"] = resolved_configuration
        manifest["configuration_sha256"] = _sha256_bytes(
            _canonical_json(
                {
                    "request": config,
                    "resolved": resolved_configuration,
                    "source_config_sha256": {
                        name: item["sha256"]
                        for name, item in source_config_files.items()
                    },
                }
            ).encode("utf-8")
        )
        _atomic_json(manifest_path, manifest)
        combinations = [
            (topology_id, profile_id)
            for topology_id in config["topology_ids"]
            for profile_id in config["traffic_profile_ids"]
        ]
        completed_runs = []
        packet_family_counts: Counter[str] = Counter()
        packet_label_counts: Counter[str] = Counter()
        total_packets = 0

        for run_index in range(config["runs"]):
            if self._shutdown_requested.is_set():
                raise RuntimeError(
                    "Studio shutdown requested; partial artifacts were preserved"
                )
            topology_id, profile_id = combinations[run_index % len(combinations)]
            topology = topology_catalog[topology_id]
            profile = profile_catalog[profile_id]
            run_seed = config["seed"] + run_index
            run_id = f"{job_id}-run-{run_index + 1:03d}"
            self._update_job(
                job_id,
                phase="simulating",
                current_run=run_id,
                progress=int(run_index * 90 / config["runs"]),
            )
            self._log(
                job_id,
                f"Generating run {run_index + 1}/{config['runs']} "
                f"({topology_id}, {profile_id}, seed {run_seed})",
            )

            profile_config = {
                key: value
                for key, value in profile.items()
                if key not in {"id", "template_set"}
            }
            profile_config["benign_weights"] = {
                name: profile["benign_weights"][name]
                for name in config["benign_applications"]
            }
            profile_config["attack_weights"] = (
                {
                    name: profile["attack_weights"][name]
                    for name in config["attack_families"]
                }
                if config["mode"] == "standard"
                else {name: 1.0 for name in config["attack_families"]}
            )
            context = {
                "require_family_coverage": False,
                "require_benign_application_coverage": True,
                "require_attack_family_coverage": True,
                "require_device_coverage": config["mode"] == "home_wifi",
                "run_id": run_id,
                "studio_dataset_id": job_id,
                "topology_id": topology_id,
                "traffic_profile_id": profile_id,
                "template_set_id": config["template_set_id"],
            }
            topology_config = (
                resolved_topologies[topology_id]
                if config["mode"] == "home_wifi"
                else resolve_topology(topology)
            )
            if config["mode"] == "home_wifi":
                topology_config["home_wifi"]["activity_gap_seconds"] = profile[
                    "activity_gap_seconds"
                ]
            engine = PortableSimulationEngine(
                data_root=dataset_root,
                packet_limit=config["packet_limit"],
                flow_timeout_seconds=float(
                    simulation_config["flow_timeout_seconds"]
                ),
                benign_ratio=float(profile["benign_ratio"]),
                benign_activity_weights=profile_config["benign_weights"],
                attack_families=config["attack_families"],
                topology_config=topology_config,
                traffic_profile=profile_config,
                template_catalog=template_catalog,
                experiment_context=context,
            )
            metadata = engine.simulate_run(run_index, run_seed)
            if self._shutdown_requested.is_set():
                raise RuntimeError(
                    "Studio shutdown requested; partial artifacts were preserved"
                )
            capture_report = validate_capture_contract(
                dataset_root / "raw" / f"{run_id}.pcap",
                dataset_root / "ground_truth" / f"{run_id}_packets.jsonl",
                dataset_root / "ground_truth" / f"{run_id}_events.jsonl",
                dataset_root / "raw" / f"{run_id}_metadata.json",
            )
            ground_truth_validation = _validate_studio_ground_truth(
                dataset_root / "ground_truth" / f"{run_id}_packets.jsonl",
                dataset_root / "ground_truth" / f"{run_id}_events.jsonl",
                config,
            )
            home_validation = (
                _validate_home_wifi_artifacts(
                    dataset_root,
                    run_id,
                    metadata,
                )
                if config["mode"] == "home_wifi"
                else None
            )
            frames = extract_all_representations(
                run_id,
                dataset_root,
                float(simulation_config.get("temporal_window_seconds", 1.0)),
            )
            if int(metadata["packet_count"]) != config["packet_limit"]:
                raise ValueError(f"{run_id} generated an unexpected packet count")
            if (
                int(metadata.get("packet_limit", -1)) != config["packet_limit"]
                or int(metadata.get("random_seed", -1)) != run_seed
                or metadata.get("studio_dataset_id") != job_id
                or metadata.get("topology_id") != topology_id
                or metadata.get("traffic_profile_id") != profile_id
                or metadata.get("template_set_id") != config["template_set_id"]
                or float(metadata.get("benign_packet_ratio_target", -1))
                != float(profile["benign_ratio"])
                or set(metadata.get("attack_families", []))
                != set(config["attack_families"])
            ):
                raise ValueError(f"{run_id} metadata does not match the requested configuration")
            if (
                metadata.get("benign_activity_weights")
                != profile_config["benign_weights"]
                or metadata.get("attack_family_weights")
                != profile_config["attack_weights"]
            ):
                raise ValueError(f"{run_id} traffic weights do not match the selected profile")
            if capture_report["packet_count"] != config["packet_limit"]:
                raise ValueError(f"{run_id} PCAP packet count did not validate")

            run_packet_labels: Counter[str] = Counter()
            run_attack_families: Counter[str] = Counter()
            packet_truth_path = (
                dataset_root / "ground_truth" / f"{run_id}_packets.jsonl"
            )
            for line in packet_truth_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                link = json.loads(line)
                run_packet_labels[link["label"]] += 1
                run_attack_families[link["attack_family"]] += 1
            if sum(run_packet_labels.values()) != config["packet_limit"]:
                raise ValueError(f"{run_id} packet labels do not reconcile")
            if not set(run_packet_labels) <= {"benign", "malicious"}:
                raise ValueError(f"{run_id} contains an unsupported packet label")
            if int(frames["flow"]["packet_count"].sum()) != config["packet_limit"]:
                raise ValueError(f"{run_id} flow packet counts do not reconcile")
            packet_classes = (
                {"benign"} if run_packet_labels["benign"] > 0 else set()
            )
            packet_classes.update(
                family
                for family, count in run_attack_families.items()
                if family != "benign" and count > 0
            )
            flow_classes = (
                {"benign"}
                if (frames["flow"]["label"] == "benign").any()
                else set()
            )
            for families in frames["flow"].loc[
                frames["flow"]["label"] == "malicious",
                "attack_families_json",
            ]:
                flow_classes.update(json.loads(families))
            if packet_classes != flow_classes:
                raise ValueError(f"{run_id} packet and flow class coverage differs")

            row_counts = {name: len(frames[name]) for name in REPRESENTATION_NAMES}
            run_result = {
                "run_id": run_id,
                "seed": run_seed,
                "topology_id": topology_id,
                "traffic_profile_id": profile_id,
                "template_set_id": config["template_set_id"],
                "simulator_config_sha256": metadata["simulator_config_sha256"],
                "packet_count": config["packet_limit"],
                "event_count": int(metadata["event_count"]),
                "ground_truth_validation": ground_truth_validation,
                "home_wifi_validation": home_validation,
                "flow_count": row_counts["flow"],
                "class_counts": dict(sorted(run_packet_labels.items())),
                "attack_family_packet_counts": dict(
                    sorted(run_attack_families.items())
                ),
                "representation_rows": row_counts,
                "pcap_path": f"raw/{run_id}.pcap",
            }
            completed_runs.append(run_result)
            packet_label_counts.update(run_packet_labels)
            packet_family_counts.update(run_attack_families)
            total_packets += config["packet_limit"]
            self._update_job(
                job_id,
                completed_runs=len(completed_runs),
                current_run=None,
                progress=int(len(completed_runs) * 90 / config["runs"]),
                phase="validating",
            )
            self._log(
                job_id,
                f"Validated {run_id}: {config['packet_limit']} packets, "
                f"{row_counts['flow']} flows",
            )
            manifest.update(
                {
                    "status": "running",
                    "completed_runs": len(completed_runs),
                    "runs": completed_runs,
                    "total_packets": total_packets,
                }
            )
            _atomic_json(manifest_path, manifest)

        if len(completed_runs) != config["runs"]:
            raise ValueError("Completed run count does not match the request")
        representation_validation = validate_representation_artifacts(dataset_root)
        flow_frame = validate_feature_artifacts(dataset_root)
        expected_run_ids = {item["run_id"] for item in completed_runs}
        if set(representation_validation["validated_runs"]) != expected_run_ids:
            raise ValueError(
                "Representation manifests do not cover exactly the requested runs"
            )
        if representation_validation["run_count"] != config["runs"]:
            raise ValueError("Representation manifests do not cover every run")
        flow_rows_by_run = (
            flow_frame.groupby("simulation_run_id", sort=False)
            .size()
            .astype(int)
            .to_dict()
        )
        if set(flow_rows_by_run) != expected_run_ids:
            raise ValueError("Flow feature artifacts do not cover exactly the requested runs")
        for run in completed_runs:
            actual_rows = {
                **representation_validation["validated_rows"][run["run_id"]],
                "flow": flow_rows_by_run[run["run_id"]],
            }
            if actual_rows != run["representation_rows"]:
                raise ValueError(
                    f"Final representation row counts changed for {run['run_id']}"
                )
        if int(flow_frame["packet_count"].sum()) != total_packets:
            raise ValueError("Dataset flow packet counts do not reconcile")

        files = _fingerprint_files(dataset_root, exclude={manifest_path})
        manifest.update(
            {
                "status": "completed",
                "finished_at": _utc_now(),
                "configuration_sha256": manifest["configuration_sha256"],
                "configuration": config,
                "runs": completed_runs,
                "completed_runs": len(completed_runs),
                "total_packets": total_packets,
                "class_counts": dict(sorted(packet_label_counts.items())),
                "attack_family_packet_counts": dict(
                    sorted(packet_family_counts.items())
                ),
                "validation": {
                    "capture_contract": "passed",
                    "packet_and_flow_counts_reconciled": True,
                    "home_wifi_telemetry": (
                        "passed" if config["mode"] == "home_wifi" else "not_applicable"
                    ),
                    "representations": representation_validation,
                    "flow_artifacts": {
                        "run_count": int(flow_frame["simulation_run_id"].nunique()),
                        "packet_count": int(flow_frame["packet_count"].sum()),
                    },
                },
                "files": files,
                "models_trained": False,
                "attack_pattern_scope": "synthetic patterns only; not real-world attacks",
                "transmission": "none; packets are written to local PCAP files only",
            }
        )
        _atomic_json(manifest_path, manifest)
        self._update_job(
            job_id,
            status="completed",
            phase="completed",
            progress=100,
            completed_runs=len(completed_runs),
            total_packets=total_packets,
        )
        self._log(
            job_id,
            f"Dataset complete: {len(completed_runs)} runs, {total_packets} packets",
        )

    def job(self, job_id: str) -> dict:
        with self._lock:
            value = self._jobs.get(job_id)
            if value is not None:
                return _copy_job(value)
        if self._valid_dataset_id(job_id):
            dataset = self._read_dataset(job_id)
            if dataset is not None:
                return {
                    "job_id": job_id,
                    "dataset_id": job_id,
                    "status": dataset["manifest"]["status"],
                    "error": dataset["manifest"].get("error"),
                    "progress": 100
                    if dataset["manifest"]["status"] == "completed"
                    else 0,
                    "completed_runs": dataset["manifest"].get(
                        "completed_runs", 0
                    ),
                    "total_runs": dataset["manifest"]
                    .get("configuration", {})
                    .get("runs", 0),
                    "logs": [],
                }
        raise StudioRequestError(404, "Simulation job was not found")

    def _read_dataset(self, dataset_id: str) -> dict | None:
        if not self._valid_dataset_id(dataset_id):
            return None
        dataset_root = self.data_root / dataset_id
        if not dataset_root.is_dir() or dataset_root.is_symlink():
            return None
        manifest_path = self._manifest_path(dataset_root)
        if manifest_path.is_symlink():
            return {
                "root": dataset_root,
                "manifest": None,
                "manifest_error": "Dataset manifest must not be a symbolic link",
            }
        if not manifest_path.is_file():
            return {
                "root": dataset_root,
                "manifest": None,
                "manifest_error": "Dataset manifest is missing",
            }
        try:
            manifest = _read_json(manifest_path)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return {
                "root": dataset_root,
                "manifest": None,
                "manifest_error": f"Dataset manifest cannot be read: {exc}",
            }
        if not isinstance(manifest, dict):
            return {
                "root": dataset_root,
                "manifest": None,
                "manifest_error": "Dataset manifest must contain a JSON object",
            }
        return {
            "root": dataset_root,
            "manifest": manifest,
        }

    def _validate_dataset_files(self, data: dict, force: bool = False) -> dict:
        root = data["root"].resolve()
        manifest_path = self._manifest_path(data["root"])
        manifest = data["manifest"]
        entries = manifest.get("files")
        errors: list[str] = []
        if not isinstance(entries, list) or not entries:
            return {
                "status": "invalid",
                "errors": ["Completed dataset has no artifact file manifest"],
                "verified_file_count": 0,
            }

        expected: dict[str, dict] = {}
        for entry in entries:
            if not isinstance(entry, dict):
                errors.append("Artifact file manifest contains an invalid entry")
                continue
            relative_value = entry.get("path")
            if not isinstance(relative_value, str):
                errors.append("Artifact file manifest contains a missing path")
                continue
            relative = PurePosixPath(relative_value)
            if (
                relative.is_absolute()
                or not relative.parts
                or any(part in {"", ".", ".."} for part in relative.parts)
                or any(":" in part for part in relative.parts)
                or "\x00" in relative_value
                or "\\" in relative_value
            ):
                errors.append(f"Artifact manifest contains an unsafe path: {relative_value}")
                continue
            normalized = relative.as_posix()
            if normalized in expected:
                errors.append(f"Artifact manifest contains duplicate path: {normalized}")
                continue
            size = entry.get("size_bytes")
            digest = entry.get("sha256")
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                errors.append(f"Artifact manifest has an invalid size: {normalized}")
                continue
            if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                errors.append(f"Artifact manifest has an invalid SHA-256: {normalized}")
                continue
            expected[normalized] = entry

        actual_paths = []
        for path in root.rglob("*"):
            if path.resolve() == manifest_path.resolve():
                continue
            if path.is_file() or path.is_symlink():
                actual_paths.append(path)
        actual_names = {
            path.relative_to(root).as_posix()
            for path in actual_paths
        }
        expected_names = set(expected)
        for missing in sorted(expected_names - actual_names):
            errors.append(f"Manifested artifact is missing: {missing}")
        for extra in sorted(actual_names - expected_names):
            errors.append(f"Unmanifested artifact is present: {extra}")

        try:
            manifest_stat = manifest_path.stat()
            signature_items = [
                (
                    path.relative_to(root).as_posix(),
                    path.stat().st_size,
                    path.stat().st_mtime_ns,
                    path.is_symlink(),
                )
                for path in actual_paths
            ]
            signature = (
                manifest_stat.st_size,
                manifest_stat.st_mtime_ns,
                tuple(sorted(signature_items)),
            )
        except OSError as exc:
            return {
                "status": "invalid",
                "errors": errors + [f"Could not inspect dataset artifacts: {exc}"],
                "verified_file_count": 0,
            }

        cached = self._integrity_cache.get(data["root"].name)
        if not force and cached is not None and cached[0] == signature:
            return dict(cached[1])

        for normalized, entry in expected.items():
            candidate = root.joinpath(*PurePosixPath(normalized).parts)
            if candidate.is_symlink():
                errors.append(f"Artifact is a symbolic link: {normalized}")
                continue
            try:
                resolved = candidate.resolve(strict=True)
                resolved.relative_to(root)
            except (OSError, ValueError):
                errors.append(f"Artifact escapes the dataset directory: {normalized}")
                continue
            if not resolved.is_file():
                errors.append(f"Manifested artifact is not a regular file: {normalized}")
                continue
            if resolved.stat().st_size != entry["size_bytes"]:
                errors.append(f"Artifact size does not match manifest: {normalized}")
                continue
            if _sha256_file(resolved) != entry["sha256"]:
                errors.append(f"Artifact SHA-256 does not match manifest: {normalized}")

        result = {
            "status": "verified" if not errors else "invalid",
            "errors": errors,
            "verified_file_count": len(expected) if not errors else 0,
        }
        self._integrity_cache[data["root"].name] = (signature, result)
        return dict(result)

    def datasets(self) -> list[dict]:
        self.data_root.mkdir(parents=True, exist_ok=True)
        results = []
        for path in self.data_root.iterdir():
            if not self._valid_dataset_id(path.name):
                continue
            data = self._read_dataset(path.name)
            if data is None:
                if path.is_symlink() or not path.is_dir():
                    results.append(
                        {
                            "dataset_id": path.name,
                            "status": "invalid",
                            "runs": 0,
                            "total_packets": 0,
                            "downloadable": False,
                            "integrity_status": "invalid",
                            "integrity_errors": [
                                "Dataset entry is not a regular directory"
                            ],
                        }
                    )
                continue
            if data["manifest"] is None:
                results.append(
                    {
                        "dataset_id": path.name,
                        "status": "invalid",
                        "runs": 0,
                        "total_packets": 0,
                        "path": str(path),
                        "downloadable": False,
                        "integrity_status": "invalid",
                        "integrity_errors": [data["manifest_error"]],
                    }
                )
                continue
            manifest = data["manifest"]
            status = manifest.get("status", "invalid")
            integrity = (
                self._validate_dataset_files(data)
                if status == "completed"
                else {"status": "not_checked", "errors": [], "verified_file_count": 0}
            )
            if status == "completed" and integrity["status"] != "verified":
                status = "corrupt"
            results.append(
                {
                    "dataset_id": path.name,
                    "status": status,
                    "created_at": manifest.get("created_at"),
                    "finished_at": manifest.get("finished_at"),
                    "runs": manifest.get("completed_runs", len(manifest.get("runs", []))),
                    "total_packets": manifest.get("total_packets", 0),
                    "error": manifest.get("error"),
                    "class_counts": manifest.get("class_counts", {}),
                    "attack_family_packet_counts": manifest.get(
                        "attack_family_packet_counts", {}
                    ),
                    "path": str(path),
                    "downloadable": status == "completed",
                    "integrity_status": integrity["status"],
                    "integrity_errors": integrity["errors"],
                }
            )
        return sorted(
            results, key=lambda item: item.get("created_at") or "", reverse=True
        )

    def dataset_details(self, dataset_id: str) -> dict:
        data = self._read_dataset(dataset_id)
        if data is None:
            raise StudioRequestError(404, "Dataset was not found")
        if data["manifest"] is None:
            raise StudioRequestError(422, data["manifest_error"])
        manifest = data["manifest"]
        if manifest.get("status") == "completed":
            integrity = self._validate_dataset_files(data, force=True)
            files = manifest.get("files", [])
        else:
            integrity = {
                "status": "not_checked",
                "errors": ["Only completed datasets have final artifact hashes"],
                "verified_file_count": 0,
            }
            files = _fingerprint_files(
                data["root"], exclude={self._manifest_path(data["root"])}
            )
        return {"manifest": manifest, "files": files, "integrity": integrity}

    def dashboard(self) -> dict:
        datasets = self.datasets()
        completed = [item for item in datasets if item["status"] == "completed"]
        with self._lock:
            jobs = [_copy_job(item) for item in self._jobs.values()]
        completed_runs = sum(item["runs"] for item in completed)
        generated_packets = sum(item["total_packets"] for item in completed)
        recent_runs = []
        for dataset in completed:
            details = self._read_dataset(dataset["dataset_id"])
            if details is None:
                continue
            manifest = details["manifest"]
            for run in manifest.get("runs", []):
                recent_runs.append(
                    {
                        **run,
                        "dataset_id": dataset["dataset_id"],
                        "status": "completed",
                        "created_at": manifest.get("finished_at")
                        or manifest.get("created_at"),
                    }
                )
        recent_runs.sort(key=lambda item: item.get("created_at") or "", reverse=True)
        active_job = next(
            (
                item
                for item in jobs
                if item["status"] in {"queued", "running"}
            ),
            None,
        )
        return {
            "totals": {
                "simulations": completed_runs,
                "generated_packets": generated_packets,
                "datasets": len(completed),
            },
            "recent_runs": recent_runs[:10],
            "datasets": datasets[:10],
            "active_job": active_job,
        }

    def download_path(self, dataset_id: str, relative_path: str) -> Path:
        data = self._read_dataset(dataset_id)
        if data is None:
            raise StudioRequestError(404, "Dataset was not found")
        if data["manifest"] is None:
            raise StudioRequestError(422, data["manifest_error"])
        if data["manifest"].get("status") != "completed":
            raise StudioRequestError(409, "Only completed datasets can be downloaded")
        if not relative_path:
            raise StudioRequestError(400, "Invalid dataset file path")
        relative = PurePosixPath(relative_path)
        if (
            relative.is_absolute()
            or any(part in {"", ".", ".."} for part in relative.parts)
            or any(":" in part for part in relative.parts)
            or "\x00" in relative_path
            or "\\" in relative_path
        ):
            raise StudioRequestError(400, "Invalid dataset file path")
        integrity = self._validate_dataset_files(data, force=True)
        if integrity["status"] != "verified":
            raise StudioRequestError(
                409,
                "Dataset integrity verification failed: "
                + "; ".join(integrity["errors"][:3]),
            )
        if relative_path not in {entry["path"] for entry in data["manifest"]["files"]}:
            raise StudioRequestError(404, "Dataset file is not in the artifact manifest")
        dataset_root = data["root"].resolve()
        candidate = dataset_root.joinpath(*relative.parts).resolve()
        try:
            candidate.relative_to(dataset_root)
        except ValueError as exc:
            raise StudioRequestError(400, "Invalid dataset file path") from exc
        if not candidate.is_file():
            raise StudioRequestError(404, "Dataset file was not found")
        return candidate

    def export_archive(self, dataset_id: str):
        data = self._read_dataset(dataset_id)
        if data is None:
            raise StudioRequestError(404, "Dataset was not found")
        if data["manifest"] is None:
            raise StudioRequestError(422, data["manifest_error"])
        if data["manifest"].get("status") != "completed":
            raise StudioRequestError(409, "Only completed datasets can be exported")
        integrity = self._validate_dataset_files(data, force=True)
        if integrity["status"] != "verified":
            raise StudioRequestError(
                409,
                "Dataset integrity verification failed: "
                + "; ".join(integrity["errors"][:3]),
            )
        spool = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024, mode="w+b")
        try:
            with zipfile.ZipFile(
                spool, mode="w", compression=zipfile.ZIP_DEFLATED
            ) as archive:
                for path in sorted(data["root"].rglob("*")):
                    if path.is_file():
                        archive.write(
                            path,
                            arcname=f"{dataset_id}/{path.relative_to(data['root']).as_posix()}",
                        )
            spool.seek(0)
            with zipfile.ZipFile(spool, mode="r") as archive:
                if archive.testzip() is not None:
                    raise ValueError("Generated dataset ZIP failed CRC validation")
                expected_names = {
                    f"{dataset_id}/{entry['path']}"
                    for entry in data["manifest"]["files"]
                }
                expected_names.add(
                    f"{dataset_id}/metadata/studio_dataset_manifest.json"
                )
                if set(archive.namelist()) != expected_names:
                    raise ValueError("Generated dataset ZIP has unexpected contents")
                for entry in data["manifest"]["files"]:
                    archive_digest = hashlib.sha256()
                    archive_size = 0
                    with archive.open(f"{dataset_id}/{entry['path']}") as handle:
                        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                            archive_digest.update(chunk)
                            archive_size += len(chunk)
                    if (
                        archive_size != entry["size_bytes"]
                        or archive_digest.hexdigest() != entry["sha256"]
                    ):
                        raise ValueError(
                            f"Exported ZIP artifact failed manifest verification: "
                            f"{entry['path']}"
                        )
            spool.seek(0, os.SEEK_END)
            size = spool.tell()
            spool.seek(0)
            return spool, size
        except Exception:
            spool.close()
            raise

    @staticmethod
    def _valid_dataset_id(value: str) -> bool:
        return bool(DATASET_ID_PATTERN.fullmatch(value))


class StudioHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        manager: StudioJobManager,
        auth_credentials: tuple[str, str] | None = None,
        allowed_hosts: tuple[str, ...] = (),
    ):
        self.manager = manager
        self.static_root = Path(__file__).resolve().parent / "web"
        self.auth_credentials = auth_credentials
        self.allowed_hosts = frozenset(
            host.strip().lower().rstrip(".")
            for host in allowed_hosts
            if host.strip()
        )
        self.local_only = _is_loopback_address(address[0])
        super().__init__(address, StudioRequestHandler)


class StudioRequestHandler(BaseHTTPRequestHandler):
    server: StudioHTTPServer
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/healthz":
            self._send_json(200, {"status": "ready"})
            return
        if not self._authorized():
            self._send_unauthorized()
            return
        if not self._valid_host():
            self._send_json(403, {"error": "Host is not allowed"})
            return
        try:
            if parsed.path == "/":
                self._send_static("index.html")
            elif parsed.path == "/static/favicon.svg":
                self._send_static("favicon.svg")
            elif parsed.path == "/static/app.css":
                self._send_static("app.css")
            elif parsed.path == "/static/app.js":
                self._send_static("app.js")
            elif parsed.path == "/api/health":
                self._send_json(
                    200,
                    {"status": "ready", "local_only": self.server.local_only},
                )
            elif parsed.path == "/api/options":
                self._send_json(200, self.server.manager.options())
            elif parsed.path == "/api/dashboard":
                self._send_json(200, self.server.manager.dashboard())
            elif parsed.path == "/api/datasets":
                self._send_json(200, {"datasets": self.server.manager.datasets()})
            elif parsed.path == "/api/soc/showcase":
                showcase_path = PROJECT_ROOT / "data_release" / "scenario_all_threats.csv"
                artifact_dir = PROJECT_ROOT / "artifacts" / "generalizable"
                frame = pd.read_csv(showcase_path)
                rf = joblib.load(artifact_dir / "generalizable_random_forest.joblib")
                features = rf["features"]
                X = frame[features].astype(float).fillna(0.0)
                probabilities = rf["model"].predict_proba(X)
                classes = list(rf["model"].classes_.astype(str))
                predicted_classes = rf["model"].predict(X)

                labels = {
                    "benign": "normal",
                    "normal": "normal",
                    "dos_burst": "dos burst",
                    "connection_spike": "connection spike",
                    "iot_botnet_c2": "iot botnet c2",
                    "failed_auth": "failed auth",
                    "port_scan": "port scan",
                    "abnormal_packet_size": "abnormal packet size",
                    "udp_anomaly": "udp anomaly",
                    "exfiltration": "exfiltration",
                    "slow_loris": "slow loris",
                }
                risk_ranges = {
                    "dos_burst": (90, 98),
                    "connection_spike": (72, 84),
                    "iot_botnet_c2": (70, 82),
                    "failed_auth": (68, 80),
                    "port_scan": (85, 95),
                    "abnormal_packet_size": (75, 88),
                    "udp_anomaly": (62, 78),
                    "exfiltration": (80, 92),
                    "slow_loris": (65, 78),
                    "benign": (0, 20),
                }
                counts = {label: 0 for label in ("normal", "dos burst", "connection spike", "iot botnet c2", "failed auth", "port scan", "abnormal packet size", "udp anomaly")}
                risks = []
                for index, predicted in enumerate(predicted_classes):
                    predicted_name = str(predicted)
                    ui_label = labels.get(predicted_name, "normal")
                    if ui_label in counts:
                        counts[ui_label] += 1
                    lower, upper = risk_ranges.get(predicted_name, (62, 78))
                    attack_probability = float(probabilities[index, classes.index(predicted_name)] if predicted_name in classes else 0.0)
                    risk = int(round(lower + (upper - lower) * attack_probability)) if predicted_name not in {"benign", "normal"} else int(round(attack_probability * upper))
                    risks.append(max(0, min(100, risk)))

                chart = {
                    "normal": counts["normal"],
                    "dos burst": counts["dos burst"],
                    "connection spike": counts["connection spike"],
                    "iot botnet c2": counts["iot botnet c2"],
                    "failed auth": counts["failed auth"],
                    "port scan": counts["port scan"],
                    "abnormal packet size": counts["abnormal packet size"],
                    "udp anomaly": counts["udp anomaly"],
                }
                self._send_json(200, {
                    "dataset": "scenario_all_threats.csv",
                    "rows": len(frame),
                    "chart": chart,
                    "bars": [{"label": label, "count": count} for label, count in chart.items()],
                    "average_risk": round(sum(risks) / len(risks), 2) if risks else 0.0,
                })
            elif parsed.path == "/api/adaptive/scenarios":
                self._send_json(200, list_scenarios())
            elif parsed.path.startswith("/api/adaptive/evaluate/"):
                scenario = parsed.path.removeprefix("/api/adaptive/evaluate/")
                sample_count = int(parse_qs(parsed.query).get("count", ["5"])[0])
                if not 1 <= sample_count <= 20:
                    raise StudioRequestError(400, "count must be from 1 to 20")
                self._send_json(200, evaluate_scenario(scenario, sample_count))
            elif parsed.path.startswith("/api/jobs/"):
                job_id = parsed.path.removeprefix("/api/jobs/")
                self._send_json(200, self.server.manager.job(job_id))
            elif parsed.path.startswith("/api/datasets/"):
                self._get_dataset(parsed.path, parsed.query)
            else:
                self._send_json(404, {"error": "Route not found"})
        except StudioRequestError as exc:
            self._send_json(exc.status, {"error": str(exc)})
        except Exception:
            LOGGER.exception("Studio API GET failed for %s", parsed.path)
            self._send_json(500, {"error": "The local request could not be completed"})

    def do_POST(self) -> None:
        if not self._authorized():
            self._send_unauthorized()
            return
        if not self._valid_host():
            self._send_json(403, {"error": "Host is not allowed"})
            return
        origin = self.headers.get("Origin")
        if origin:
            parsed_origin = urlparse(origin)
            if parsed_origin.netloc != self.headers.get("Host"):
                self._send_json(403, {"error": "Cross-origin requests are not allowed"})
                return
        parsed_post = urlparse(self.path)
        if parsed_post.path not in {"/api/jobs", "/api/soc/generate-scenario"}:
            self._send_json(404, {"error": "Route not found"})
            return
        try:
            if self.headers.get_content_type() != "application/json":
                raise StudioRequestError(415, "Content-Type must be application/json")
            length_value = self.headers.get("Content-Length")
            if length_value is None:
                raise StudioRequestError(411, "Content-Length is required")
            try:
                length = int(length_value)
            except ValueError as exc:
                raise StudioRequestError(400, "Invalid Content-Length") from exc
            if length < 1 or length > MAX_REQUEST_BYTES:
                raise StudioRequestError(413, "Request body size is invalid")
            try:
                payload = json.loads(self.rfile.read(length))
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise StudioRequestError(400, "Request body must contain valid JSON") from exc
            if parsed_post.path == "/api/soc/generate-scenario":
                scenario_name = str(payload.get("scenario_name") or f"custom_soc_{int(datetime.now(timezone.utc).timestamp())}")
                total_rows = int(payload.get("total_rows", 15000))
                attack_ratio = float(payload.get("attack_ratio", 0.30))
                seed = int(payload.get("seed") or int(datetime.now(timezone.utc).timestamp()))
                selected_attacks = payload.get("selected_attacks") or list(("port_scan", "dos_burst", "connection_spike", "failed_auth", "abnormal_packet_size", "udp_anomaly", "iot_botnet_c2"))
                normal_profiles = payload.get("normal_profiles") or list(NORMAL_PROFILES)
                attack_weights = payload.get("attack_weights") or {}

                if not 1000 <= total_rows <= 50000:
                    raise StudioRequestError(400, "total_rows must be from 1000 to 50000")
                if not 0.0 <= attack_ratio <= 0.80:
                    raise StudioRequestError(400, "attack_ratio must be from 0.0 to 0.80")

                locked_attacks = ("port_scan", "dos_burst", "connection_spike", "failed_auth", "abnormal_packet_size", "udp_anomaly", "iot_botnet_c2")
                unknown_attacks = sorted(set(selected_attacks) - set(locked_attacks))
                if unknown_attacks:
                    raise StudioRequestError(400, f"Unsupported attack types: {unknown_attacks}")

                unknown_profiles = sorted(set(normal_profiles) - set(NORMAL_PROFILES))
                if unknown_profiles:
                    raise StudioRequestError(400, f"Unsupported normal profiles: {unknown_profiles}")

                normal_mix = {name: 1.0 for name in normal_profiles}
                attack_mix = {name: float(attack_weights.get(name, 1.0)) for name in selected_attacks}
                output_path = PROJECT_ROOT / "data_release" / f"{scenario_name}.csv"

                report = generate_composite_scenario(
                    normal_mix=normal_mix,
                    attack_mix=attack_mix,
                    attack_ratio=attack_ratio,
                    row_count=total_rows,
                    seed=seed,
                    output=output_path,
                    scope_path=PROJECT_ROOT / "data_release" / "training_scope.json",
                )
                evaluation = evaluate_composite_scenario(output_path)

                self._send_json(200, {
                    "file_path": str(output_path.resolve()),
                    "scenario_name": scenario_name,
                    "summary": {
                        "total_rows": report["rows"],
                        "normal_rows": report["normal_rows"],
                        "attack_rows": report["attack_rows"],
                        "attack_family_rows": report["attack_family_rows"],
                        "normal_profile_rows": report["normal_profile_rows"],
                        "scope_verified": True,
                        "violations": 0,
                    },
                    "evaluation": evaluation,
                })
                return

            job = self.server.manager.submit(payload)
            self._send_json(202, job)
        except StudioRequestError as exc:
            self._send_json(exc.status, {"error": str(exc)})
        except Exception:
            LOGGER.exception("Studio API POST failed")
            self._send_json(500, {"error": "The local request could not be completed"})

    def _get_dataset(self, path: str, query: str) -> None:
        parts = path.strip("/").split("/")
        if len(parts) < 3 or parts[1] != "datasets":
            self._send_json(404, {"error": "Route not found"})
            return
        dataset_id = parts[2]
        if len(parts) == 3:
            self._send_json(200, self.server.manager.dataset_details(dataset_id))
            return
        if len(parts) == 4 and parts[3] == "download":
            params = parse_qs(query)
            relative = params.get("path", [""])[0]
            file_path = self.server.manager.download_path(dataset_id, relative)
            self._send_file(file_path)
            return
        if len(parts) == 4 and parts[3] == "export.zip":
            spool, size = self.server.manager.export_archive(dataset_id)
            try:
                filename = f"{dataset_id}.zip"
                self.send_response(200)
                self._send_headers(
                    "application/zip",
                    size,
                    f'attachment; filename="{filename}"',
                )
                while True:
                    chunk = spool.read(1024 * 1024)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
            finally:
                spool.close()
            return
        self._send_json(404, {"error": "Route not found"})

    def _send_static(self, filename: str) -> None:
        path = self.server.static_root / filename
        if not path.is_file():
            self._send_json(404, {"error": "Static resource not found"})
            return
        content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        payload = path.read_bytes()
        self.send_response(200)
        self._send_headers(content_type, len(payload))
        self.wfile.write(payload)

    def _send_file(self, path: Path) -> None:
        filename = path.name.replace('"', "")
        content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        size = path.stat().st_size
        self.send_response(200)
        self._send_headers(
            content_type,
            size,
            f"attachment; filename*=UTF-8''{quote(filename)}",
        )
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                self.wfile.write(chunk)

    def _send_json(self, status: int, value: dict) -> None:
        payload = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
        self.send_response(status)
        self._send_headers("application/json; charset=utf-8", len(payload))
        self.wfile.write(payload)

    def _send_unauthorized(self) -> None:
        payload = b'{"error":"Authentication required"}'
        self.send_response(401)
        self.send_header(
            "WWW-Authenticate",
            'Basic realm="Intelligent-NIDS Simulation Studio", charset="UTF-8"',
        )
        self._send_headers("application/json; charset=utf-8", len(payload))
        self.wfile.write(payload)

    def _send_headers(
        self,
        content_type: str,
        content_length: int,
        disposition: str | None = None,
    ) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(content_length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; script-src 'self'; "
            "connect-src 'self'; img-src 'self' data:",
        )
        if disposition:
            self.send_header("Content-Disposition", disposition)
        self.end_headers()

    def _valid_host(self) -> bool:
        host_header = self.headers.get("Host", "")
        try:
            host = urlparse(f"//{host_header}").hostname
        except ValueError:
            return False
        if not host:
            return False
        if host.lower() == "localhost":
            return True
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return (
                self.server.auth_credentials is not None
                and host.lower().rstrip(".") in self.server.allowed_hosts
            )

    def _authorized(self) -> bool:
        expected = self.server.auth_credentials
        if expected is None:
            return True
        scheme, separator, token = self.headers.get("Authorization", "").partition(" ")
        if not separator or scheme.lower() != "basic":
            return False
        try:
            decoded = base64.b64decode(token.strip(), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return False
        username, separator, password = decoded.partition(":")
        username_matches = hmac.compare_digest(
            username.encode("utf-8"), expected[0].encode("utf-8")
        )
        password_matches = hmac.compare_digest(
            password.encode("utf-8"), expected[1].encode("utf-8")
        )
        return bool(separator) and username_matches and password_matches


def _is_loopback_address(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _copy_job(value: dict) -> dict:
    return json.loads(json.dumps(value))


def _validate_studio_ground_truth(
    packet_truth_path: Path,
    event_path: Path,
    config: dict,
) -> dict:
    packet_links = [
        json.loads(line)
        for line in packet_truth_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    events = [
        json.loads(line)
        for line in event_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    event_by_scenario = {event.get("scenario_id"): event for event in events}
    if None in event_by_scenario or len(event_by_scenario) != len(events):
        raise ValueError("Event ground truth has missing or duplicate scenario IDs")

    packet_counts: Counter[str] = Counter()
    packet_applications: set[str] = set()
    packet_families: set[str] = set()
    for link in packet_links:
        scenario_id = link.get("scenario_id")
        event = event_by_scenario.get(scenario_id)
        if event is None:
            raise ValueError(f"Packet ground truth references missing event {scenario_id}")
        for field in (
            "label",
            "attack_family",
            "application_family",
            "template_family_id",
            "scenario_template_id",
        ):
            if link.get(field) != event.get(field):
                raise ValueError(
                    f"Packet/event ground-truth mismatch for {scenario_id}: {field}"
                )
        packet_counts[scenario_id] += 1
        if link["label"] == "benign":
            packet_applications.add(link["application_family"])
        else:
            packet_families.add(link["attack_family"])

    event_applications: set[str] = set()
    event_families: set[str] = set()
    for scenario_id, event in event_by_scenario.items():
        if not event.get("template_family_id") or not event.get("scenario_template_id"):
            raise ValueError(f"Event {scenario_id} is missing template provenance")
        if packet_counts[scenario_id] != int(event.get("simulated_packet_count", -1)):
            raise ValueError(f"Event packet count does not reconcile for {scenario_id}")
        if event.get("label") == "benign":
            application = event.get("application_family")
            if not application or event.get("attack_family") != "benign":
                raise ValueError(f"Benign event {scenario_id} has invalid labels")
            event_applications.add(application)
        elif event.get("label") == "malicious":
            family = event.get("attack_family")
            if not family or event.get("application_family"):
                raise ValueError(f"Malicious event {scenario_id} has invalid labels")
            event_families.add(family)
        else:
            raise ValueError(f"Event {scenario_id} has an invalid label")

    expected_applications = set(config["benign_applications"])
    expected_families = set(config["attack_families"])
    if event_applications != expected_applications:
        raise ValueError(
            "Generated benign applications do not match the request: "
            f"expected={sorted(expected_applications)}, actual={sorted(event_applications)}"
        )
    if event_families != expected_families:
        raise ValueError(
            "Generated attack families do not match the request: "
            f"expected={sorted(expected_families)}, actual={sorted(event_families)}"
        )
    if packet_applications != event_applications or packet_families != event_families:
        raise ValueError("Packet-level ground truth does not cover event-level labels")
    return {
        "benign_applications": sorted(event_applications),
        "attack_families": sorted(event_families),
        "event_count": len(events),
        "packet_link_count": len(packet_links),
    }


def _validate_home_wifi_artifacts(
    dataset_root: Path,
    run_id: str,
    metadata: dict,
) -> dict:
    from scapy.all import DHCP, DNS, Dot11, Ether, IP, PcapReader

    home = metadata.get("home_wifi")
    if not isinstance(home, dict) or home.get("telemetry_source") != "synthetic_simulator":
        raise ValueError(f"{run_id} is missing synthetic Home Wi-Fi metadata")
    if home.get("wifi_frames_present_in_pcap") is not False:
        raise ValueError(f"{run_id} incorrectly claims captured Wi-Fi frames")
    telemetry_path = dataset_root / "telemetry" / f"{run_id}_home_network.jsonl"
    if not telemetry_path.is_file():
        raise FileNotFoundError(f"{run_id} Home Wi-Fi telemetry is missing")
    records = [
        json.loads(line)
        for line in telemetry_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if not records or any(
        record.get("synthetic") is not True
        or record.get("source") != "synthetic_simulator"
        or record.get("simulation_run_id") != run_id
        for record in records
    ):
        raise ValueError(f"{run_id} Home Wi-Fi telemetry provenance is invalid")

    device_by_ip = {
        device["ip_address"]: device for device in home.get("devices", [])
    }
    device_by_ip.update(
        {
            service["ip_address"]: service
            for service in home.get("external_services", [])
        }
    )
    household_ids = {
        device["device_id"] for device in home.get("devices", [])
    }
    associations = {
        record["device_id"]: record
        for record in records
        if record.get("record_type") == "wifi_association"
    }
    leases = {
        record["device_id"]: record
        for record in records
        if record.get("record_type") == "dhcp_lease"
    }
    if set(associations) != household_ids or set(leases) != household_ids:
        raise ValueError(f"{run_id} lacks a Wi-Fi association or DHCP lease per device")
    for device_id in household_ids:
        device = next(
            item for item in home["devices"] if item["device_id"] == device_id
        )
        association = associations[device_id]
        lease = leases[device_id]
        if (
            association.get("mac_address") != device["mac_address"]
            or association.get("ip_address") != device["ip_address"]
            or lease.get("mac_address") != device["mac_address"]
            or lease.get("ip_address") != device["ip_address"]
            or lease.get("credentials_stored") is not False
            or lease.get("record_semantics")
            != "synthetic_lease_telemetry_not_dhcp_packet"
            or lease.get("dhcp_packet_observed") is not False
        ):
            raise ValueError(f"{run_id} Home Wi-Fi device provenance does not reconcile")
        if (
            int(association["estimated_rssi_dbm"])
            not in range(
                int(home["wifi"]["estimated_rssi_dbm"][0]),
                int(home["wifi"]["estimated_rssi_dbm"][1]) + 1,
            )
            or int(association["estimated_snr_db"])
            not in range(
                int(home["wifi"]["estimated_snr_db"][0]),
                int(home["wifi"]["estimated_snr_db"][1]) + 1,
            )
            or association.get("radio_measurements_from_pcap") is not False
        ):
            raise ValueError(f"{run_id} synthetic radio telemetry is out of bounds")

    packet_links = [
        json.loads(line)
        for line in (
            dataset_root / "ground_truth" / f"{run_id}_packets.jsonl"
        ).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    with PcapReader(str(dataset_root / "raw" / f"{run_id}.pcap")) as reader:
        pcap_packets = list(reader)
    if len(pcap_packets) != len(packet_links):
        raise ValueError(f"{run_id} PCAP packet count does not match packet ground truth")
    sent = Counter()
    received = Counter()
    dns_by_scenario: dict[str, Counter] = {}
    for index, (packet, link) in enumerate(
        zip(pcap_packets, packet_links)
    ):
        if index != int(link["packet_index"]) or IP not in packet:
            raise ValueError(f"{run_id} Home Wi-Fi packet alignment is invalid")
        source = device_by_ip.get(packet[IP].src, {})
        destination = device_by_ip.get(packet[IP].dst, {})
        if not source or not destination:
            raise ValueError(f"{run_id} packet {index} uses an unknown simulated endpoint")
        expected_direction = (
            "lan_to_external"
            if source.get("device_role") != "external_service"
            and destination.get("device_role") == "external_service"
            else "external_to_lan"
            if source.get("device_role") == "external_service"
            and destination.get("device_role") != "external_service"
            else "lan_internal"
        )
        expected_source_mac = source.get(
            "mac_address", home["router"]["mac_address"]
        )
        expected_destination_mac = destination.get(
            "mac_address", home["router"]["mac_address"]
        )
        if (
            link.get("src_device_id") != source.get("device_id", "")
            or link.get("dst_device_id") != destination.get("device_id", "")
            or link.get("network_direction") != expected_direction
            or link.get("src_device_type") != source.get("device_type", "")
            or link.get("dst_device_type") != destination.get("device_type", "")
            or link.get("src_device_role") != source.get("device_role", "")
            or link.get("dst_device_role") != destination.get("device_role", "")
            or link.get("synthetic_wifi") is not True
            or link.get("telemetry_source") != "synthetic_simulator"
        ):
            raise ValueError(
                f"{run_id} packet {index} Home Wi-Fi ground truth does not match PCAP"
            )
        if Dot11 in packet or Ether not in packet or (
            packet[Ether].src != expected_source_mac
            or packet[Ether].dst != expected_destination_mac
        ):
            raise ValueError(f"{run_id} packet {index} Ethernet identity does not reconcile")
        if link["label"] == "benign":
            if (
                link.get("application_family") != link.get("traffic_activity")
                or not link.get("application_label")
                or link.get("attack_family") != "benign"
            ):
                raise ValueError(f"{run_id} packet {index} benign application provenance is invalid")
        elif (
            link.get("application_family")
            or link.get("traffic_activity")
            or link.get("application_label")
        ):
            raise ValueError(f"{run_id} packet {index} attack has benign application provenance")
        source_id = link.get("src_device_id")
        destination_id = link.get("dst_device_id")
        if source_id in household_ids:
            sent[source_id] += 1
        if destination_id in household_ids:
            received[destination_id] += 1
        if DNS in packet:
            statistics = dns_by_scenario.setdefault(
                link["scenario_id"],
                Counter(
                    {
                        "packet_count": 0,
                        "query_packet_count": 0,
                        "response_packet_count": 0,
                    }
                ),
            )
            statistics["packet_count"] += 1
            statistics[
                "query_packet_count"
                if int(packet[DNS].qr) == 0
                else "response_packet_count"
            ] += 1

    if len(packet_links) != int(metadata["packet_count"]):
        raise ValueError(f"{run_id} packet ground truth count does not match metadata")
    required_device_ids = set(home.get("device_coverage_required_ids", []))
    observed_benign_device_ids = {
        link.get("src_device_id")
        for link in packet_links
        if link.get("label") == "benign"
        and link.get("network_direction") == "lan_to_external"
    }
    if not required_device_ids <= observed_benign_device_ids:
        raise ValueError(
            f"{run_id} lacks benign traffic coverage for household devices: "
            f"{sorted(required_device_ids - observed_benign_device_ids)}"
        )
    traffic_records = {
        record["device_id"]: record
        for record in records
        if record.get("record_type") == "device_traffic_summary"
    }
    if set(traffic_records) != household_ids:
        raise ValueError(f"{run_id} device telemetry summaries are incomplete")
    for device_id in household_ids:
        record = traffic_records[device_id]
        if (
            int(record["packets_sent_from_pcap"]) != sent[device_id]
            or int(record["packets_received_from_pcap"]) != received[device_id]
            or record.get("estimated_retransmissions_not_observed") is not True
        ):
            raise ValueError(f"{run_id} device traffic telemetry does not reconcile")
    summaries = [
        record
        for record in records
        if record.get("record_type") == "home_network_summary"
    ]
    router_summaries = [
        record
        for record in records
        if record.get("record_type") == "router_traffic_summary"
    ]
    if (
        len(summaries) != 1
        or int(summaries[0]["packet_count_from_pcap"]) != len(packet_links)
        or summaries[0].get("wifi_frames_present_in_pcap") is not False
        or len(router_summaries) != 1
        or int(router_summaries[0]["packet_count_from_pcap"]) != len(packet_links)
        or router_summaries[0].get("telemetry_is_not_observed_wifi") is not True
    ):
        raise ValueError(f"{run_id} router/telemetry totals do not reconcile")
    dns_events = [
        json.loads(line)
        for line in (
            dataset_root / "ground_truth" / f"{run_id}_events.jsonl"
        ).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    actual_protocol_statistics = {
        "dhcp_packet_count": sum(DHCP in packet for packet in pcap_packets),
        "dns_packet_count": sum(DNS in packet for packet in pcap_packets),
        "dns_query_packet_count": sum(
            DNS in packet and int(packet[DNS].qr) == 0 for packet in pcap_packets
        ),
        "dns_response_packet_count": sum(
            DNS in packet and int(packet[DNS].qr) == 1 for packet in pcap_packets
        ),
        "dns_event_count": sum(
            event.get("application_family") == "dns_resolution"
            for event in dns_events
        ),
    }
    if home.get("protocol_statistics") != actual_protocol_statistics:
        raise ValueError(f"{run_id} protocol statistics do not match the PCAP")
    summary = summaries[0]
    telemetry_protocol_statistics = {
        "dhcp_packet_count": summary.get("dhcp_packet_count_from_pcap"),
        "dns_packet_count": summary.get("dns_packet_count_from_pcap"),
        "dns_query_packet_count": summary.get("dns_query_packet_count_from_pcap"),
        "dns_response_packet_count": summary.get(
            "dns_response_packet_count_from_pcap"
        ),
        "dns_event_count": summary.get("dns_event_count"),
    }
    if (
        summary.get("dhcp_lease_records_are_synthetic") is not True
        or int(summary.get("synthetic_dhcp_lease_record_count", -1)) != len(leases)
        or telemetry_protocol_statistics != actual_protocol_statistics
    ):
        raise ValueError(f"{run_id} telemetry protocol statistics do not match the PCAP")
    for event in dns_events:
        if event.get("application_family") != "dns_resolution":
            continue
        actual_event_statistics = dict(
            dns_by_scenario.get(event["scenario_id"], Counter())
        )
        if event.get("dns_packet_statistics") != actual_event_statistics:
            raise ValueError(f"{run_id} DNS event statistics do not match its PCAP packets")
        if (
            actual_event_statistics.get("packet_count", 0) < 2
            or actual_event_statistics.get("query_packet_count", 0) < 1
            or actual_event_statistics.get("response_packet_count", 0) < 1
        ):
            raise ValueError(f"{run_id} DNS event is missing its query or response")
    if any(
        record.get("translated_address")
        != home["router"]["synthetic_nat_address"]
        or record.get("credentials_stored") is not False
        for record in records
        if record.get("record_type") == "synthetic_nat_mapping"
    ):
        raise ValueError(f"{run_id} synthetic NAT telemetry is invalid")
    return {
        "packet_count": len(packet_links),
        "household_device_count": len(household_ids),
        "telemetry_record_count": len(records),
        "wifi_frame_capture": False,
        "packet_device_identity_alignment": True,
        "packet_traffic_activities": sorted(
            {
                link["traffic_activity"]
                for link in packet_links
                if link.get("traffic_activity")
            }
        ),
        "dhcp_packets_from_pcap": actual_protocol_statistics["dhcp_packet_count"],
        "synthetic_dhcp_lease_records": len(leases),
        "dns_packets_from_pcap": actual_protocol_statistics["dns_packet_count"],
        "dns_query_packets_from_pcap": actual_protocol_statistics[
            "dns_query_packet_count"
        ],
        "dns_response_packets_from_pcap": actual_protocol_statistics[
            "dns_response_packet_count"
        ],
        "dns_event_count": actual_protocol_statistics["dns_event_count"],
        "device_coverage_required_ids": sorted(required_device_ids),
        "device_coverage_observed_ids": sorted(
            observed_benign_device_ids & household_ids
        ),
    }


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_json(value: dict) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _fingerprint_files(
    root: Path, exclude: set[Path] | None = None
) -> list[dict]:
    excluded = {item.resolve() for item in (exclude or set())}
    files = []
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        resolved = path.resolve()
        if resolved in excluded:
            continue
        files.append(
            {
                "path": path.relative_to(root).as_posix(),
                "size_bytes": path.stat().st_size,
                "sha256": _sha256_file(path),
            }
        )
    return files


def _atomic_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="",
            suffix=".json.tmp",
            prefix=f"{path.stem}_",
            dir=path.parent,
            delete=False,
        ) as handle:
            temporary_path = Path(handle.name)
            json.dump(value, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        os.replace(temporary_path, path)
    finally:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def serve_studio(
    host: str = "127.0.0.1",
    port: int = 8765,
    data_root: str | Path | None = None,
    auth_username: str | None = None,
    auth_password: str | None = None,
    allowed_hosts: tuple[str, ...] = (),
) -> None:
    if bool(auth_username) != bool(auth_password):
        raise ValueError("Studio authentication username and password must be set together")
    if auth_username and ":" in auth_username:
        raise ValueError("Studio authentication username must not contain ':'")
    auth_credentials = (
        (auth_username, auth_password)
        if auth_username and auth_password
        else None
    )
    local_only = _is_loopback_address(host)
    if not local_only and auth_credentials is None:
        raise ValueError("Non-loopback Studio binds require authentication")
    normalized_allowed_hosts = tuple(
        sorted(
            {
                value.strip().lower().rstrip(".")
                for value in allowed_hosts
                if value.strip()
            }
        )
    )
    if not local_only and not normalized_allowed_hosts:
        raise ValueError("Non-loopback Studio binds require an allowed hostname")
    if isinstance(port, bool) or not 1 <= int(port) <= 65535:
        raise ValueError("port must be between 1 and 65535")
    if data_root is None:
        data_root = os.environ.get("DATA_ROOT", "data/simulation_studio")
    manager = StudioJobManager(data_root=data_root)
    manager.data_root.mkdir(parents=True, exist_ok=True)
    root_lock = _DatasetRootLock(manager.data_root)
    root_lock.acquire()
    server = None
    try:
        recovered = manager.recover_interrupted_jobs()
        if recovered:
            LOGGER.warning("Recovered %s interrupted Studio job(s)", len(recovered))
        server = StudioHTTPServer(
            (host, int(port)),
            manager,
            auth_credentials=auth_credentials,
            allowed_hosts=normalized_allowed_hosts,
        )
        address = (
            f"http://{host}:{port}"
            if local_only
            else f"listening on {host}:{port}"
        )
        print(f"Intelligent-NIDS Simulation Studio: {address} (press Ctrl+C to stop)", flush=True)
        server.serve_forever()
    except KeyboardInterrupt:
        LOGGER.info("Stopping Simulation Studio")
    finally:
        manager.shutdown()
        if server is not None:
            server.server_close()
        root_lock.release()

