"""Stage module manifests, registry, and pipeline-definition validation.

A pipeline is a declarative DAG of reusable stage modules wired by typed
artifact ports.  Stage modules declare:
  * input/output ports (artifact types + filters)
  * execution contract (adapter, unit of work, checkpoint/resume, caps)
  * promotion policy (what may cross the stage boundary; human gates)
  * AI policy (plane, tier, budget) and rate-limit inheritance
  * optional knowledge access (VulnMCP gateway allowlist/quota)

Built-in modules: osint, intel, dast, pentest.  Additional modules are loaded
from `<workspace>/.vouch/pipeline/stages/*.json` or `$VOUCH_STAGES_DIR/*.json`
(reusable across programs; copy the JSON to reuse a stage elsewhere).
"""

from __future__ import annotations

import copy
import json
import os
import re
from pathlib import Path

from vouch import db
from vouch.artifacts import ARTIFACT_TYPES

STAGE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,60}$")

_KNOWLEDGE_TOOLS = [
    "get_vulnerability",
    "search_vulnerabilities",
    "search_sightings",
    "search_comments",
    "search_bundles",
    "get_most_sighted_vulnerabilities",
    "list_kev_entries",
    "guess_cpes",
    "get_recent_vulnerabilities_by_cwe",
    "classify_severity",
    "classify_cwe",
    "classify_attack_techniques",
]

BUILTIN_STAGES: dict[str, dict] = {
    "osint": {
        "apiVersion": "pipeline/v1",
        "kind": "StageModule",
        "metadata": {
            "id": "osint",
            "version": "1.0.0",
            "title": "OSINT surface discovery",
            "category": "passive",
        },
        "inputs": [],
        "outputs": [
            {"port": "assets", "emits": ["asset"]},
            {"port": "observations", "emits": ["observation"]},
            {"port": "leads", "emits": ["lead"]},
            {"port": "coverage", "emits": ["coverage"]},
            {"port": "requests", "emits": ["request"]},
        ],
        "config": {"defaults": {}},
        "execution": {
            "adapter": "scope_seed",
            "unit_source": "scope",
            "failure": "partial_release",
            "time_cap_seconds": 600,
            "max_units": 0,
        },
        "promotion": {
            "asset": {"require_trust": ["observed", "derived", "human_confirmed"]},
            "observation": {"require_evidence_refs": True},
            "lead": {"require_evidence_refs": True, "min_signal": 0.5,
                     "human_gate_when": ["impact>=high"]},
            "coverage": {"always": True},
            "request": {"always": True},
        },
        "ai": {"plane": "none", "budget": {"tokens": 0, "calls": 0, "wall_seconds": 600}},
        "knowledge_access": {"mode": "none"},
        "rate_limits": {"inherit_program_profile": True},
    },
    "intel": {
        "apiVersion": "pipeline/v1",
        "kind": "StageModule",
        "metadata": {
            "id": "intel",
            "version": "1.0.0",
            "title": "Vulnerability intelligence enrichment (VulnMCP)",
            "category": "knowledge",
        },
        "inputs": [
            {"port": "sources", "accepts": ["asset", "lead", "observation"], "required": False},
        ],
        "outputs": [
            {"port": "intel", "emits": ["intel"]},
            {"port": "coverage", "emits": ["coverage"]},
            {"port": "requests", "emits": ["request"]},
        ],
        "config": {"defaults": {}},
        "execution": {
            "adapter": "vuln_intel",
            "unit_source": "input_artifact",
            "failure": "partial_release",
            "time_cap_seconds": 300,
            "max_units": 0,
        },
        "promotion": {
            "intel": {"require_trust": ["observed", "derived", "inferred", "human_confirmed"]},
            "coverage": {"always": True},
            "request": {"always": True},
        },
        "ai": {"plane": "lookup_classify",
               "budget": {"tokens": 0, "calls": 40, "wall_seconds": 300}},
        "knowledge_access": {
            "mode": "lookup_by_ref",
            "tools": _KNOWLEDGE_TOOLS,
            "queries": {"max_per_stage": 20, "max_per_unit": 3, "max_records": 20},
        },
        "rate_limits": {"inherit_program_profile": True},
    },
    "dast": {
        "apiVersion": "pipeline/v1",
        "kind": "StageModule",
        "metadata": {
            "id": "dast",
            "version": "1.0.0",
            "title": "Automated surface testing",
            "category": "active-testing",
        },
        "inputs": [
            {"port": "targets", "accepts": ["asset"], "required": True},
            {"port": "knowledge", "accepts": ["intel", "technique_card"], "required": False},
        ],
        "outputs": [
            {"port": "observations", "emits": ["observation"]},
            {"port": "leads", "emits": ["lead"]},
            {"port": "coverage", "emits": ["coverage"]},
            {"port": "requests", "emits": ["request"]},
        ],
        "config": {"defaults": {}},
        "execution": {
            "adapter": "command",
            "unit_source": "asset",
            "failure": "partial_release",
            "time_cap_seconds": 900,
            "max_units": 0,
        },
        "promotion": {
            "observation": {"require_evidence_refs": True},
            "lead": {"require_evidence_refs": True, "min_signal": 0.5,
                     "human_gate_when": ["impact>=high", "confidence<0.7"]},
            "coverage": {"always": True},
            "request": {"always": True},
        },
        "ai": {"plane": "triage_and_rank",
               "budget": {"tokens": 120000, "calls": 60, "wall_seconds": 900}},
        "knowledge_access": {"mode": "cards_and_lookup_by_ref", "tools": _KNOWLEDGE_TOOLS},
        "rate_limits": {"inherit_program_profile": True},
    },
    "pentest": {
        "apiVersion": "pipeline/v1",
        "kind": "StageModule",
        "metadata": {
            "id": "pentest",
            "version": "1.0.0",
            "title": "Manual/AI validation and exploitation",
            "category": "validation",
        },
        "inputs": [
            {"port": "targets", "accepts": ["asset"], "required": False},
            {"port": "leads", "accepts": ["lead"], "required": True},
            {"port": "knowledge", "accepts": ["intel", "technique_card"], "required": False},
            {"port": "observations", "accepts": ["observation"], "required": False},
        ],
        "outputs": [
            {"port": "findings", "emits": ["finding"]},
            {"port": "leads", "emits": ["lead"]},
            {"port": "observations", "emits": ["observation"]},
            {"port": "coverage", "emits": ["coverage"]},
            {"port": "requests", "emits": ["request"]},
        ],
        "config": {"defaults": {}},
        "execution": {
            "adapter": "command",
            "unit_source": "lead",
            "failure": "partial_release",
            "time_cap_seconds": 1800,
            "max_units": 0,
        },
        "promotion": {
            "finding": {"require_evidence_refs": True, "human_gate_when": ["always"]},
            "observation": {"require_evidence_refs": True},
            "lead": {"require_evidence_refs": True, "min_signal": 0.5},
            "coverage": {"always": True},
            "request": {"always": True},
        },
        "ai": {"plane": "validate_and_chain",
               "budget": {"tokens": 200000, "calls": 80, "wall_seconds": 1800}},
        "knowledge_access": {"mode": "lookup_by_ref", "tools": _KNOWLEDGE_TOOLS},
        "rate_limits": {"inherit_program_profile": True},
    },
}

DEFAULT_PIPELINE = {
    "apiVersion": "pipeline/v1",
    "id": "default-web",
    "version": "1",
    "stages": [
        {
            "id": "osint",
            "module": "osint",
            "version": "1.0.0",
            "inputs": {},
        },
        {
            "id": "intel",
            "module": "intel",
            "version": "1.0.0",
            "inputs": {
                "sources": [{"from": "osint", "port": "assets"}],
            },
        },
        {
            "id": "dast",
            "module": "dast",
            "version": "1.0.0",
            "inputs": {
                "targets": [{"from": "osint", "port": "assets"}],
                "knowledge": [{"from": "intel", "port": "intel"}],
            },
        },
        {
            "id": "pentest",
            "module": "pentest",
            "version": "1.0.0",
            "inputs": {
                "targets": [{"from": "osint", "port": "assets"}],
                "leads": [{"from": "dast", "port": "leads"}],
                "knowledge": [{"from": "intel", "port": "intel"}],
            },
        },
    ],
}


# ---- manifest validation & registry -------------------------------------

def validate_manifest(man: dict) -> dict:
    if not isinstance(man, dict):
        raise db.VouchError("stage manifest must be a JSON object")
    if man.get("apiVersion") != "pipeline/v1" or man.get("kind") != "StageModule":
        raise db.VouchError("stage manifest must declare apiVersion=pipeline/v1, kind=StageModule")
    meta = man.get("metadata")
    if not isinstance(meta, dict):
        raise db.VouchError("stage manifest missing metadata")
    sid = str(meta.get("id") or "").strip()
    ver = str(meta.get("version") or "").strip()
    if not STAGE_ID_RE.match(sid):
        raise db.VouchError(f"invalid stage module id: {sid!r}")
    if not ver:
        raise db.VouchError(f"stage {sid}: metadata.version is required")
    seen_in: set[str] = set()
    inputs = man.get("inputs")
    if not isinstance(inputs, list):
        raise db.VouchError(f"stage {sid}: inputs must be a list")
    for port in inputs:
        if not isinstance(port, dict) or not str(port.get("port") or "").strip():
            raise db.VouchError(f"stage {sid}: each input port needs a name")
        name = port["port"]
        if name in seen_in:
            raise db.VouchError(f"stage {sid}: duplicate input port {name}")
        seen_in.add(name)
        accepts = port.get("accepts")
        if not isinstance(accepts, list) or not accepts:
            raise db.VouchError(f"stage {sid}: input port {name} needs accepts list")
        for t in accepts:
            if t not in ARTIFACT_TYPES:
                raise db.VouchError(f"stage {sid}: input port {name} accepts unknown type {t!r}")
    outputs = man.get("outputs")
    if not isinstance(outputs, list) or not outputs:
        raise db.VouchError(f"stage {sid}: outputs must be a non-empty list")
    seen_out: set[str] = set()
    emits_all: list[str] = []
    for port in outputs:
        if not isinstance(port, dict) or not str(port.get("port") or "").strip():
            raise db.VouchError(f"stage {sid}: each output port needs a name")
        name = port["port"]
        if name in seen_out:
            raise db.VouchError(f"stage {sid}: duplicate output port {name}")
        seen_out.add(name)
        emits = port.get("emits")
        if not isinstance(emits, list) or not emits:
            raise db.VouchError(f"stage {sid}: output port {name} needs emits list")
        for t in emits:
            if t not in ARTIFACT_TYPES:
                raise db.VouchError(f"stage {sid}: output port {name} emits unknown type {t!r}")
            emits_all.append(t)
    if "coverage" not in emits_all:
        raise db.VouchError(f"stage {sid}: outputs must include a port emitting 'coverage'")
    ex = man.get("execution")
    if not isinstance(ex, dict) or not str(ex.get("adapter") or "").strip():
        raise db.VouchError(f"stage {sid}: execution.adapter is required")
    return man


def builtin_registry() -> dict[str, dict]:
    return {k: copy.deepcopy(v) for k, v in BUILTIN_STAGES.items()}


def _plugin_dirs(workspace: Path | None) -> list[Path]:
    dirs: list[Path] = []
    if workspace is not None:
        dirs.append(Path(workspace) / ".vouch" / "pipeline" / "stages")
    env = os.environ.get("VOUCH_STAGES_DIR") or ""
    for part in env.split(os.pathsep):
        if part.strip():
            dirs.append(Path(part.strip()).expanduser())
    return dirs


def load_registry(workspace: Path | None = None) -> dict[str, dict]:
    reg = builtin_registry()
    for d in _plugin_dirs(workspace):
        if not d.is_dir():
            continue
        for p in sorted(d.glob("*.json")):
            try:
                man = json.loads(p.read_text(encoding="utf-8-sig"))
            except (OSError, json.JSONDecodeError) as exc:
                raise db.VouchError(f"cannot load stage manifest {p}: {exc}")
            validate_manifest(man)
            reg[man["metadata"]["id"]] = man
    return reg


def module_ports(man: dict) -> tuple[list[dict], list[dict]]:
    return man.get("inputs") or [], man.get("outputs") or []


def emitted_types(man: dict) -> list[str]:
    out: list[str] = []
    for p in man.get("outputs") or []:
        for t in p.get("emits") or []:
            if t not in out:
                out.append(t)
    return out


def output_port_for_type(man: dict, artifact_type: str) -> str:
    for p in man.get("outputs") or []:
        if artifact_type in (p.get("emits") or []):
            return str(p["port"])
    return ""


def normalize_wires(raw) -> list[dict]:
    if raw is None:
        return []
    items = raw if isinstance(raw, list) else [raw]
    out: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            raise db.VouchError("input wiring must be an object or list of objects")
        out.append({"from": str(item.get("from") or "").strip(),
                    "port": str(item.get("port") or "").strip()})
    return out


def stage_wires(entry: dict, port: str) -> list[dict]:
    return normalize_wires((entry.get("inputs") or {}).get(port))


def validate_pipeline(defn: dict, registry: dict[str, dict]) -> dict:
    """Validate DAG wiring/types/required inputs. Raises VouchError on error."""
    if not isinstance(defn, dict):
        raise db.VouchError("pipeline definition must be a JSON object")
    if defn.get("apiVersion", "pipeline/v1") != "pipeline/v1":
        raise db.VouchError("pipeline definition apiVersion must be pipeline/v1")
    pid = str(defn.get("id") or "").strip()
    if not pid:
        raise db.VouchError("pipeline definition id is required")
    stages = defn.get("stages")
    if not isinstance(stages, list) or not stages:
        raise db.VouchError("pipeline definition needs a non-empty stages list")
    seen_ids: set[str] = set()
    stage_index: dict[str, int] = {}
    stage_manifests: list[dict] = []
    for idx, entry in enumerate(stages):
        if not isinstance(entry, dict):
            raise db.VouchError(f"stage entry #{idx} must be an object")
        sid = str(entry.get("id") or "").strip()
        mid = str(entry.get("module") or "").strip()
        if not STAGE_ID_RE.match(sid):
            raise db.VouchError(f"invalid stage instance id: {sid!r}")
        if sid in seen_ids:
            raise db.VouchError(f"duplicate stage instance id: {sid}")
        seen_ids.add(sid)
        stage_index[sid] = idx
        man = registry.get(mid)
        if man is None:
            raise db.VouchError(f"stage {sid}: unknown module {mid!r} "
                                f"(available: {', '.join(sorted(registry))})")
        want_ver = str(entry.get("version") or "").strip()
        got_ver = str((man.get("metadata") or {}).get("version") or "")
        if want_ver and want_ver != got_ver:
            raise db.VouchError(
                f"stage {sid}: module {mid} version {want_ver} requested but registry has {got_ver}")
        stage_manifests.append(man)

    for idx, entry in enumerate(stages):
        sid = entry["id"]
        man = stage_manifests[idx]
        inputs_decl, _ = module_ports(man)
        declared = {p["port"]: p for p in inputs_decl}
        raw_inputs = entry.get("inputs") or {}
        if not isinstance(raw_inputs, dict):
            raise db.VouchError(f"stage {sid}: inputs must be an object of port -> wiring")
        for port_name in raw_inputs:
            if port_name not in declared:
                raise db.VouchError(
                    f"stage {sid}: wires unknown input port {port_name!r} "
                    f"(module declares: {', '.join(declared) or 'none'})")
        for port_name, decl in declared.items():
            wires = normalize_wires(raw_inputs.get(port_name))
            required = bool(decl.get("required", True))
            if required and not wires:
                raise db.VouchError(
                    f"stage {sid}: required input port {port_name!r} is not wired")
            accepts = set(decl.get("accepts") or [])
            for wire in wires:
                src, src_port = wire["from"], wire["port"]
                if not src or not src_port:
                    raise db.VouchError(
                        f"stage {sid} input {port_name}: wire needs from + port")
                if src not in stage_index:
                    raise db.VouchError(
                        f"stage {sid} input {port_name}: unknown upstream stage {src!r}")
                if stage_index[src] >= idx:
                    raise db.VouchError(
                        f"stage {sid} input {port_name}: upstream stage {src!r} must appear "
                        "earlier in the pipeline (cycles / forward wires are not allowed)")
                src_man = stage_manifests[stage_index[src]]
                _, src_outputs = module_ports(src_man)
                out_decl = next((p for p in src_outputs if p["port"] == src_port), None)
                if out_decl is None:
                    raise db.VouchError(
                        f"stage {sid} input {port_name}: upstream {src} has no output port "
                        f"{src_port!r} (has: {', '.join(p['port'] for p in src_outputs)})")
                emits = set(out_decl.get("emits") or [])
                if not (emits & accepts):
                    raise db.VouchError(
                        f"stage {sid} input {port_name}: type mismatch — {src}.{src_port} "
                        f"emits {sorted(emits)} but port accepts {sorted(accepts)}")
    return {
        "ok": True,
        "pipeline_id": pid,
        "version": str(defn.get("version") or ""),
        "stage_count": len(stages),
        "stages": [
            {
                "id": e["id"],
                "module": e["module"],
                "version": str((stage_manifests[i].get("metadata") or {}).get("version")),
                "outputs": [p["port"] for p in (stage_manifests[i].get("outputs") or [])],
            }
            for i, e in enumerate(stages)
        ],
    }


def default_pipeline() -> dict:
    return copy.deepcopy(DEFAULT_PIPELINE)
