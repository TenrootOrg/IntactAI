#!/usr/bin/env python3
"""
Export/Import - Database export and import functionality
"""

import json
from datetime import datetime
from typing import Dict, Any

from .base import get_connection, row_to_dict
from .config_store import save_frontend_config, load_frontend_config


def _redact_frontend_config_secrets(config: Dict[str, Any]) -> Dict[str, Any]:
    """frontend_config holds real credentials (AWS secret_access_key/session_token,
    Azure client_secret under the 'cloud' key; the LLM api_key under
    'agentic') that must never leave this box in a plain export/backup file —
    matching the same masking already applied to GET /api/config/cloud.
    Redacts a deep copy; never mutates the caller's dict."""
    import copy
    redacted = copy.deepcopy(config or {})
    cloud = redacted.get("cloud")
    if isinstance(cloud, dict):
        if cloud.get("aws", {}).get("secret_access_key"):
            cloud["aws"]["secret_access_key"] = "[REDACTED]"
        if cloud.get("aws", {}).get("session_token"):
            cloud["aws"]["session_token"] = "[REDACTED]"
        if cloud.get("azure", {}).get("client_secret"):
            cloud["azure"]["client_secret"] = "[REDACTED]"
    agentic = redacted.get("agentic")
    for k in ("api_key", "azure_client_secret", "bedrock_session_token", "vertex_sa_json"):
        if isinstance(agentic, dict) and agentic.get("online_llm", {}).get(k):
            agentic["online_llm"][k] = "[REDACTED]"
    for blk in ("decision_model", "jev", "offline_llm"):  # the decision model's and the self-hosted server's own key
        if isinstance(agentic, dict) and (agentic.get(blk) or {}).get("api_key"):
            agentic[blk]["api_key"] = "[REDACTED]"
    return redacted


def _protect_frontend_config_credentials(config: Dict[str, Any]) -> Dict[str, Any]:
    """import_db() has no authentication/authorization of its own — any
    caller who can reach POST /api/db/import can otherwise supply a
    frontend_config blob that overwrites the live AWS/Azure credentials and
    the LLM provider/api_key, silently redirecting cloud collection and LLM
    analysis traffic to an attacker-controlled endpoint. Credential fields
    may only be changed through the dedicated config endpoints
    (config_routes.py), which validate and mask them; a database import
    must never be able to set them. Overwrites the credential fields in a
    deep copy of `config` with whatever is currently stored (or blanks
    if nothing is stored yet) before it reaches save_frontend_config();
    every other imported field passes through unchanged."""
    import copy
    protected = copy.deepcopy(config or {})
    existing = load_frontend_config() or {}

    cloud = protected.get("cloud")
    if isinstance(cloud, dict):
        existing_cloud = existing.get("cloud") if isinstance(existing.get("cloud"), dict) else {}
        if isinstance(cloud.get("aws"), dict):
            existing_aws = existing_cloud.get("aws", {}) if isinstance(existing_cloud.get("aws"), dict) else {}
            cloud["aws"]["secret_access_key"] = existing_aws.get("secret_access_key", "")
            cloud["aws"]["session_token"] = existing_aws.get("session_token", "")
        if isinstance(cloud.get("azure"), dict):
            existing_azure = existing_cloud.get("azure", {}) if isinstance(existing_cloud.get("azure"), dict) else {}
            cloud["azure"]["client_secret"] = existing_azure.get("client_secret", "")

    agentic = protected.get("agentic")
    if isinstance(agentic, dict) and isinstance(agentic.get("online_llm"), dict):
        existing_agentic = existing.get("agentic") if isinstance(existing.get("agentic"), dict) else {}
        existing_llm = existing_agentic.get("online_llm", {}) if isinstance(existing_agentic.get("online_llm"), dict) else {}
        # Azure's endpoint, tenant and client id decide where the key/secret go,
        # so they are kept too.
        # So do Amazon Bedrock's region, access key id and sign-in mode ("default"
        # would sign with the box's own AWS role).
        # The saved credentials belong to the saved provider: an import that names
        # another one gets none, or the AWS secret, say, would go to api.openai.com
        # as a Bearer key (the rule _stored_online_key applies to a Settings save).
        same = str(agentic["online_llm"].get("provider") or "") == str(existing_llm.get("provider") or "")
        for k in ("api_key", "azure_client_secret", "azure_endpoint", "azure_tenant_id", "azure_client_id",
                  "bedrock_session_token", "bedrock_region", "bedrock_access_key_id", "bedrock_auth",
                  # and Vertex's key, project and sign-in mode
                  "vertex_sa_json", "vertex_project", "vertex_auth"):
            agentic["online_llm"][k] = existing_llm.get(k, "") if same else ""
    if isinstance(agentic, dict) and isinstance(agentic.get("offline_llm"), dict) \
            and agentic["offline_llm"].get("api_key") == "[REDACTED]":
        # Put this box's own key back, but only for the server it belongs to.
        existing_agentic = existing.get("agentic") if isinstance(existing.get("agentic"), dict) else {}
        own = existing_agentic.get("offline_llm") if isinstance(existing_agentic.get("offline_llm"), dict) else {}
        same = str(agentic["offline_llm"].get("url") or "") == str(own.get("url") or "")
        agentic["offline_llm"]["api_key"] = own.get("api_key", "") if same else ""
    # An export made before the rename (2026-10) carries agentic.jev: migrate it
    # first, so the key protection below covers it under its new name.
    from services.storage.config_store import _legacy_agentic
    _legacy_agentic(protected)
    agentic = protected.get("agentic")
    if isinstance(agentic, dict) and isinstance(agentic.get("decision_model"), dict):
        # The decision model's key is a credential too: an import must not swap in its own.
        existing_agentic = existing.get("agentic") if isinstance(existing.get("agentic"), dict) else {}
        existing_dm = existing_agentic.get("decision_model") if isinstance(existing_agentic.get("decision_model"), dict) else {}
        agentic["decision_model"]["api_key"] = existing_dm.get("api_key", "")

    return protected


def export_db() -> Dict[str, Any]:
    """Export all tables to a JSON-serializable dict"""
    conn = get_connection()
    data = {
        "exported_at": datetime.now().isoformat(),
        "workflows": [],
        "blueprints_velociraptor": [],
        "blueprints_agentic": [],
        "offline_collectors": [],
        "reports": [],
        "frontend_config": {}
    }

    # Workflows
    # Log lines live in workflow_logs now; the row only holds a pre-table run's.
    # Merged here so a backup still carries every run's whole log.
    from .workflow_store import _select_runs
    merged = {r["run_id"]: r["logs"] for r in _select_runs()}
    for row in conn.execute("SELECT * FROM workflows").fetchall():
        wf = row_to_dict(row, ['details', 'logs'])
        wf["logs"] = merged.get(wf["run_id"], [])
        data["workflows"].append(wf)

    # Blueprints
    for row in conn.execute("SELECT * FROM blueprints_velociraptor").fetchall():
        data["blueprints_velociraptor"].append(row_to_dict(row, ['artifacts', 'settings']))

    for row in conn.execute("SELECT * FROM blueprints_agentic").fetchall():
        data["blueprints_agentic"].append(row_to_dict(row, ['artifacts', 'settings']))

    # Offline collectors
    for row in conn.execute("SELECT * FROM offline_collectors").fetchall():
        data["offline_collectors"].append(row_to_dict(row, ['artifacts', 'parameters']))

    # Reports
    for row in conn.execute("SELECT * FROM reports").fetchall():
        data["reports"].append(dict(row))

    # Frontend config — redact real credentials before they leave the box.
    data["frontend_config"] = _redact_frontend_config_secrets(load_frontend_config())

    return data


def import_db(data: Dict[str, Any]) -> bool:
    """Import data from a JSON dict (from export_db) into the database"""
    try:
        conn = get_connection()

        # Import workflows
        for wf in data.get("workflows", []):
            conn.execute(
                """INSERT OR REPLACE INTO workflows
                   (run_id, automation_type, name, details, status, progress, logs, phase, error, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (wf.get('run_id'), wf.get('automation_type'), wf.get('name'),
                 json.dumps(wf.get('details')) if isinstance(wf.get('details'), (dict, list)) else wf.get('details'),
                 wf.get('status'), wf.get('progress', 0),
                 json.dumps(wf.get('logs')) if isinstance(wf.get('logs'), list) else wf.get('logs', '[]'),
                 wf.get('phase'), wf.get('error'),
                 wf.get('created_at'), wf.get('updated_at'))
            )
            # The imported row carries the run's whole log (export_db merges
            # them), so table lines left from the replaced run would repeat it.
            conn.execute("DELETE FROM workflow_logs WHERE run_id = ?", (wf.get('run_id'),))

        # Import velociraptor blueprints
        for bp in data.get("blueprints_velociraptor", []):
            conn.execute(
                """INSERT OR REPLACE INTO blueprints_velociraptor
                   (id, name, description, is_default, artifacts, settings, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (bp.get('id'), bp.get('name'), bp.get('description'),
                 1 if bp.get('is_default') else 0,
                 json.dumps(bp.get('artifacts')) if isinstance(bp.get('artifacts'), list) else bp.get('artifacts', '[]'),
                 json.dumps(bp.get('settings')) if isinstance(bp.get('settings'), dict) else bp.get('settings', '{}'),
                 bp.get('created_at'), bp.get('updated_at'))
            )

        # Import agentic blueprints
        for bp in data.get("blueprints_agentic", []):
            conn.execute(
                """INSERT OR REPLACE INTO blueprints_agentic
                   (id, name, description, is_default, artifacts, settings, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (bp.get('id'), bp.get('name'), bp.get('description'),
                 1 if bp.get('is_default') else 0,
                 json.dumps(bp.get('artifacts')) if isinstance(bp.get('artifacts'), list) else bp.get('artifacts', '[]'),
                 json.dumps(bp.get('settings')) if isinstance(bp.get('settings'), dict) else bp.get('settings', '{}'),
                 bp.get('created_at'), bp.get('updated_at'))
            )

        # Import offline collectors
        for cfg in data.get("offline_collectors", []):
            conn.execute(
                """INSERT OR REPLACE INTO offline_collectors
                   (config_id, config_name, description, artifacts, parameters, is_template, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (cfg.get('config_id'), cfg.get('config_name'), cfg.get('description'),
                 json.dumps(cfg.get('artifacts')) if isinstance(cfg.get('artifacts'), list) else cfg.get('artifacts', '[]'),
                 json.dumps(cfg.get('parameters')) if isinstance(cfg.get('parameters'), dict) else cfg.get('parameters', '{}'),
                 1 if cfg.get('is_template') else 0,
                 cfg.get('created_at'), cfg.get('updated_at'))
            )

        # Import reports
        for report in data.get("reports", []):
            conn.execute(
                "INSERT OR REPLACE INTO reports (run_id, content, created_at) VALUES (?, ?, ?)",
                (report.get('run_id'), report.get('content'), report.get('created_at'))
            )

        # Import frontend config — never let an import overwrite live
        # credentials (AWS/Azure secrets, LLM api_key); see
        # _protect_frontend_config_credentials().
        fc = data.get("frontend_config", {})
        if fc:
            fc = _protect_frontend_config_credentials(fc)
            save_frontend_config(fc)

        conn.commit()
        print(f"[STORAGE] Database import complete", flush=True)
        return True
    except Exception as e:
        print(f"[STORAGE] Error importing database: {e}", flush=True)
        return False
