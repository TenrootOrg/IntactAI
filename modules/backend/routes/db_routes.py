#!/usr/bin/env python3
"""
Database Routes - Export/import endpoints for SQLite database
"""

import os
import json
import sqlite3
import tempfile
from flask import Blueprint, jsonify, request, Response, send_file, after_this_request

from services.file_storage_service import export_db, import_db, DB_PATH

db_bp = Blueprint('db', __name__)


def _make_redacted_backup_copy(src_path: str) -> str:
    """Copy the live SQLite file and scrub real credentials from the copy
    before it's ever sent to a client — the secrets table (IRIS admin key,
    etc.) and the AWS/Azure/LLM secrets nested in frontend_config's JSON
    blobs must never leave this box in a downloadable backup. Returns the
    path to the redacted temp copy; caller is responsible for deleting it."""
    fd, tmp_path = tempfile.mkstemp(suffix=".db", prefix="intact_backup_")
    os.close(fd)
    conn = sqlite3.connect(tmp_path)
    try:
        # Never a plain file copy: closing the live file drops every SQLite lock this
        # process holds on it (POSIX), the next program then deletes the write log under
        # the running backend, and each later save is lost (release test 2026-12-29).
        # It also missed the saves that were still in the write log.
        live = sqlite3.connect(src_path)
        try:
            live.backup(conn)
        finally:
            live.close()
        conn.execute("UPDATE secrets SET value = '[REDACTED]'")
        # Dashboard users: names and roles stay, no password hash leaves the box
        # (a restored box resets the Super-admin with reset-login.sh, then the rest).
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'").fetchone():
            conn.execute("UPDATE users SET pw_hash = '[REDACTED]'")
            # Two-step login secrets too (encrypted already, with a key that is
            # not in the file): a restored box's users set it up again.
            cols = {r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
            if "mfa_secret" in cols:
                conn.execute("UPDATE users SET mfa_enabled = 0, mfa_secret = NULL, "
                             "mfa_pending = NULL, mfa_recovery = NULL")
        # API tokens (services/api_tokens.py): only hashes, but restoring this
        # file elsewhere must not bring the tokens back to life there.
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='api_tokens'").fetchone():
            conn.execute("DELETE FROM api_tokens")
        # Generated tool passwords (services/tool_accounts/vault.py): encrypted
        # with a key that is not in the file, blanked anyway. A restored box's
        # reconciler sets fresh ones.
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='tool_accounts'").fetchone():
            conn.execute("UPDATE tool_accounts SET secret = NULL, state = 'pending'")

        rows = conn.execute(
            "SELECT key, value FROM frontend_config WHERE key IN ('cloud', 'agentic')"
        ).fetchall()
        for key, raw_value in rows:
            try:
                value = json.loads(raw_value)
            except (TypeError, ValueError):
                continue
            changed = False
            if key == 'cloud' and isinstance(value, dict):
                if value.get('aws', {}).get('secret_access_key'):
                    value['aws']['secret_access_key'] = '[REDACTED]'
                    changed = True
                if value.get('aws', {}).get('session_token'):
                    value['aws']['session_token'] = '[REDACTED]'
                    changed = True
                if value.get('azure', {}).get('client_secret'):
                    value['azure']['client_secret'] = '[REDACTED]'
                    changed = True
            elif key == 'agentic' and isinstance(value, dict):
                # Azure OpenAI's Entra ID secret, Bedrock's session token, Vertex's key too
                for fld in ('api_key', 'azure_client_secret', 'bedrock_session_token', 'vertex_sa_json'):
                    if value.get('online_llm', {}).get(fld):
                        value['online_llm'][fld] = '[REDACTED]'
                        changed = True
                # The decision model's own key, under its new name and the pre-2026-10
                # one: raw rows keep `jev` until the operator's next Save.
                for blk in ('decision_model', 'jev', 'offline_llm'):      # and the self-hosted server's
                    if (value.get(blk) or {}).get('api_key'):
                        value[blk]['api_key'] = '[REDACTED]'
                        changed = True
            if changed:
                conn.execute(
                    "UPDATE frontend_config SET value = ? WHERE key = ?",
                    (json.dumps(value), key)
                )
        conn.commit()
    finally:
        conn.close()
    return tmp_path


@db_bp.route('/api/db/export', methods=['GET'])
def export_database():
    """Export the entire database as a JSON download"""
    try:
        data = export_db()
        import json
        json_str = json.dumps(data, indent=2, default=str)
        return Response(
            json_str,
            mimetype='application/json',
            headers={
                'Content-Disposition': 'attachment; filename="intact_db_export.json"'
            }
        )
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@db_bp.route('/api/db/import', methods=['POST'])
def import_database():
    """Import database from a JSON upload"""
    try:
        data = request.get_json()
        if not data:
            return jsonify({"error": "No JSON data provided"}), 400

        success = import_db(data)
        if success:
            return jsonify({"status": "ok", "message": "Database imported successfully"})
        else:
            return jsonify({"error": "Import failed"}), 500
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@db_bp.route('/api/db/backup', methods=['GET'])
def backup_database():
    """Download the SQLite .db file, with real credentials redacted from a
    scratch copy — the live file's secrets table and frontend_config JSON
    blobs hold real IRIS/AWS/Azure/LLM credentials that must never leave
    this box in a backup."""
    try:
        if not os.path.exists(DB_PATH):
            return jsonify({"error": "Database file not found"}), 404

        tmp_path = _make_redacted_backup_copy(DB_PATH)

        @after_this_request
        def _cleanup(response):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
            return response

        return send_file(
            tmp_path,
            mimetype='application/x-sqlite3',
            as_attachment=True,
            download_name='intact.db'
        )
    except Exception as e:
        return jsonify({"error": str(e)}), 500
