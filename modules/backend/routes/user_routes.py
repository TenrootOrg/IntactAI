#!/usr/bin/env python3
"""User management: list, create, change role, enable/disable, one-time
password reset, Super-admin transfer.

Who may call each route is services/access_policy.POLICY (Admin and up, with
a recent password for every change). The RANK rule is enforced here, per
target: services/users.may_manage / may_grant. Users are disabled, never
deleted: their name stays on every run and audit line they left.
"""

from flask import Blueprint, jsonify, request, session

from services import auth_service as auth
from services import directory_auth, users

users_bp = Blueprint('users', __name__)


def _actor():
    return auth.session_user(session)


# The error code follows the status (QA A-170): an API client must tell a bad
# request or an unknown user from a refusal. The UI only looks at 403 + forbidden.
_ERRORS = {400: 'invalid', 401: 'invalid_credentials', 404: 'not_found', 409: 'conflict'}


def _provision_soon(*names):
    """Make these users' tool accounts now, not at the next full pass (owner
    decision 11, QA A-167): a pass over every user takes minutes and a new user
    met "Not authorized" in every tool meanwhile. Never fails the user write."""
    # Switched off 2026-12-06 (owner decision): tools open with their install admin
    # account (tool_accounts.SHARED_INSTALL_LOGIN), so no per-user account is made.
    # try:
    #     from services import tool_accounts
    #     for name in names:
    #         tool_accounts.reconcile_soon(name)
    # except Exception as exc:                # noqa: BLE001
    #     print(f"[TOOL-ACCOUNTS] could not queue {names}: {exc}", flush=True)
    return None


def _refuse(message, status=403):
    return jsonify({'success': False, 'error': _ERRORS.get(status, 'forbidden'),
                    'message': message}), status


@users_bp.route('/api/users', methods=['GET'])
def list_users():
    actor = _actor()
    return jsonify({'users': users.list_all(), 'me': actor['username'],
                    'roles': [{'role': r, 'label': users.ROLE_LABELS[r],
                               'grantable': users.may_grant(actor, r)} for r in users.ROLES]})


@users_bp.route('/api/users/tool-accounts', methods=['GET'])
def tool_accounts_status():
    """Per user, per tool: ready / preparing / error / disabled / none
    (services/tool_accounts.user_status). Read-only, no secrets."""
    from services import tool_accounts
    return jsonify({'accounts': tool_accounts.user_status()})


@users_bp.route('/api/users', methods=['POST'])
def create_user():
    actor = _actor()
    data = request.get_json(silent=True) or {}
    name = (data.get('username') or '').strip().lower()
    role = data.get('role') or ''
    problem = users.name_problem(name)
    if problem:
        return _refuse(f'User name rejected: {problem}.', 400)
    if users.by_name(name):
        return _refuse('A user with that name already exists. Names are never reused.', 409)
    if not users.may_grant(actor, role):
        return _refuse('You can only create users with a role below your own.')
    # "Require two-step login" (Add user, ticked by default in the form). An API
    # caller that does not send it keeps the old behaviour: the role decides.
    require_mfa = data.get('require_mfa') is True
    temp = auth.create_user(name, role, actor['username'], require_mfa=require_mfa)
    auth.audit('user_created', request, username_value=actor['username'],
               target=name, role=role, require_mfa=require_mfa or role in users.MFA_REQUIRED_ROLES)
    _provision_soon(name)
    # Shown once. Only its hash is stored, and it works only to choose a password.
    return jsonify({'success': True, 'username': name, 'temporary_password': temp,
                    'expires_hours': users.TEMP_PASSWORD_HOURS})


@users_bp.route('/api/users/<username>', methods=['PATCH'])
def update_user(username):
    actor = _actor()
    target = users.by_name(username)
    if target is None:
        return _refuse('No such user.', 404)
    if not users.may_manage(actor, target):
        return _refuse('You can only change users with a role below your own.')
    data = request.get_json(silent=True) or {}
    if 'role' in data:
        role = data.get('role') or ''
        if not users.may_grant(actor, role):
            return _refuse('You can only give a role below your own.')
        if role != target['role']:
            users.set_role(target['id'], role)
            auth.audit('user_role_changed', request, username_value=actor['username'],
                       target=target['username'], old_role=target['role'], role=role)
    if 'enabled' in data:
        enabled = bool(data.get('enabled'))
        # A row waiting for approval is disabled already: disabling it rejects it.
        if enabled != bool(target['enabled']) or target.get('pending'):
            users.set_enabled(target['id'], enabled)
            # Enabling an Admin from AD who waits for approval approves them.
            pending = bool(target.get('pending'))
            auth.audit('user_enabled' if enabled else 'user_disabled', request,
                       username_value=actor['username'], target=target['username'],
                       approved=(enabled and pending) or None, rejected=(not enabled and pending) or None)
    # Role or enabled changed: their tool accounts follow now (a disable too).
    _provision_soon(target['username'])
    return jsonify({'success': True, 'user': users.public(users.by_name(username))})


@users_bp.route('/api/users/<username>/reset-password', methods=['POST'])
def reset_password(username):
    actor = _actor()
    target = users.by_name(username)
    if target is None:
        return _refuse('No such user.', 404)
    if not users.may_manage(actor, target):
        return _refuse('You can only reset users with a role below your own.')
    if users.is_directory(target):
        return _refuse('This user signs in with Active Directory: reset the password there.', 400)
    temp = auth.reset_user_password(target)
    auth.audit('user_password_reset', request, username_value=actor['username'],
               target=target['username'])
    return jsonify({'success': True, 'username': target['username'],
                    'temporary_password': temp, 'expires_hours': users.TEMP_PASSWORD_HOURS})


@users_bp.route('/api/users/<username>/reset-mfa', methods=['POST'])
def reset_mfa(username):
    """A lost authenticator: the user sets two-step login up again at their
    next login (straight away if their role requires it). Ends their sessions."""
    actor = _actor()
    target = users.by_name(username)
    if target is None:
        return _refuse('No such user.', 404)
    if not users.may_manage(actor, target):
        return _refuse('You can only reset users with a role below your own.')
    users.clear_mfa(target['id'])
    auth._mfa_fail.pop(target['id'], None)      # noqa: SLF001 -- a lock must not outlive the reset
    auth.audit('user_mfa_reset', request, username_value=actor['username'], target=target['username'])
    return jsonify({'success': True})


@users_bp.route('/api/users/transfer-superadmin', methods=['POST'])
def transfer_superadmin():
    """The Super-admin hands the role to an enabled Admin and becomes an Admin.
    Only from the Super-admin's own session, with the password typed again."""
    actor = _actor()
    client = auth.client_address(request)
    refused = auth.password_guess_refusal(client, actor['username'])
    if refused:
        return jsonify(refused[0]), refused[1]
    data = request.get_json(silent=True) or {}
    ok = auth.verify_password(actor['username'], data.get('current_password') or '')
    auth.password_guess_result(client, ok, actor['username'])
    if not ok:
        auth.audit('superadmin_transfer_failed', request, username_value=actor['username'],
                   reason='wrong_current_password')
        return _refuse('Current password is incorrect.', 401)
    target = users.by_name(data.get('to') or '')
    if target is None or target['role'] != users.ADMIN or not target['enabled']:
        return _refuse('The new Super-admin must be an enabled Admin.', 400)
    if users.is_directory(target):
        # Break-glass: the Super-admin must sign in when the DC cannot.
        return _refuse('The Super-admin must be a local account, not an Active Directory user.', 400)
    auth.transfer_superadmin(actor, target)
    _provision_soon(actor['username'], target['username'])
    auth.audit('superadmin_transferred', request, username_value=actor['username'],
               target=target['username'])
    # Our own generation moved too: re-issue this session as the Admin we now are.
    auth.start_session(session, users.get(actor['id']))
    return jsonify({'success': True, 'superadmin': target['username']})


# Sign-in locks (2026-11-30): before, nobody could see who or which address was
# locked out, or lift it, short of waiting or restarting the backend.
@users_bp.route('/api/users/sign-in-locks', methods=['GET'])
def sign_in_locks():
    """Addresses, address + name pairs and accounts that are locked, slowed or
    have recent failed sign-ins."""
    return jsonify({'locks': auth.lock_state()})


@users_bp.route('/api/users/sign-in-locks/clear', methods=['POST'])
def clear_sign_in_lock():
    """{kind: address | address_user | account, address, user}: lift one."""
    d = request.get_json(silent=True) or {}
    kind = d.get('kind')
    if kind not in ('address', 'address_user', 'account'):
        return jsonify({'error': 'kind must be address, address_user or account'}), 400
    ok = auth.clear_lock(kind, d.get('address'), d.get('user'))
    # users.caller_name, not the session: an API-token caller (or the box itself)
    # has no browser session, and auditing must never fail the unlock.
    auth.audit('sign_in_lock_cleared', request, username_value=users.caller_name(session),
               target=d.get('user'), lock_kind=kind, lock_address=d.get('address'))
    return jsonify({'success': True, 'cleared': ok})


# --- Directory sign-in (services/directory_auth.py), Settings -> Security ------

@users_bp.route('/api/directory-login', methods=['GET'])
def get_directory_login():
    return jsonify({'config': directory_auth.public_config(), 'available': directory_auth.available(),
                    'mappable': [{'role': r, 'label': users.ROLE_LABELS[r]}
                                 for r in directory_auth.MAPPABLE]})


@users_bp.route('/api/directory-login', methods=['PUT'])
def save_directory_login():
    """Below the Super-admin: the directory itself (servers, CA, base DN,
    domain, re-check interval) is not yours to change -- pointed at a server
    of your own, it would collect everyone's passwords. And a group mapping
    grants a role, so the rank rule applies: every mapping before and after
    the save must be strictly below your own role. The CA is kept when none
    is sent."""
    old = directory_auth.get_config()
    cfg, problem = directory_auth.validate(request.get_json(silent=True), old)
    if problem:
        return _refuse(problem, 400)
    if not users.caller_has(session, users.SUPERADMIN):
        actor = _actor()
        if any(old[k] != cfg[k] for k in directory_auth.SUPERADMIN_FIELDS):
            return _refuse('Only the Super-admin can change the directory servers, CA certificate, '
                           'base DN, domain or re-check interval.')
        roles = {r['role'] for r in old['group_roles'] + cfg['group_roles']}
        if any(not users.may_grant(actor, r) for r in roles):
            return _refuse('A group here maps to a role as high as your own. Only the '
                           'Super-admin can change directory sign-in while it does.')
    if not directory_auth.save_config(cfg):
        return _refuse('Could not store the settings.', 500)
    # Who a directory session stands for was decided by the old settings.
    ended = (old['enabled'] and not cfg['enabled']) or any(
        old[k] != cfg[k] for k in directory_auth.IDENTITY_FIELDS)
    if ended:
        users.end_sessions()
    keys = ('enabled', 'servers', 'base_dn', 'upn_suffix', 'netbios_domain', 'group_roles', 'timeout',
            'recheck_hours')
    auth.audit('directory_login_changed', request, username_value=users.caller_name(session),
               old={k: old[k] for k in keys}, new={k: cfg[k] for k in keys},
               ca_changed=(old['ca_pem'] != cfg['ca_pem']) or None,
               directory_sessions_ended=bool(ended) or None)
    return jsonify({'success': True, 'config': directory_auth.public_config(cfg)})


@users_bp.route('/api/directory-login/test', methods=['POST'])
def test_directory_login():
    """The form's values (so an Admin tests before saving), plus an optional
    user name and password for a full test sign-in. Nothing is stored."""
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    # enabled=False: a half-filled form may still be tested.
    cfg, problem = directory_auth.validate(dict(data, enabled=False))
    if problem:
        return _refuse(problem, 400)
    username = str(data.get('username') or '').strip()
    password = str(data.get('password') or '')
    # A test sign-in checks a domain password: same counters as the login page,
    # or this would be a password oracle with no limit.
    client = auth.client_address(request)
    # Its own counter: an Admin's test must not put the real user's brake on.
    key = 'dirtest:' + directory_auth.canonical_name(username)
    if username or password:
        refused = auth.password_guess_refusal(client, key)
        if refused:
            return jsonify(refused[0]), refused[1]
    ok, message, why = directory_auth.test_connection(cfg, username, password)
    if why == 'wrong':
        auth.password_guess_result(client, False, key)
    elif ok and (username or password):
        auth.password_guess_result(client, True, key)
    auth.audit('directory_login_tested', request, username_value=users.caller_name(session),
               test_user=username or None, ok=ok, reason=why)
    return jsonify({'success': ok, 'message': message}), (200 if ok else 400)
