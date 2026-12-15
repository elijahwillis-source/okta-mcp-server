# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2025-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Application assignment and provisioning (SCIM) tools.

Safety model for every WRITE tool in this module:

1. ``dry_run`` defaults to ``True``. A dry run changes nothing and returns a
   plan describing exactly what would happen (app, group, member counts,
   current connection state).
2. To execute, the caller must pass ``dry_run=False`` AND the human must
   confirm, via MCP elicitation when the client supports it. Clients without
   elicitation must pass ``confirmation="CONFIRM"``; we never auto-confirm.
3. The built-in "Everyone" group can never be assigned or unassigned here.
4. Secrets (SCIM tokens) are never logged and never echoed in a response.
5. Every executed write emits an AUDIT log line.
"""

from typing import Any, Dict, Optional

import okta.models as okta_models
from loguru import logger
from mcp.server.fastmcp import Context
from pydantic import BaseModel, Field

from okta_mcp_server.server import mcp
from okta_mcp_server.utils.client import get_okta_client
from okta_mcp_server.utils.elicitation import elicit_or_fallback
from okta_mcp_server.utils.scope_guard import require_scopes
from okta_mcp_server.utils.serialization import json_response
from okta_mcp_server.utils.validation import validate_ids

CONFIRM_WORD = "CONFIRM"
_SECRET_KEYS = {"token", "client_secret", "clientsecret", "secret", "password", "apikey", "api_key"}


class WriteConfirmation(BaseModel):
    """Schema shown to the human before an application change is executed."""

    confirm: bool = Field(..., description="Set to true to approve this change in the Okta org.")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _scrub(value: Any) -> Any:
    """Recursively remove secret-looking values from a JSON-like structure."""
    if isinstance(value, dict):
        return {k: ("***REDACTED***" if str(k).lower() in _SECRET_KEYS else _scrub(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub(v) for v in value]
    return value


def _dump(model: Any) -> Any:
    if model is None:
        return None
    if hasattr(model, "model_dump"):
        return _scrub(model.model_dump(mode="json", by_alias=True, exclude_none=True))
    return _scrub(model)


def _enum_str(value: Any) -> Optional[str]:
    """Render SDK enums as their plain value (INACTIVE, not ApplicationLifecycleStatus.INACTIVE)."""
    if value is None:
        return None
    return str(getattr(value, "value", value))


def _unwrap(obj: Any) -> Any:
    """SDK oneOf wrappers (e.g. GroupProfile) hold the real model in ``actual_instance``."""
    inner = getattr(obj, "actual_instance", None)
    return inner if inner is not None else obj


async def _app_summary(client: Any, app_id: str) -> tuple[Optional[dict], Optional[str]]:
    app, _, err = await client.get_application(app_id)
    if err or app is None:
        return None, f"Could not load application {app_id}: {err or 'empty response'}"
    return {"id": app_id, "label": getattr(app, "label", None), "status": _enum_str(getattr(app, "status", None)),
            "sign_on_mode": _enum_str(getattr(app, "sign_on_mode", None))}, None


async def _group_summary(client: Any, group_id: str) -> tuple[Optional[dict], Optional[str]]:
    group, _, err = await client.get_group(group_id)
    if err or group is None:
        return None, f"Could not load group {group_id}: {err or 'empty response'}"
    gtype = _enum_str(getattr(group, "type", None)) or ""
    name = getattr(_unwrap(getattr(group, "profile", None)), "name", None)
    members, _, merr = await client.list_group_users(group_id, limit=200)
    count = None if merr else len(members or [])
    return {
        "id": group_id, "name": name, "type": gtype,
        "member_count": (f"{count}+" if count == 200 else count),
        # Okta's only BUILT_IN group is "Everyone"; match on either signal so a
        # missing name can never disable the guard.
        "is_everyone": gtype.upper() == "BUILT_IN" or name == "Everyone",
    }, None


async def _confirm_write(ctx: Context, message: str, confirmation: Optional[str], plan: dict) -> Optional[dict]:
    """Return None when the human approved; otherwise a dict to hand back to the caller."""
    outcome = await elicit_or_fallback(
        ctx,
        message=message,
        schema=WriteConfirmation,
        fallback_payload={
            "confirmation_required": True,
            "message": (
                "This client cannot show an approval prompt. Review the plan, tell the human what will change, "
                f"and only after they explicitly agree re-call with dry_run=False and confirmation='{CONFIRM_WORD}'."
            ),
            "plan": plan,
        },
    )
    if outcome.used_elicitation:
        return None if outcome.confirmed else {"message": "Change cancelled by user. Nothing was modified.", "plan": plan}
    if confirmation == CONFIRM_WORD:
        return None
    return outcome.fallback_response


async def _user_assigned(client: Any, app_id: str, user_id: str) -> Optional[bool]:
    """True/False if we can tell whether the user is assigned; None if the check itself failed."""
    try:
        au, _, err = await client.get_application_user(app_id, user_id)
    except Exception:
        return None
    if err:
        return False if "E0000007" in str(err) or "404" in str(err) else None
    return au is not None


async def _group_assigned(client: Any, app_id: str, group_id: str) -> Optional[bool]:
    try:
        ga, _, err = await client.get_application_group_assignment(app_id, group_id)
    except Exception:
        return None
    if err:
        return False if "E0000007" in str(err) or "404" in str(err) else None
    return ga is not None


def _verified(result: dict, err: Any, actual: Optional[bool], expected: bool) -> dict:
    """Report what Okta actually ended up with, not just what the API call returned."""
    if actual is expected:
        if err:
            result["warning"] = f"Okta returned an error ({err}) but the change IS in effect (verified)."
        result["executed"] = True
        result["verified"] = True
        return result
    if actual is None:
        return {**result, "executed": None, "verified": False,
                "error": f"Could not verify the outcome. API said: {err or 'success'}. Re-check before retrying."}
    return {**result, "executed": False, "verified": True, "error": str(err) if err else "Change not in effect."}


def _audit(action: str, **fields: Any) -> None:
    logger.bind(audit=True).warning(f"AUDIT {action} " + " ".join(f"{k}={v}" for k, v in fields.items()))


# ---------------------------------------------------------------------------
# READ tools
# ---------------------------------------------------------------------------

@mcp.tool()
@require_scopes("okta.apps.read", error_return_type="dict")
@validate_ids("app_id", error_return_type="dict")
@json_response
async def list_application_users(
    ctx: Context, app_id: str, q: Optional[str] = None, after: Optional[str] = None, limit: Optional[int] = None
) -> dict:
    """List users assigned to an application (including their sync/provisioning status).

    Parameters:
        app_id (str, required): The application ID.
        q (str, optional): Prefix filter on userName, firstName, lastName or email.
        after (str, optional): Pagination cursor.
        limit (int, optional): Page size (1-500).
    """
    client = await get_okta_client(ctx.request_context.lifespan_context.okta_auth_manager)
    params = {k: v for k, v in {"q": q, "after": after, "limit": limit}.items() if v is not None}
    users, _, err = await client.list_application_users(app_id, **params)
    if err:
        return {"error": str(err)}
    return {"items": [_dump(u) for u in users or []], "count": len(users or [])}


@mcp.tool()
@require_scopes("okta.apps.read", error_return_type="dict")
@validate_ids("app_id", error_return_type="dict")
@json_response
async def list_application_group_assignments(
    ctx: Context, app_id: str, q: Optional[str] = None, after: Optional[str] = None, limit: Optional[int] = None
) -> dict:
    """List groups assigned to an application.

    Parameters:
        app_id (str, required): The application ID.
        q (str, optional): Prefix filter on group name.
        after (str, optional): Pagination cursor.
        limit (int, optional): Page size (20-200).
    """
    client = await get_okta_client(ctx.request_context.lifespan_context.okta_auth_manager)
    params = {k: v for k, v in {"q": q, "after": after, "limit": limit}.items() if v is not None}
    groups, _, err = await client.list_application_group_assignments(app_id, **params)
    if err:
        return {"error": str(err)}
    return {"items": [_dump(g) for g in groups or []], "count": len(groups or [])}


@mcp.tool()
@require_scopes("okta.apps.read", error_return_type="dict")
@validate_ids("app_id", error_return_type="dict")
@json_response
async def get_provisioning_connection(ctx: Context, app_id: str) -> dict:
    """Get the default provisioning (SCIM/API) connection for an application.

    Secrets are never returned. Shows auth scheme, base URL and ENABLED/DISABLED status.
    """
    client = await get_okta_client(ctx.request_context.lifespan_context.okta_auth_manager)
    conn, _, err = await client.get_default_provisioning_connection_for_application(app_id)
    if err:
        return {"error": str(err)}
    return {"connection": _dump(conn)}


@mcp.tool()
@require_scopes("okta.apps.read", error_return_type="dict")
@validate_ids("app_id", error_return_type="dict")
@json_response
async def get_application_user_schema(ctx: Context, app_id: str) -> dict:
    """Get the application user profile schema (the attributes available for SCIM mapping)."""
    client = await get_okta_client(ctx.request_context.lifespan_context.okta_auth_manager)
    schema, _, err = await client.get_application_user_schema(app_id)
    if err:
        return {"error": str(err)}
    return {"schema": _dump(schema)}


@mcp.tool()
@require_scopes("okta.apps.read", error_return_type="dict")
@validate_ids("app_id", error_return_type="dict")
@json_response
async def list_application_keys(ctx: Context, app_id: str) -> dict:
    """List the application's signing keys (public certs only). Use a key's kid with preview_saml_metadata."""
    client = await get_okta_client(ctx.request_context.lifespan_context.okta_auth_manager)
    keys, _, err = await client.list_application_keys(app_id)
    if err:
        return {"error": str(err)}
    return {"items": [_dump(k) for k in keys or []]}


@mcp.tool()
@require_scopes("okta.apps.read", error_return_type="dict")
@validate_ids("app_id", error_return_type="dict")
@json_response
async def preview_saml_metadata(ctx: Context, app_id: str, kid: str) -> dict:
    """Return the SAML IdP metadata XML for an app and signing key (what you hand to the vendor).

    Parameters:
        app_id (str, required): The SAML application ID.
        kid (str, required): Signing key ID from list_application_keys.
    """
    client = await get_okta_client(ctx.request_context.lifespan_context.okta_auth_manager)
    metadata, _, err = await client.preview_sam_lmetadata_for_application(app_id, kid)
    if err:
        return {"error": str(err)}
    return {"metadata_xml": metadata}


# ---------------------------------------------------------------------------
# WRITE tools — dry_run=True by default, human confirmation to execute
# ---------------------------------------------------------------------------

@mcp.tool()
@require_scopes("okta.apps.manage", error_return_type="dict")
@validate_ids("app_id", "group_id", error_return_type="dict")
@json_response
async def assign_group_to_application(
    ctx: Context,
    app_id: str,
    group_id: str,
    profile: Optional[Dict[str, Any]] = None,
    dry_run: bool = True,
    confirmation: Optional[str] = None,
) -> dict:
    """Assign a group to an application. With provisioning enabled this CREATES accounts for every member.

    Defaults to a dry run that only shows the plan (app, group, member count). To execute,
    re-call with dry_run=False; the human is asked to approve. The built-in Everyone group is refused.

    Parameters:
        app_id (str, required): The application ID.
        group_id (str, required): The group ID.
        profile (dict, optional): App-specific assignment profile attributes.
        dry_run (bool): Default True. Set False only after the human reviewed the plan.
        confirmation (str, optional): Fallback for clients without approval prompts; must be 'CONFIRM'.
    """
    client = await get_okta_client(ctx.request_context.lifespan_context.okta_auth_manager)
    app, e1 = await _app_summary(client, app_id)
    group, e2 = await _group_summary(client, group_id)
    if e1 or e2:
        return {"error": e1 or e2}
    if group["is_everyone"]:
        return {"error": "Refusing to assign the built-in 'Everyone' group. Create a dedicated group instead."}

    conn, _, cerr = await client.get_default_provisioning_connection_for_application(app_id)
    prov = None if cerr else _dump(conn)
    plan = {"action": "assign_group_to_application", "app": app, "group": group, "profile": profile,
            "provisioning_connection": prov,
            "effect": f"Group '{group['name']}' ({group['member_count']} members) gets access to '{app['label']}'. "
                      "If provisioning is ENABLED, accounts are created for all members."}
    if dry_run:
        return {"dry_run": True, "plan": plan, "next_step": "Re-call with dry_run=False after the human approves."}

    blocked = await _confirm_write(ctx, f"Assign group '{group['name']}' ({group['member_count']} members) "
                                        f"to application '{app['label']}'?", confirmation, plan)
    if blocked:
        return blocked
    body = okta_models.ApplicationGroupAssignment(profile=profile) if profile else None
    _, _, err = await client.assign_group_to_application(app_id, group_id, body)
    out = _verified({"plan": plan}, err, await _group_assigned(client, app_id, group_id), True)
    if out.get("executed"):
        _audit("assign_group", app_id=app_id, group_id=group_id)
    return out


@mcp.tool()
@require_scopes("okta.apps.manage", error_return_type="dict")
@validate_ids("app_id", "group_id", error_return_type="dict")
@json_response
async def unassign_group_from_application(
    ctx: Context, app_id: str, group_id: str, dry_run: bool = True, confirmation: Optional[str] = None
) -> dict:
    """Remove a group's assignment from an application. With provisioning enabled this can DEPROVISION members.

    Defaults to a dry run. To execute, re-call with dry_run=False; the human must approve.
    """
    client = await get_okta_client(ctx.request_context.lifespan_context.okta_auth_manager)
    app, e1 = await _app_summary(client, app_id)
    group, e2 = await _group_summary(client, group_id)
    if e1 or e2:
        return {"error": e1 or e2}
    if group["is_everyone"]:
        return {"error": "Refusing to unassign the built-in 'Everyone' group via this tool."}
    plan = {"action": "unassign_group_from_application", "app": app, "group": group,
            "effect": f"Members of '{group['name']}' ({group['member_count']}) lose '{app['label']}' unless "
                      "assigned another way; downstream accounts may be deactivated."}
    if dry_run:
        return {"dry_run": True, "plan": plan, "next_step": "Re-call with dry_run=False after the human approves."}
    blocked = await _confirm_write(ctx, f"Remove group '{group['name']}' ({group['member_count']} members) "
                                        f"from '{app['label']}'? Members may lose access.", confirmation, plan)
    if blocked:
        return blocked
    _, _, err = await client.unassign_application_from_group(app_id, group_id)
    out = _verified({"plan": plan}, err, await _group_assigned(client, app_id, group_id), False)
    if out.get("executed"):
        _audit("unassign_group", app_id=app_id, group_id=group_id)
    return out


@mcp.tool()
@require_scopes("okta.apps.manage", error_return_type="dict")
@validate_ids("app_id", "user_id", error_return_type="dict")
@json_response
async def assign_user_to_application(
    ctx: Context, app_id: str, user_id: str, profile: Optional[Dict[str, Any]] = None,
    dry_run: bool = True, confirmation: Optional[str] = None,
) -> dict:
    """Assign a single user to an application. Defaults to a dry run; human approves to execute."""
    client = await get_okta_client(ctx.request_context.lifespan_context.okta_auth_manager)
    app, e1 = await _app_summary(client, app_id)
    user, _, uerr = await client.get_user(user_id)
    if e1 or uerr or user is None:
        return {"error": e1 or f"Could not load user {user_id}: {uerr}"}
    login = getattr(getattr(user, "profile", None), "login", None)
    plan = {"action": "assign_user_to_application", "app": app,
            "user": {"id": user_id, "login": login, "status": _enum_str(getattr(user, "status", None))}, "profile": profile}
    if dry_run:
        return {"dry_run": True, "plan": plan, "next_step": "Re-call with dry_run=False after the human approves."}
    blocked = await _confirm_write(ctx, f"Assign user {login} to '{app['label']}'?", confirmation, plan)
    if blocked:
        return blocked
    body = okta_models.AppUserAssignRequest(id=user_id, **({"profile": profile} if profile else {}))
    _, _, err = await client.assign_user_to_application(app_id, body)
    out = _verified({"plan": plan}, err, await _user_assigned(client, app_id, user_id), True)
    if out.get("executed"):
        _audit("assign_user", app_id=app_id, user_id=user_id)
    return out


@mcp.tool()
@require_scopes("okta.apps.manage", error_return_type="dict")
@validate_ids("app_id", "user_id", error_return_type="dict")
@json_response
async def unassign_user_from_application(
    ctx: Context, app_id: str, user_id: str, dry_run: bool = True, confirmation: Optional[str] = None
) -> dict:
    """Remove a single user from an application (may deprovision the downstream account). Dry run by default."""
    client = await get_okta_client(ctx.request_context.lifespan_context.okta_auth_manager)
    app, e1 = await _app_summary(client, app_id)
    user, _, uerr = await client.get_user(user_id)
    if e1 or uerr or user is None:
        return {"error": e1 or f"Could not load user {user_id}: {uerr}"}
    login = getattr(getattr(user, "profile", None), "login", None)
    plan = {"action": "unassign_user_from_application", "app": app, "user": {"id": user_id, "login": login},
            "effect": "User loses access; downstream account may be deactivated if provisioning is enabled."}
    if dry_run:
        return {"dry_run": True, "plan": plan, "next_step": "Re-call with dry_run=False after the human approves."}
    blocked = await _confirm_write(ctx, f"Remove user {login} from '{app['label']}'?", confirmation, plan)
    if blocked:
        return blocked
    _, _, err = await client.unassign_user_from_application(app_id, user_id)
    out = _verified({"plan": plan}, err, await _user_assigned(client, app_id, user_id), False)
    if out.get("executed"):
        _audit("unassign_user", app_id=app_id, user_id=user_id)
    return out


@mcp.tool()
@require_scopes("okta.apps.manage", error_return_type="dict")
@validate_ids("app_id", error_return_type="dict")
@json_response
async def set_provisioning_connection(
    ctx: Context, app_id: str, base_url: str, token: str, activate: bool = False,
    dry_run: bool = True, confirmation: Optional[str] = None,
) -> dict:
    """Set the SCIM/API token-based provisioning connection for an application.

    The token is never logged or echoed. It does pass through this chat, so prefer a short-lived or
    newly generated token and rotate it if the conversation is shared. By default the connection is
    saved but NOT activated (activate=False); activate separately with activate_provisioning_connection.

    Parameters:
        app_id (str, required): The application ID.
        base_url (str, required): The SCIM base URL (https only).
        token (str, required): The SCIM bearer token.
        activate (bool): Also activate the connection. Default False.
    """
    if not base_url.lower().startswith("https://"):
        return {"error": "base_url must start with https://"}
    client = await get_okta_client(ctx.request_context.lifespan_context.okta_auth_manager)
    app, e1 = await _app_summary(client, app_id)
    if e1:
        return {"error": e1}
    current, _, cerr = await client.get_default_provisioning_connection_for_application(app_id)
    plan = {"action": "set_provisioning_connection", "app": app, "base_url": base_url, "auth_scheme": "TOKEN",
            "token": "***REDACTED*** (provided)", "activate": activate,
            "current_connection": None if cerr else _dump(current)}
    if dry_run:
        return {"dry_run": True, "plan": plan, "next_step": "Re-call with dry_run=False after the human approves."}
    blocked = await _confirm_write(ctx, f"Set provisioning connection for '{app['label']}' to {base_url}"
                                        f"{' and ACTIVATE it' if activate else ''}?", confirmation, plan)
    if blocked:
        return blocked
    req = okta_models.UpdateDefaultProvisioningConnectionForApplicationRequest(
        actual_instance=okta_models.ProvisioningConnectionTokenRequest(
            base_url=base_url,
            profile=okta_models.ProvisioningConnectionTokenRequestProfile(auth_scheme="TOKEN", token=token),
        )
    )
    result, _, err = await client.update_default_provisioning_connection_for_application(
        app_id, req, activate=activate
    )
    if err:
        return {"error": _scrub_text(str(err), token)}
    _audit("set_provisioning_connection", app_id=app_id, base_url=base_url, activate=activate)
    return {"executed": True, "connection": _dump(result)}


def _scrub_text(text: str, secret: str) -> str:
    return text.replace(secret, "***REDACTED***") if secret else text


@mcp.tool()
@require_scopes("okta.apps.manage", error_return_type="dict")
@validate_ids("app_id", error_return_type="dict")
@json_response
async def activate_provisioning_connection(
    ctx: Context, app_id: str, dry_run: bool = True, confirmation: Optional[str] = None
) -> dict:
    """Activate the provisioning connection so Okta starts pushing to the downstream app. Dry run by default.

    Tip: run list_application_group_assignments first; activation acts on everyone already assigned.
    """
    client = await get_okta_client(ctx.request_context.lifespan_context.okta_auth_manager)
    app, e1 = await _app_summary(client, app_id)
    if e1:
        return {"error": e1}
    conn, _, cerr = await client.get_default_provisioning_connection_for_application(app_id)
    groups, _, _ = await client.list_application_group_assignments(app_id, limit=20)
    plan = {"action": "activate_provisioning_connection", "app": app,
            "current_connection": None if cerr else _dump(conn),
            "assigned_group_count_first_page": len(groups or []),
            "effect": "Okta begins provisioning to the downstream app for everyone already assigned."}
    if dry_run:
        return {"dry_run": True, "plan": plan, "next_step": "Re-call with dry_run=False after the human approves."}
    blocked = await _confirm_write(ctx, f"ACTIVATE provisioning for '{app['label']}'? Assigned users start syncing.",
                                   confirmation, plan)
    if blocked:
        return blocked
    _, _, err = await client.activate_default_provisioning_connection_for_application(app_id)
    if err:
        return {"error": str(err)}
    _audit("activate_provisioning", app_id=app_id)
    return {"executed": True, "plan": plan}


@mcp.tool()
@require_scopes("okta.apps.manage", error_return_type="dict")
@validate_ids("app_id", error_return_type="dict")
@json_response
async def deactivate_provisioning_connection(
    ctx: Context, app_id: str, dry_run: bool = True, confirmation: Optional[str] = None
) -> dict:
    """Deactivate the provisioning connection (stops pushes; use as a kill switch). Dry run by default."""
    client = await get_okta_client(ctx.request_context.lifespan_context.okta_auth_manager)
    app, e1 = await _app_summary(client, app_id)
    if e1:
        return {"error": e1}
    plan = {"action": "deactivate_provisioning_connection", "app": app,
            "effect": "Okta stops provisioning to the downstream app. Existing downstream accounts remain."}
    if dry_run:
        return {"dry_run": True, "plan": plan, "next_step": "Re-call with dry_run=False after the human approves."}
    blocked = await _confirm_write(ctx, f"DEACTIVATE provisioning for '{app['label']}'?", confirmation, plan)
    if blocked:
        return blocked
    _, _, err = await client.deactivate_default_provisioning_connection_for_application(app_id)
    if err:
        return {"error": str(err)}
    _audit("deactivate_provisioning", app_id=app_id)
    return {"executed": True, "plan": plan}
