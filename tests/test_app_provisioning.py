# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2025-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Safety tests for app assignment / provisioning tools."""

import json
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import pytest

from okta_mcp_server.tools.app_provisioning import app_provisioning as ap

APP_ID = "0oa1234567890ABCDEF"
GROUP_ID = "00g1234567890ABCDEF"
USER_ID = "00u1234567890ABCDEF"
MOD = "okta_mcp_server.tools.app_provisioning.app_provisioning.get_okta_client"
SECRET = "super-secret-scim-token"


def _parse(result):
    return json.loads(result) if isinstance(result, str) else result


@pytest.fixture()
def client():
    c = AsyncMock()
    c.get_application.return_value = (NS(label="Acme", status="ACTIVE", sign_on_mode="SAML_2_0"), None, None)
    c.get_group.return_value = (NS(type="OKTA_GROUP", profile=NS(name="Eng")), None, None)
    c.list_group_users.return_value = ([object()] * 5, None, None)
    c.get_user.return_value = (NS(status="ACTIVE", profile=NS(login="a@b.com")), None, None)
    c.get_default_provisioning_connection_for_application.return_value = (None, None, None)
    c.list_application_group_assignments.return_value = ([], None, None)
    for name in ("assign_group_to_application", "unassign_application_from_group", "assign_user_to_application",
                 "unassign_user_from_application", "update_default_provisioning_connection_for_application",
                 "activate_default_provisioning_connection_for_application",
                 "deactivate_default_provisioning_connection_for_application"):
        getattr(c, name).return_value = (None, None, None)
    return c


WRITES = [
    ("assign_group_to_application", {"app_id": APP_ID, "group_id": GROUP_ID}, "assign_group_to_application"),
    ("unassign_group_from_application", {"app_id": APP_ID, "group_id": GROUP_ID}, "unassign_application_from_group"),
    ("assign_user_to_application", {"app_id": APP_ID, "user_id": USER_ID}, "assign_user_to_application"),
    ("unassign_user_from_application", {"app_id": APP_ID, "user_id": USER_ID}, "unassign_user_from_application"),
    ("set_provisioning_connection", {"app_id": APP_ID, "base_url": "https://x.example/scim", "token": SECRET},
     "update_default_provisioning_connection_for_application"),
    ("activate_provisioning_connection", {"app_id": APP_ID}, "activate_default_provisioning_connection_for_application"),
    ("deactivate_provisioning_connection", {"app_id": APP_ID}, "deactivate_default_provisioning_connection_for_application"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("tool,kwargs,sdk_call", WRITES)
async def test_dry_run_is_default_and_changes_nothing(tool, kwargs, sdk_call, client, ctx_elicit_accept_true):
    with patch(MOD, return_value=client):
        out = _parse(await getattr(ap, tool)(ctx=ctx_elicit_accept_true, **kwargs))
    assert out["dry_run"] is True
    getattr(client, sdk_call).assert_not_awaited()
    assert SECRET not in json.dumps(out)


@pytest.mark.asyncio
@pytest.mark.parametrize("tool,kwargs,sdk_call", WRITES)
async def test_declined_confirmation_changes_nothing(tool, kwargs, sdk_call, client, ctx_elicit_decline):
    with patch(MOD, return_value=client):
        await getattr(ap, tool)(ctx=ctx_elicit_decline, dry_run=False, **kwargs)
    getattr(client, sdk_call).assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("tool,kwargs,sdk_call", WRITES)
async def test_no_elicitation_without_confirm_word_changes_nothing(tool, kwargs, sdk_call, client, ctx_no_elicitation):
    with patch(MOD, return_value=client):
        out = _parse(await getattr(ap, tool)(ctx=ctx_no_elicitation, dry_run=False, **kwargs))
    getattr(client, sdk_call).assert_not_awaited()
    assert out.get("confirmation_required") is True


def _set_post_state(client, tool):
    """Make the verify-after-write lookups report the state each tool should produce."""
    assigned = (object(), None, None)
    missing = (None, None, "E0000007 Not found")
    client.get_application_user.return_value = assigned if tool == "assign_user_to_application" else missing
    client.get_application_group_assignment.return_value = (
        assigned if tool == "assign_group_to_application" else missing)


@pytest.mark.asyncio
@pytest.mark.parametrize("tool,kwargs,sdk_call", WRITES)
async def test_accepted_confirmation_executes_once(tool, kwargs, sdk_call, client, ctx_elicit_accept_true):
    _set_post_state(client, tool)
    with patch(MOD, return_value=client):
        out = _parse(await getattr(ap, tool)(ctx=ctx_elicit_accept_true, dry_run=False, **kwargs))
    getattr(client, sdk_call).assert_awaited_once()
    assert out["executed"] is True
    assert SECRET not in json.dumps(out)


@pytest.mark.asyncio
async def test_confirm_word_works_without_elicitation(client, ctx_no_elicitation):
    with patch(MOD, return_value=client):
        out = _parse(await ap.activate_provisioning_connection(
            ctx=ctx_no_elicitation, app_id=APP_ID, dry_run=False, confirmation="CONFIRM"))
    assert out["executed"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", ["assign_group_to_application", "unassign_group_from_application"])
async def test_everyone_group_is_refused(tool, client, ctx_elicit_accept_true):
    client.get_group.return_value = (NS(type="BUILT_IN", profile=NS(name="Everyone")), None, None)
    with patch(MOD, return_value=client):
        out = _parse(await getattr(ap, tool)(
            ctx=ctx_elicit_accept_true, app_id=APP_ID, group_id=GROUP_ID, dry_run=False))
    assert "Everyone" in out["error"]
    client.assign_group_to_application.assert_not_awaited()
    client.unassign_application_from_group.assert_not_awaited()


@pytest.mark.asyncio
async def test_http_base_url_rejected(client, ctx_elicit_accept_true):
    with patch(MOD, return_value=client):
        out = _parse(await ap.set_provisioning_connection(
            ctx=ctx_elicit_accept_true, app_id=APP_ID, base_url="http://x.example", token=SECRET, dry_run=False))
    assert "https" in out["error"]
    client.update_default_provisioning_connection_for_application.assert_not_awaited()


@pytest.mark.asyncio
async def test_token_scrubbed_from_error(client, ctx_elicit_accept_true):
    client.update_default_provisioning_connection_for_application.return_value = (None, None, f"bad token {SECRET}")
    with patch(MOD, return_value=client):
        out = _parse(await ap.set_provisioning_connection(
            ctx=ctx_elicit_accept_true, app_id=APP_ID, base_url="https://x.example/scim", token=SECRET,
            dry_run=False))
    assert SECRET not in json.dumps(out)


def test_scrub_redacts_secret_keys():
    assert ap._scrub({"profile": {"token": "x", "authScheme": "TOKEN"}}) == {
        "profile": {"token": "***REDACTED***", "authScheme": "TOKEN"}}


def test_all_tools_in_scope_registry():
    from okta_mcp_server.utils.scope_registry import TOOL_SCOPE_REGISTRY
    for tool, _, _ in WRITES:
        assert TOOL_SCOPE_REGISTRY[tool] == "okta.apps.manage"


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", ["assign_group_to_application", "unassign_group_from_application"])
async def test_everyone_refused_with_real_sdk_group_shape(tool, client, ctx_elicit_accept_true):
    """Regression: the SDK wraps group.profile (oneOf), so profile.name is missing."""
    import okta.models as m
    everyone = m.Group.from_dict({"id": GROUP_ID, "type": "BUILT_IN", "profile": {"name": "Everyone"}})
    client.get_group.return_value = (everyone, None, None)
    with patch(MOD, return_value=client):
        out = _parse(await getattr(ap, tool)(ctx=ctx_elicit_accept_true, app_id=APP_ID, group_id=GROUP_ID))
    assert "Everyone" in out["error"]


@pytest.mark.asyncio
async def test_real_sdk_group_name_is_read(client, ctx_elicit_accept_true):
    import okta.models as m
    grp = m.Group.from_dict({"id": GROUP_ID, "type": "OKTA_GROUP", "profile": {"name": "Eng"}})
    client.get_group.return_value = (grp, None, None)
    with patch(MOD, return_value=client):
        out = _parse(await ap.assign_group_to_application(ctx=ctx_elicit_accept_true, app_id=APP_ID, group_id=GROUP_ID))
    assert out["plan"]["group"]["name"] == "Eng"
    assert out["plan"]["group"]["type"] == "OKTA_GROUP"


@pytest.mark.asyncio
async def test_false_error_but_assignment_exists_reports_success(client, ctx_elicit_accept_true):
    """Regression: Okta returned 404 AppInstance though the user WAS assigned."""
    client.assign_user_to_application.return_value = (None, None, "E0000007 Not found (AppInstance)")
    client.get_application_user.return_value = (object(), None, None)
    with patch(MOD, return_value=client):
        out = _parse(await ap.assign_user_to_application(
            ctx=ctx_elicit_accept_true, app_id=APP_ID, user_id=USER_ID, dry_run=False))
    assert out["executed"] is True and out["verified"] is True
    assert "IS in effect" in out["warning"]


@pytest.mark.asyncio
async def test_real_failure_reported_as_not_executed(client, ctx_elicit_accept_true):
    client.assign_user_to_application.return_value = (None, None, "E0000001 boom")
    client.get_application_user.return_value = (None, None, "E0000007 Not found")
    with patch(MOD, return_value=client):
        out = _parse(await ap.assign_user_to_application(
            ctx=ctx_elicit_accept_true, app_id=APP_ID, user_id=USER_ID, dry_run=False))
    assert out["executed"] is False
    assert "boom" in out["error"]


@pytest.mark.asyncio
async def test_unverifiable_outcome_tells_caller_not_to_retry_blindly(client, ctx_elicit_accept_true):
    client.get_application_user.side_effect = RuntimeError("network")
    with patch(MOD, return_value=client):
        out = _parse(await ap.assign_user_to_application(
            ctx=ctx_elicit_accept_true, app_id=APP_ID, user_id=USER_ID, dry_run=False))
    assert out["executed"] is None
    assert "Re-check before retrying" in out["error"]


def test_enum_display_is_plain():
    import okta.models as m
    assert ap._enum_str(m.GroupType.BUILT_IN) == "BUILT_IN"
