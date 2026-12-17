"""Exposure and server rules: who can reach the flow, shared memory, version and settings."""

from __future__ import annotations

from typing import Any

import pytest
from lfx.mcp.flow_scan.scanner import scan_flow

from tests.unit.mcp.flow_scan.flows import agent, chat_input, edge, field, flow, node


def findings(flow_json: dict[str, Any], rule: str, **scan: Any) -> list[dict[str, Any]]:
    return [finding for finding in scan_flow(flow_json, **scan)["findings"] if finding["rule"] == rule]


def chatbot(**settings: Any) -> dict[str, Any]:
    source, owner = chat_input(), agent()
    return flow([source, owner], [edge(source, owner, "input_value")], **settings)


def test_a_public_flow_with_a_model_is_flagged() -> None:
    assert findings(chatbot(access_type="PUBLIC"), "public-flow")
    assert findings(chatbot(), "public-flow") == []


def test_a_public_flow_without_a_model_is_not_flagged() -> None:
    assert findings(flow([chat_input()], access_type="PUBLIC"), "public-flow") == []


@pytest.mark.parametrize(
    ("version", "auth", "flagged"),
    [("1.12.0", False, True), (None, False, True), ("1.13.2", False, False), ("1.12.0", True, False)],
)
def test_webhook_without_key_needs_auth_off_on_an_old_server(version: str | None, *, auth: bool, flagged: bool) -> None:
    config = {"webhook_auth_enable": auth}

    assert bool(findings(chatbot(webhook=True), "webhook-without-key", version=version, config=config)) is flagged


def test_memory_is_shared_by_webhook_callers() -> None:
    [finding] = findings(chatbot(webhook=True), "shared-conversation-memory")

    assert finding["severity"] == "medium"
    assert finding["evidence"] == "the session ID defaults to the flow ID"


def test_a_fixed_session_id_is_high() -> None:
    source = node("ChatInput", class_name="ChatInput", template={"session_id": field("support-bot")})
    owner = agent()

    [finding] = findings(
        flow([source, owner], [edge(source, owner, "input_value")], mcp_enabled=True), "shared-conversation-memory"
    )

    assert finding["severity"] == "high"
    assert "fixed to one value" in finding["evidence"]


@pytest.mark.parametrize("settings", [{"mcp_enabled": True}, {"a2a_enabled": True}])
def test_mcp_and_a2a_callers_get_their_own_session_by_default(settings: dict[str, Any]) -> None:
    assert findings(chatbot(**settings), "shared-conversation-memory") == []


def test_a_fixed_session_id_on_a_public_flow_is_high() -> None:
    source = node("ChatInput", class_name="ChatInput", template={"session_id": field("lobby")})
    owner = agent()

    [finding] = findings(
        flow([source, owner], [edge(source, owner, "input_value")], access_type="PUBLIC"), "shared-conversation-memory"
    )

    assert finding["severity"] == "high"


def test_public_playground_visitors_do_not_share_memory() -> None:
    assert findings(chatbot(access_type="PUBLIC"), "shared-conversation-memory") == []


def test_an_agent_without_history_shares_no_memory() -> None:
    source, owner = chat_input(), agent(n_messages=0)

    assert (
        findings(
            flow([source, owner], [edge(source, owner, "input_value")], webhook=True), "shared-conversation-memory"
        )
        == []
    )


def test_no_guardrail_is_low_and_clears_with_a_guardrail_or_human_review() -> None:
    [finding] = findings(chatbot(access_type="PUBLIC"), "no-guardrail")
    guarded = chatbot(access_type="PUBLIC")
    guarded["data"]["nodes"].append(node("GuardrailValidatorV2", class_name="GuardrailValidatorV2Component"))

    assert finding["severity"] == "low"
    assert findings(guarded, "no-guardrail") == []
    assert findings(chatbot(), "no-guardrail") == []


@pytest.mark.parametrize(
    ("version", "severity"),
    [("1.9.0", "critical"), ("1.10.2", "critical"), ("1.10.3", "high"), ("1.13.1", "high"), ("1.13.2", None)],
)
def test_outdated_servers(version: str, severity: str | None) -> None:
    found = findings(chatbot(), "outdated-langflow", version=version)

    assert [finding["severity"] for finding in found] == ([severity] if severity else [])


def test_an_unknown_version_is_a_limit_not_a_finding() -> None:
    report = scan_flow(chatbot(), version="not-a-version")

    assert [f for f in report["findings"] if f["rule"] == "outdated-langflow"] == []
    assert report["server"]["version"] == "unknown"
    assert any("version is unknown" in limit for limit in report["limits"])


@pytest.mark.parametrize(
    ("config", "flagged"),
    [
        ({"allow_custom_components": True, "custom_component_admin_only": False}, True),
        ({"allow_custom_components": True, "custom_component_admin_only": True}, False),
        ({"allow_custom_components": False, "custom_component_admin_only": False}, False),
        ({}, False),
    ],
)
def test_custom_code_open_to_every_user(config: dict[str, Any], *, flagged: bool) -> None:
    assert bool(findings(chatbot(), "custom-code-open", config=config)) is flagged
