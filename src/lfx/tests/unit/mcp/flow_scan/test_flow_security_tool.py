"""The MCP surface: scan_flow_security, the security_review prompt and the checklist resource."""

from __future__ import annotations

from contextlib import asynccontextmanager

import pytest
from lfx.mcp.client import LangflowAPIError
from lfx.mcp.server import client_scope, mcp
from lfx.mcp.tools._common import ToolCallError, ToolInputError
from mcp.shared.memory import create_connected_server_and_client_session

from tests.unit.mcp.fake_langflow import FakeLangflow
from tests.unit.mcp.flow_scan.flows import FLOW_ID, agent, flow, gmail_send, tool_edge, vector_store, web_search

FLOW_PATH = f"/flows/{FLOW_ID}"


@pytest.fixture(autouse=True)
def _no_telemetry(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DO_NOT_TRACK", "true")


def risky_flow() -> dict:
    owner, search, docs, mail = agent(), web_search(), vector_store(), gmail_send()
    return flow(
        [owner, search, docs, mail],
        [tool_edge(search, owner), tool_edge(docs, owner), tool_edge(mail, owner)],
    )


@pytest.fixture
def fake() -> FakeLangflow:
    return FakeLangflow()


async def test_scan_reads_the_flow_the_version_and_the_settings(fake: FakeLangflow) -> None:
    from lfx.mcp.tools.flow_security import scan_flow_security

    fake.on("GET", FLOW_PATH, risky_flow())
    fake.on("GET", "/version", {"version": "1.10.0"})
    fake.on("GET", "/config", {"allow_custom_components": True, "custom_component_admin_only": False})

    async with client_scope(fake):
        report = await scan_flow_security(FLOW_ID.upper())

    rules = {finding["rule"] for finding in report["findings"]}
    assert {"lethal-trifecta", "outdated-langflow", "custom-code-open"} <= rules
    assert report["server"] == {"version": "1.10.0"}
    assert [request.method for request in fake.requests] == ["GET", "GET", "GET"]


async def test_scan_still_runs_when_the_server_hides_its_version_and_settings(fake: FakeLangflow) -> None:
    from lfx.mcp.tools.flow_security import scan_flow_security

    fake.on("GET", FLOW_PATH, risky_flow())
    fake.on("GET", "/config", LangflowAPIError("GET /config failed (500)", status_code=500, detail="boom"))

    async with client_scope(fake):
        report = await scan_flow_security(FLOW_ID)

    assert report["server"] == {"version": "unknown"}
    assert any(finding["rule"] == "lethal-trifecta" for finding in report["findings"])


async def test_scan_still_runs_when_a_server_answer_is_not_json(fake: FakeLangflow) -> None:
    from lfx.mcp.tools.flow_security import scan_flow_security

    def not_json(_request: object) -> None:
        msg = "Expecting value: line 1 column 1"
        raise ValueError(msg)

    fake.on("GET", FLOW_PATH, risky_flow())
    fake.on("GET", "/version", not_json)

    async with client_scope(fake):
        report = await scan_flow_security(FLOW_ID)

    assert report["server"] == {"version": "unknown"}


async def test_scan_explains_a_missing_flow(fake: FakeLangflow) -> None:
    from lfx.mcp.tools.flow_security import scan_flow_security

    async with client_scope(fake):
        with pytest.raises(ToolCallError, match="Flow not found"):
            await scan_flow_security(FLOW_ID)


async def test_scan_rejects_an_id_that_is_not_a_uuid(fake: FakeLangflow) -> None:
    from lfx.mcp.tools.flow_security import scan_flow_security

    async with client_scope(fake):
        with pytest.raises(ToolInputError, match="flow_id must be a UUID"):
            await scan_flow_security("../flows/other")

    assert fake.requests == []


def test_scan_is_a_read_only_core_tool() -> None:
    from lfx.mcp.tool_meta import TOOL_META

    meta = TOOL_META["scan_flow_security"]

    assert meta.toolset == "core"
    assert meta.read_only
    assert not meta.destructive
    assert not meta.open_world


@asynccontextmanager
async def connected(fake: FakeLangflow):
    async with client_scope(fake), create_connected_server_and_client_session(mcp) as session:
        yield session


async def test_the_tool_works_through_a_real_mcp_session(fake: FakeLangflow) -> None:
    fake.on("GET", FLOW_PATH, risky_flow())

    async with connected(fake) as session:
        result = await session.call_tool("scan_flow_security", {"flow_id": FLOW_ID})
        bad = await session.call_tool("scan_flow_security", {"flow_id": "not-a-uuid"})

    assert not result.isError
    assert result.structuredContent is not None
    assert result.structuredContent["summary"]["high"] >= 1
    assert bad.isError


async def test_the_review_prompt_targets_a_flow_or_the_one_on_screen(fake: FakeLangflow) -> None:
    async with connected(fake) as session:
        prompts = (await session.list_prompts()).prompts
        aimed = await session.get_prompt("security_review", {"flow_id": FLOW_ID})
        open_flow = await session.get_prompt("security_review", {})

    [prompt] = [p for p in prompts if p.name == "security_review"]
    assert [argument.name for argument in prompt.arguments or []] == ["flow_id"]
    aimed_text = aimed.messages[0].content.text
    assert f"Use flow ID {FLOW_ID}." in aimed_text
    assert "Change nothing until the user says" in aimed_text
    assert "get_open_flows" in open_flow.messages[0].content.text


async def test_the_checklist_resource_is_served_as_markdown(fake: FakeLangflow) -> None:
    async with connected(fake) as session:
        resources = (await session.list_resources()).resources
        content = await session.read_resource("langflow://security/checklist")

    [resource] = [r for r in resources if str(r.uri) == "langflow://security/checklist"]
    assert resource.mimeType == "text/markdown"
    text = content.contents[0].text
    assert text.startswith("# Langflow flow security checklist")
    assert "Requires approval" in text
