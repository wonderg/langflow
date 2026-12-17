"""Component rules: code execution, generated code and SQL, files, secrets loaders, remote tools."""

from __future__ import annotations

from typing import Any

import pytest
from lfx.mcp.flow_scan.scanner import scan_flow

from tests.unit.mcp.flow_scan.flows import agent, chat_input, edge, field, flow, node, tool_edge


def findings(flow_json: dict[str, Any], rule: str, **scan: Any) -> list[dict[str, Any]]:
    return [finding for finding in scan_flow(flow_json, **scan)["findings"] if finding["rule"] == rule]


def repl() -> dict[str, Any]:
    return node("PythonREPLComponent", class_name="PythonREPLComponent", name="Python REPL")


def test_an_interpreter_is_high_and_critical_when_an_exposed_agent_drives_it() -> None:
    owner, tool = agent(), repl()

    [private] = findings(flow([owner, tool], [tool_edge(tool, owner)]), "code-runs-on-server")
    [public] = findings(flow([owner, tool], [tool_edge(tool, owner)], access_type="PUBLIC"), "code-runs-on-server")

    assert private["severity"] == "high"
    assert private["evidence"] == "an agent decides what code to run"
    assert public["severity"] == "critical"


def test_edited_component_code_is_flagged_and_stock_code_is_not() -> None:
    edited = node("Parser", class_name="ParserComponent", edited=True)

    [finding] = findings(flow([edited]), "custom-component-code")

    assert finding["severity"] == "medium"
    assert findings(flow([node("Parser", class_name="ParserComponent")]), "custom-component-code") == []


@pytest.mark.parametrize(("allow", "flagged"), [(True, True), (False, False)])
def test_csv_agent_follows_allow_dangerous_code(*, allow: bool, flagged: bool) -> None:
    csv_agent = node("CSVAgent", class_name="CSVAgentComponent", template={"allow_dangerous_code": field(allow)})

    assert bool(findings(flow([csv_agent]), "model-writes-code")) is flagged


@pytest.mark.parametrize(
    ("version", "severity"),
    [("1.10.2", "critical"), ("1.10.3", "medium"), ("1.15.0", "medium"), (None, "high")],
)
def test_smart_transform_severity_depends_on_the_server_version(version: str | None, severity: str) -> None:
    transform = node("Smart Transform", class_name="LambdaFilterComponent", name="Smart Transform")

    [finding] = findings(flow([transform]), "model-writes-code", version=version)

    assert finding["severity"] == severity


@pytest.mark.parametrize(
    ("type_name", "class_name"),
    [
        ("CodeActAgentSmolagents", "CodeActAgentSmolagents"),
        ("Cuga", "CugaComponent"),
        ("OpenDsStarAgent", "OpenDsStarAgent"),
        ("ext:toolguard:PoliciesComponent@official", "PoliciesComponent"),
        ("PythonCodeStructuredTool", "PythonCodeStructuredTool"),
    ],
)
def test_every_component_on_langflows_code_execution_list_is_flagged(type_name: str, class_name: str) -> None:
    assert findings(flow([node(type_name, class_name=class_name)], access_type="PUBLIC"), "code-runs-on-server")


def test_the_json_agent_does_not_run_code() -> None:
    json_agent = node("JsonAgent", class_name="JsonAgentComponent")

    report = scan_flow(flow([json_agent]))

    assert {f["rule"] for f in report["findings"]} & {"model-writes-code", "code-runs-on-server"} == set()


def test_a_custom_component_is_flagged() -> None:
    assert findings(flow([node("CustomComponent", class_name="CustomComponent")]), "custom-component-code")


def test_sql_used_as_an_agent_tool_is_flagged() -> None:
    owner, sql = agent(), node("SQLComponent", class_name="SQLComponent", name="SQL Database")

    assert findings(flow([owner, sql], [tool_edge(sql, owner)]), "model-writes-sql")
    assert findings(flow([sql]), "model-writes-sql") == []


def test_dotenv_is_flagged() -> None:
    assert findings(flow([node("Dotenv", class_name="DotenvComponent")]), "secrets-loaded-into-process")


@pytest.mark.parametrize(
    ("read_only", "settings", "severity"),
    [(True, {}, "low"), (False, {}, "medium"), (False, {"access_type": "PUBLIC"}, "high")],
)
def test_file_system_tool_severity_follows_write_access_and_exposure(
    *, read_only: bool, settings: dict[str, Any], severity: str
) -> None:
    files = node("FileSystemTool", class_name="FileSystemToolComponent", template={"read_only": field(read_only)})

    [finding] = findings(flow([files], **settings), "agent-file-system-access")

    assert finding["severity"] == severity


def test_file_system_tool_is_writable_when_the_setting_is_missing() -> None:
    files = node("FileSystemTool", class_name="FileSystemToolComponent")

    [finding] = findings(flow([files]), "agent-file-system-access")

    assert finding["evidence"] == "can write and delete files in its workspace"


def test_saving_files_from_outside_input_is_flagged_only_on_exposed_flows() -> None:
    saver = node("SaveToFile", class_name="SaveToFileComponent")

    assert findings(flow([saver]), "writes-files-from-outside-input") == []
    assert findings(flow([saver], access_type="PUBLIC"), "writes-files-from-outside-input")


@pytest.mark.parametrize(("verify", "severity"), [(True, "medium"), (False, "high")])
def test_mcp_tools_severity_follows_tls_verification(*, verify: bool, severity: str) -> None:
    tools = node("MCPTools", class_name="MCPToolsComponent", template={"verify_ssl": field(verify)})

    [finding] = findings(flow([tools]), "mcp-server-tools")

    assert finding["severity"] == severity


def test_remote_agents_are_flagged() -> None:
    assert findings(flow([node("A2AAgent", class_name="A2AAgentComponent")]), "remote-agent")


def test_chat_input_into_the_interpreter_counts_as_reachable() -> None:
    source, tool = chat_input(), repl()

    [finding] = findings(flow([source, tool], [edge(source, tool, "python_code")], webhook=True), "code-runs-on-server")

    assert finding["severity"] == "critical"
    assert finding["evidence"] == "its code is set in the flow"
