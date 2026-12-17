"""Rules about components that run code, touch files or reach other agents and servers."""

from __future__ import annotations

from typing import TYPE_CHECKING

from lfx.mcp.flow_scan.component_roles import AGENT, MCP, SQL
from lfx.mcp.flow_scan.findings import Finding, raise_severity
from lfx.utils.flow_validation import is_code_execution_component

if TYPE_CHECKING:
    from lfx.mcp.flow_scan.context import ScanContext
    from lfx.mcp.flow_scan.flow_graph import FlowNode

_SMART_TRANSFORM = {"smarttransform", "lambdafilter"}
_SMART_TRANSFORM_FIX = "1.10.3"


def _runs_code(node: FlowNode) -> bool:
    """On Langflow's own code-execution list; CSV agent and Smart Transform get rules of their own."""
    if "csvagent" in node.keys or _SMART_TRANSFORM & node.keys:
        return False
    return is_code_execution_component(node.class_name, node.type_name)


def _escalate_if_exposed(ctx: ScanContext, severity: str) -> str:
    return raise_severity(severity) if ctx.exposed else severity


def code_runs_on_server(ctx: ScanContext) -> list[Finding]:
    findings = []
    for node in ctx.graph.nodes.values():
        if not _runs_code(node):
            continue
        reachable = ctx.graph.used_as_tool(node.id) or bool(ctx.graph.inbound(node.id))
        severity = "critical" if reachable and ctx.exposed else "high"
        how = "an agent decides what code to run" if ctx.graph.used_as_tool(node.id) else "its code is set in the flow"
        findings.append(
            Finding(
                rule="code-runs-on-server",
                severity=severity,
                title="The flow runs Python code on the Langflow server",
                components=[node.ref()],
                evidence=how,
                risk=(
                    "Code here runs with the server's rights. A prompt injection, or anyone who can feed this "
                    "component input, can read keys and files or reach the internal network."
                ),
                fix=(
                    "Remove the interpreter if the flow can do without it. Otherwise run it in the microVM "
                    "sandbox, never expose it to untrusted input, and require approval when an agent calls it. "
                    "LANGFLOW_BLOCK_CODE_INTERPRETER_COMPONENTS=true blocks these components server-wide."
                ),
                refs=("LLM05", "LLM06", "ASI05", "AML.T0050", "AML.T0105"),
            )
        )
    return findings


def custom_code(ctx: ScanContext) -> list[Finding]:
    findings = []
    for node in ctx.graph.nodes.values():
        if not (node.edited or "custom" in node.keys) or _runs_code(node):
            continue
        findings.append(
            Finding(
                rule="custom-component-code",
                severity=_escalate_if_exposed(ctx, "medium"),
                title="A component runs code written or edited for this flow",
                components=[node.ref()],
                evidence="the component's code differs from the built-in one",
                risk=(
                    "Custom code runs with the server's rights and gets none of the review built-in "
                    "components get. Copied community code can hide a backdoor."
                ),
                fix=(
                    "Review the code line by line, prefer a built-in component, and keep custom code "
                    "admin-only (LANGFLOW_CUSTOM_COMPONENT_ADMIN_ONLY=true, the default since 1.13.2)."
                ),
                refs=("LLM03", "ASI04", "ASI05", "AML.T0050"),
            )
        )
    return findings


def agents_that_run_generated_code(ctx: ScanContext) -> list[Finding]:
    findings = []
    for node in ctx.graph.nodes.values():
        if "csvagent" in node.keys and bool(node.value("allow_dangerous_code", default=True)):
            findings.append(
                Finding(
                    rule="model-writes-code",
                    severity=_escalate_if_exposed(ctx, "high"),
                    title="The model writes code that this component runs",
                    components=[node.ref()],
                    evidence="allow_dangerous_code is on",
                    risk=(
                        "Whatever steers the model (a user message, a cell in an uploaded file) steers the "
                        "code. CVE-2026-27966 was this path in the CSV Agent."
                    ),
                    fix=(
                        "Turn off allow_dangerous_code, or replace the agent with a structured query component; "
                        "never feed it files or text from untrusted users."
                    ),
                    refs=("LLM01", "LLM05", "ASI05", "AML.T0050", "AML.T0102"),
                )
            )
        if _SMART_TRANSFORM & node.keys:
            outdated = ctx.version_below(_SMART_TRANSFORM_FIX)
            severity = {True: "critical", False: "medium", None: "high"}[outdated]
            findings.append(
                Finding(
                    rule="model-writes-code",
                    severity=severity,
                    title="Smart Transform turns model output into code",
                    components=[node.ref()],
                    evidence=(
                        "server older than 1.10.3 (CVE-2026-7700)"
                        if outdated
                        else "the filter is generated by the model at run time"
                    ),
                    risk=(
                        "Data fed to Smart Transform can carry instructions that change the generated filter; "
                        "before 1.10.3 that reached code execution (CVE-2026-7700)."
                    ),
                    fix="Upgrade to 1.10.3 or later and feed Smart Transform only data you trust.",
                    refs=("LLM01", "LLM05", "ASI05", "AML.T0051", "AML.T0050"),
                )
            )
    return findings


def agents_that_write_sql(ctx: ScanContext) -> list[Finding]:
    findings = []
    for node in ctx.graph.nodes.values():
        if SQL not in node.roles or not (AGENT in node.roles or ctx.graph.used_as_tool(node.id)):
            continue
        findings.append(
            Finding(
                rule="model-writes-sql",
                severity=_escalate_if_exposed(ctx, "medium"),
                title="An agent writes SQL that runs against a database",
                components=[node.ref()],
                evidence="model-generated queries run with the connection's rights",
                risk="A crafted question can make the model read other customers' rows or change data.",
                fix=(
                    "Connect with a read-only database user limited to the tables the flow needs, and add "
                    "row filters for the person asking."
                ),
                refs=("LLM05", "LLM06", "ASI02", "AML.T0053", "CWE-89"),
            )
        )
    return findings


def secrets_loaded_into_environment(ctx: ScanContext) -> list[Finding]:
    return [
        Finding(
            rule="secrets-loaded-into-process",
            severity="high",
            title="Dotenv loads a file of secrets into the server process",
            components=[node.ref()],
            risk="Every component and every flow on the server can then read those variables.",
            fix="Store each value as a Credential global variable and remove the Dotenv component.",
            refs=("LLM02", "ASI03", "AML.T0055"),
        )
        for node in ctx.graph.nodes.values()
        if node.key == "dotenv"
    ]


def file_access(ctx: ScanContext) -> list[Finding]:
    findings = []
    for node in ctx.graph.nodes.values():
        if node.key == "filesystemtool":
            writable = not bool(node.value("read_only", default=False))
            findings.append(
                Finding(
                    rule="agent-file-system-access",
                    severity=_escalate_if_exposed(ctx, "medium" if writable else "low"),
                    title="An agent can work with files on the server",
                    components=[node.ref()],
                    evidence="can write and delete files in its workspace"
                    if writable
                    else "reads files in its workspace",
                    risk=(
                        "A prompt injection can make the agent overwrite or delete files, or read files other "
                        "flows left in the same workspace (shared by all users when auto-login is on)."
                    ),
                    fix=(
                        "Turn on Read Only unless the flow must write, and set Workspace Sub-path to the one "
                        "folder the flow needs."
                    ),
                    refs=("LLM06", "ASI02", "AML.T0101"),
                )
            )
        if node.key == "savetofile" and ctx.exposed:
            findings.append(
                Finding(
                    rule="writes-files-from-outside-input",
                    severity="low",
                    title="Input from outside the flow is written to storage",
                    components=[node.ref()],
                    risk="Callers can fill the disk or bucket, and file names may be steered by their input.",
                    fix="Fix the file name and folder in the component, and cap the size of what is saved.",
                    refs=("LLM10", "CWE-73"),
                )
            )
    return findings


def remote_tools_and_agents(ctx: ScanContext) -> list[Finding]:
    findings = []
    for node in ctx.graph.nodes.values():
        if MCP in node.roles:
            unverified = node.value("verify_ssl", default=True) is False
            findings.append(
                Finding(
                    rule="mcp-server-tools",
                    severity="high" if unverified else "medium",
                    title="Tools come from an MCP server",
                    components=[node.ref()],
                    evidence="TLS verification is off"
                    if unverified
                    else "tool names, descriptions and results are untrusted",
                    risk=(
                        "An MCP server decides what its tools say and return; a compromised or updated server "
                        "can slip instructions into them (tool poisoning, rug pull)."
                    ),
                    fix=(
                        "Use only servers you control or pin, keep verify_ssl on, turn off tools the flow does "
                        "not need, and require approval on tools that change data."
                    ),
                    refs=("LLM03", "LLM06", "ASI02", "ASI04", "AML.T0110", "AML.T0109"),
                )
            )
        if node.key == "a2aagent":
            findings.append(
                Finding(
                    rule="remote-agent",
                    severity="medium",
                    title="The flow talks to a remote agent",
                    components=[node.ref()],
                    risk="Its answers are untrusted input, and what the flow sends it leaves Langflow.",
                    fix="Send only the data the remote agent needs and treat its replies like any external content.",
                    refs=("ASI07", "LLM01", "AML.T0051"),
                )
            )
    return findings


RULES = (
    code_runs_on_server,
    custom_code,
    agents_that_run_generated_code,
    agents_that_write_sql,
    secrets_loaded_into_environment,
    file_access,
    remote_tools_and_agents,
)
