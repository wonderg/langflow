"""Rules about what models and agents read, see and can send: the shape of the graph.

The central one is the "lethal trifecta": a model that reads content an attacker
can write, sees private data, and can send something out. Prompt injection has no
reliable fix, so a flow is safe only when no model holds all three at once.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from lfx.mcp.flow_scan.component_roles import (
    AGENT,
    CALLER_INPUT,
    CODE,
    FETCH,
    LLM,
    OUTBOUND,
    PRIVATE,
    SQL,
    UNTRUSTED,
    VECTOR,
)
from lfx.mcp.flow_scan.findings import Finding

if TYPE_CHECKING:
    from lfx.mcp.flow_scan.context import ScanContext
    from lfx.mcp.flow_scan.flow_graph import FlowNode

_INSTRUCTION_FIELDS = {"system_prompt", "system_message", "instructions", "format_instructions"}
_DANGEROUS_INPUTS = {"python_code", "code", "query", "sql_query", "url_input", "urls", "url", "curl_input"}
_INGEST_FIELDS = {"ingest_data", "input_df", "documents"}
_ITERATION_LIMIT = 30
_TOOL_LIMIT = 20
_GET_ONLY = {"url"}
_NAMES_SHOWN = 6
# Only the Agent component pauses for "Requires approval"; other agent types run gated tools anyway.
_APPROVING_AGENT = "agent"


def _untrusted(ctx: ScanContext, node: FlowNode) -> bool:
    """A caller's message counts as attacker input only when someone other than the owner can send it."""
    if UNTRUSTED not in node.roles:
        return False
    return CALLER_INPUT not in node.roles or ctx.exposed


def _names(nodes: list[FlowNode]) -> str:
    names = sorted({node.name for node in nodes})
    if len(names) > _NAMES_SHOWN:
        return f"{', '.join(names[:_NAMES_SHOWN])} and {len(names) - _NAMES_SHOWN} more"
    return ", ".join(names) or "-"


def _enabled_actions(node: FlowNode) -> list[str]:
    if not node.tool_actions:
        return [node.name]
    return [
        str(action.get("display_name") or action.get("name") or node.name)
        for action in node.tool_actions
        if action.get("status") is not False
    ]


def _unapproved_actions(node: FlowNode) -> list[str]:
    if not node.tool_actions:
        return [node.name]
    names = []
    for action in node.tool_actions:
        if action.get("status") is False:
            continue
        if not action.get("approval_actions"):
            names.append(str(action.get("display_name") or action.get("name") or node.name))
    return names


def _enforces_approval(agent: FlowNode) -> bool:
    return _APPROVING_AGENT in agent.keys


def _approval_gated(ctx: ScanContext, node: FlowNode) -> bool:
    """A tool whose every enabled action waits for a person: it cannot send anything on its own."""
    consumers = ctx.graph.tool_consumers(node.id)
    if not node.tool_actions or not consumers or not all(_enforces_approval(agent) for agent in consumers):
        return False
    return not _unapproved_actions(node)


def _with_their_tools(ctx: ScanContext, node_ids: set[str]) -> list[FlowNode]:
    """The nodes, plus the tools of the models among them: what a model calls shapes what it passes on."""
    found = {node_id: ctx.graph.nodes[node_id] for node_id in node_ids}
    for node_id in node_ids:
        if LLM in found[node_id].roles:
            for tool in ctx.graph.tool_closure(node_id):
                found.setdefault(tool.id, tool)
    return list(found.values())


def _legs(ctx: ScanContext, model: FlowNode) -> tuple[list[FlowNode], list[FlowNode], list[FlowNode]]:
    graph = ctx.graph
    upstream = _with_their_tools(ctx, graph.ancestors(model.id))
    tools = graph.tool_closure(model.id)
    downstream = _with_their_tools(ctx, graph.descendants(model.id))
    readers = [*upstream, *tools]
    untrusted = [node for node in readers if _untrusted(ctx, node)]
    private = [node for node in readers if PRIVATE in node.roles]
    if PRIVATE in model.roles:
        private.append(model)
    outbound = [
        node
        for node in [*tools, *downstream]
        if (OUTBOUND in node.roles or CODE in node.roles) and not _approval_gated(ctx, node)
    ]
    return untrusted, private, outbound


def lethal_trifecta(ctx: ScanContext) -> list[Finding]:
    findings = []
    seen: set[tuple[frozenset[str], frozenset[str], frozenset[str]]] = set()
    for model in ctx.graph.with_role(LLM):
        untrusted, private, outbound = _legs(ctx, model)
        if not (untrusted and private and outbound):
            continue
        key = (
            frozenset(n.id for n in untrusted),
            frozenset(n.id for n in private),
            frozenset(n.id for n in outbound),
        )
        if key in seen:
            continue
        seen.add(key)
        involved = {node.id: node for node in [model, *untrusted, *private, *outbound]}
        findings.append(
            Finding(
                rule="lethal-trifecta",
                severity="critical" if ctx.exposed else "high",
                title="One model reads untrusted content, sees private data and can send data out",
                components=[node.ref() for node in involved.values()],
                evidence=(
                    f"{model.name} reads {_names(untrusted)}; sees {_names(private)}; "
                    f"can send through {_names(outbound)}"
                ),
                risk=(
                    "Text an attacker controls (a web page, a document, a message) can instruct the model to "
                    "send the private data out through the outbound path. No prompt wording or classifier "
                    "reliably stops this."
                ),
                fix=(
                    "Break one leg: let one agent read untrusted content without private data or outbound "
                    "tools and pass only a summary on; fix the outbound URL or recipients; or require approval "
                    "on the outbound action. If the answer is shown in a UI that renders markdown images, that "
                    "is an outbound path too."
                ),
                refs=("LLM01", "LLM02", "LLM06", "ASI01", "ASI02", "AML.T0051.001", "AML.T0086"),
            )
        )
    return findings


def actions_without_approval(ctx: ScanContext) -> list[Finding]:
    findings = []
    for agent in ctx.graph.with_role(AGENT):
        unapproved: list[str] = []
        tools: list[FlowNode] = []
        for tool in ctx.graph.tools_of(agent.id):
            acts = OUTBOUND in tool.roles or CODE in tool.roles or SQL in tool.roles
            if not acts or tool.key in _GET_ONLY:
                continue
            names = _unapproved_actions(tool) if _enforces_approval(agent) else _enabled_actions(tool)
            if names:
                unapproved.extend(names)
                tools.append(tool)
        if not unapproved:
            continue
        untrusted, _, _ = _legs(ctx, agent)
        ignores = "" if _enforces_approval(agent) else f" ({agent.name} does not ask for approval)"
        findings.append(
            Finding(
                rule="actions-without-approval",
                severity="high" if untrusted else "medium",
                title="The agent can take actions without a person approving them",
                components=[agent.ref(), *[tool.ref() for tool in tools]],
                evidence=f"no approval on: {', '.join(sorted(set(unapproved))[:12])}{ignores}",
                risk=(
                    "A misread instruction or a prompt injection makes the agent send, change or delete "
                    "things on its own; there is no undo for a sent message or a deleted record."
                ),
                fix=(
                    "Open each tool's Actions table, turn on Requires approval for actions that send, change "
                    "or delete, and turn off actions the flow does not need. Only the Agent component pauses "
                    "for approval: replace other agent types with it, or add a Human Input step. Check that "
                    "approvals reach whoever runs the flow (Playground, API or MCP) before relying on them."
                ),
                refs=("LLM06", "ASI02", "ASI09", "AML.T0053", "AML.T0101"),
            )
        )
    return findings


def model_output_into_code(ctx: ScanContext) -> list[Finding]:
    findings = []
    graph = ctx.graph
    for target in graph.nodes.values():
        if not ({CODE, SQL, FETCH} & target.roles):
            continue
        for edge in graph.inbound(target.id):
            if edge.field_name not in _DANGEROUS_INPUTS:
                continue
            source = graph.nodes[edge.source]
            if LLM not in source.roles and not any(LLM in graph.nodes[a].roles for a in graph.ancestors(source.id)):
                continue
            findings.append(
                Finding(
                    rule="model-output-runs",
                    severity="critical" if ctx.exposed else "high",
                    title="Model output is used as code, a query or a URL",
                    components=[source.ref(), target.ref()],
                    field_name=edge.field_name,
                    evidence=f"{source.name} → {target.name}.{edge.field_name}",
                    risk=(
                        "Model output is untrusted input: whatever steered the model can turn this into "
                        "code execution, SQL injection or a request to an attacker's or an internal address."
                    ),
                    fix=(
                        "Do not pass model text straight into code, SQL or URLs. Let the model pick from fixed "
                        "options, validate the value against an allow-list, or use parameterized queries."
                    ),
                    refs=("LLM05", "ASI05", "AML.T0050", "AML.T0102", "CWE-94"),
                )
            )
    return findings


def untrusted_into_instructions(ctx: ScanContext) -> list[Finding]:
    findings = []
    graph = ctx.graph
    for model in graph.with_role(LLM):
        for edge in graph.inbound(model.id):
            if edge.field_name not in _INSTRUCTION_FIELDS:
                continue
            chain = [graph.nodes[edge.source], *[graph.nodes[a] for a in graph.ancestors(edge.source)]]
            sources = [node for node in chain if _untrusted(ctx, node)]
            if not sources:
                continue
            findings.append(
                Finding(
                    rule="untrusted-text-in-instructions",
                    severity="medium",
                    title="Outside text is placed in the model's instructions",
                    components=[model.ref(), *[node.ref() for node in sources]],
                    field_name=edge.field_name,
                    evidence=f"{_names(sources)} → {model.name}.{edge.field_name}",
                    risk=(
                        "The model gives its instructions the most weight, so text placed there can override "
                        "the rules you wrote and leak them."
                    ),
                    fix=(
                        "Keep the system prompt fixed. Pass outside content in the user message, inside clear "
                        "delimiters, and tell the model to treat it as data."
                    ),
                    refs=("LLM01", "LLM07", "ASI01", "AML.T0051", "AML.T0080"),
                )
            )
    return findings


def untrusted_into_knowledge(ctx: ScanContext) -> list[Finding]:
    findings = []
    graph = ctx.graph
    for store in graph.with_role(VECTOR):
        ingest = [edge for edge in graph.inbound(store.id) if edge.field_name in _INGEST_FIELDS]
        if not ingest:
            continue
        sources = []
        for edge in ingest:
            chain = [graph.nodes[edge.source], *[graph.nodes[a] for a in graph.ancestors(edge.source)]]
            sources.extend(node for node in chain if _untrusted(ctx, node) and PRIVATE not in node.roles)
        if not sources:
            continue
        findings.append(
            Finding(
                rule="untrusted-content-indexed",
                severity="medium",
                title="Content from outside is written into a knowledge base",
                components=[store.ref(), *[node.ref() for node in sources]],
                evidence=f"{_names(sources)} → {store.name}",
                risk=(
                    "A handful of planted documents is enough to steer what the model answers or does for "
                    "everyone who later searches this base (RAG poisoning)."
                ),
                fix=(
                    "Index only reviewed sources, record where each document came from, and keep content "
                    "from users or the web in a separate collection from trusted documents."
                ),
                refs=("LLM04", "LLM08", "ASI06", "AML.T0070"),
            )
        )
    return findings


def agent_limits(ctx: ScanContext) -> list[Finding]:
    findings = []
    for agent in ctx.graph.with_role(AGENT):
        iterations = agent.value("max_iterations")
        tool_count = len(ctx.graph.tools_of(agent.id))
        problems = []
        if isinstance(iterations, (int, float)) and iterations > _ITERATION_LIMIT:
            problems.append(f"max_iterations {int(iterations)}")
        if tool_count > _TOOL_LIMIT:
            problems.append(f"{tool_count} tools")
        if not problems:
            continue
        findings.append(
            Finding(
                rule="agent-limits",
                severity="low",
                title="The agent has a large budget or many tools",
                components=[agent.ref()],
                evidence=", ".join(problems),
                risk=(
                    "Each step is a paid model call, and a loop or an injection can burn the budget; every "
                    "extra tool is something an injection can call."
                ),
                fix="Keep max_iterations near the default (15) and give the agent only the tools this task needs.",
                refs=("LLM06", "LLM10", "ASI02", "AML.T0034.002"),
            )
        )
    return findings


RULES = (
    lethal_trifecta,
    actions_without_approval,
    model_output_into_code,
    untrusted_into_instructions,
    untrusted_into_knowledge,
    agent_limits,
)
