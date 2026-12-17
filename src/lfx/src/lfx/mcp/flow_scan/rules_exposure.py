"""Rules about who can reach the flow, and about the Langflow server it runs on."""

from __future__ import annotations

from typing import TYPE_CHECKING

from lfx.mcp.flow_scan.component_roles import AGENT, GUARD, HITL, LLM, MEMORY
from lfx.mcp.flow_scan.findings import Finding

if TYPE_CHECKING:
    from lfx.mcp.flow_scan.context import ScanContext
    from lfx.mcp.flow_scan.flow_graph import FlowNode

# Every critical unauthenticated RCE and webhook bypass published so far is fixed by 1.10.3.
_CRITICAL_FLOOR = "1.10.3"
# Admin-only custom code, mandatory webhook keys and MCP API-key auth by default.
_SECURE_DEFAULTS = "1.13.2"
_SESSION_FIELDS = ("session_id",)
# Webhook runs default the session to the flow ID. The public playground, MCP calls, A2A contexts and
# event triggers each get their own session unless a component pins one.
_SHARED_BY_DEFAULT = "webhook"


def public_flow_runs_models(ctx: ScanContext) -> list[Finding]:
    if "public link" not in ctx.exposure or not ctx.graph.with_role(LLM):
        return []
    return [
        Finding(
            rule="public-flow",
            severity="medium",
            title="Anyone with the link can run this flow and its models",
            evidence="the flow is shared as a public playground",
            risk=(
                "Strangers can send any input, including prompt injections, and every message is a paid model "
                "call on your keys (denial of wallet)."
            ),
            fix=(
                "Make the flow private unless it must be public. If it stays public, keep "
                "LANGFLOW_PUBLIC_FLOW_RATE_LIMIT_PER_MINUTE low, set spending limits at the model provider, and "
                "give the flow no private data and no tools that act."
            ),
            refs=("LLM10", "LLM01", "AML.T0034", "AML.T0049"),
        )
    ]


def webhook_without_key(ctx: ScanContext) -> list[Finding]:
    if "webhook" not in ctx.exposure or ctx.config.get("webhook_auth_enable") is not False:
        return []
    if ctx.version_below(_SECURE_DEFAULTS) is False:
        return []
    return [
        Finding(
            rule="webhook-without-key",
            severity="high",
            title="The webhook runs the flow without an API key",
            evidence="webhook authentication is off on this server",
            risk="Anyone who learns the URL can run the flow, inject text into it and spend your model budget.",
            fix=(
                "Upgrade to 1.13.2 or later, where webhooks always need the owner's API key, or put a gateway "
                "that checks the sender in front of the webhook URL."
            ),
            refs=("LLM10", "LLM01", "AML.T0049", "CWE-306"),
        )
    ]


def _reads_history(ctx: ScanContext) -> list[FlowNode]:
    readers = list(ctx.graph.with_role(MEMORY))
    for agent in ctx.graph.with_role(AGENT):
        history = agent.value("n_messages")
        if isinstance(history, (int, float)) and history > 0:
            readers.append(agent)
    return readers


def _fixed_session(ctx: ScanContext, node: FlowNode) -> bool:
    """The component pins every run to one session ID typed into the flow."""
    for name in _SESSION_FIELDS:
        value = node.value(name)
        if isinstance(value, str) and value.strip() and not ctx.graph.inbound(node.id, name):
            return True
    return False


def shared_conversation_memory(ctx: ScanContext) -> list[Finding]:
    if not ctx.exposed:
        return []
    readers = _reads_history(ctx)
    if not readers:
        return []
    fixed = [node for node in ctx.graph.nodes.values() if _fixed_session(ctx, node)]
    if not fixed and _SHARED_BY_DEFAULT not in ctx.exposure:
        return []
    evidence = (
        f"session ID fixed to one value in {', '.join(sorted({n.name for n in fixed}))}"
        if fixed
        else "the session ID defaults to the flow ID"
    )
    return [
        Finding(
            rule="shared-conversation-memory",
            severity="high" if fixed else "medium",
            title="Callers can read each other's conversations",
            components=[node.ref() for node in {n.id: n for n in [*readers, *fixed]}.values()],
            field_name="session_id",
            evidence=evidence,
            risk=(
                "Chat history is grouped by session ID. When callers share one, the model can repeat one "
                "person's messages to another."
            ),
            fix=(
                "Leave session_id empty in the components and have the calling app send a unique, unguessable "
                "session_id per end user (never an email or a sequential number)."
            ),
            refs=("LLM02", "ASI06", "AML.T0092", "AML.T0085.002"),
        )
    ]


def no_guardrail_on_exposed_flow(ctx: ScanContext) -> list[Finding]:
    if not ctx.exposed or not ctx.graph.with_role(LLM):
        return []
    if ctx.graph.with_role(GUARD) or ctx.graph.with_role(HITL):
        return []
    return [
        Finding(
            rule="no-guardrail",
            severity="low",
            title="Outside input reaches the model with no check in between",
            evidence=f"exposed through {', '.join(ctx.exposure)}; no Guardrails or Human Input component",
            risk=(
                "Nothing screens prompt injections, jailbreaks or personal data before the model, or the "
                "answer before it leaves."
            ),
            fix=(
                "Add a Guardrails component on the input (and on the output for customer-facing flows). Treat it "
                "as one layer: classifiers miss attacks, so keep tools and data access minimal as well."
            ),
            refs=("LLM01", "LLM05", "ASI01", "AML.T0051"),
        )
    ]


def outdated_server(ctx: ScanContext) -> list[Finding]:
    if ctx.version_below(_CRITICAL_FLOOR):
        return [
            Finding(
                rule="outdated-langflow",
                severity="critical",
                title=f"Langflow {ctx.version} has known critical vulnerabilities",
                evidence=f"server version {ctx.version}, below {_CRITICAL_FLOOR}",
                risk=(
                    "Published flaws in older versions let unauthenticated attackers run code on the server "
                    "(for example CVE-2025-3248) and run flows through webhooks or MCP server settings."
                ),
                fix=f"Upgrade Langflow to the latest release, {_SECURE_DEFAULTS} at the very least.",
                refs=("LLM03", "ASI04", "AML.T0049", "CWE-1104"),
            )
        ]
    if ctx.version_below(_SECURE_DEFAULTS):
        return [
            Finding(
                rule="outdated-langflow",
                severity="high",
                title=f"Langflow {ctx.version} predates the secure defaults",
                evidence=f"server version {ctx.version}, below {_SECURE_DEFAULTS}",
                risk=(
                    "Before 1.13.2 any user could run custom code, webhooks could run without a key, and new MCP "
                    "projects had no authentication."
                ),
                fix="Upgrade Langflow to the latest release.",
                refs=("LLM03", "ASI04", "CWE-1104"),
            )
        ]
    return []


def custom_code_open_to_everyone(ctx: ScanContext) -> list[Finding]:
    config = ctx.config
    if config.get("allow_custom_components") is not True or config.get("custom_component_admin_only") is not False:
        return []
    return [
        Finding(
            rule="custom-code-open",
            severity="medium",
            title="Every user of this server can run their own Python code",
            evidence="custom components are allowed and not limited to admins",
            risk="Custom component code runs with the server's rights, so any account can reach other users' data.",
            fix="Set LANGFLOW_CUSTOM_COMPONENT_ADMIN_ONLY=true (the default since 1.13.2).",
            refs=("ASI05", "ASI03", "AML.T0050"),
        )
    ]


RULES = (
    public_flow_runs_models,
    webhook_without_key,
    shared_conversation_memory,
    no_guardrail_on_exposed_flow,
    outdated_server,
    custom_code_open_to_everyone,
)
