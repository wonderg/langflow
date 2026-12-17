"""Run every security rule over one flow and shape the report an agent reads.

The scan is static: it reads the saved flow and, when given, the server's
version and public config. It never runs the flow or calls a model.
"""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING, Any

from lfx.log.logger import logger
from lfx.mcp.flow_scan import rules_components, rules_data, rules_exposure, rules_graph
from lfx.mcp.flow_scan.checklist import KNOWLEDGE_AS_OF, PROMPT_CHECKS
from lfx.mcp.flow_scan.component_roles import LLM
from lfx.mcp.flow_scan.context import ScanContext, server_version, version_unmapped
from lfx.mcp.flow_scan.detectors import field_text, redact_sensitive_text
from lfx.mcp.flow_scan.findings import SEVERITIES, Finding, severity_rank
from lfx.mcp.flow_scan.flow_graph import FlowGraph

if TYPE_CHECKING:
    from collections.abc import Callable

MAX_FINDINGS = 60
MAX_PROMPTS = 12
PROMPT_EXCERPT_CHARS = 400
_PROMPT_FIELDS = ("system_prompt", "system_message", "instructions", "template", "prompt")

RULES: tuple[Callable[[ScanContext], list[Finding]], ...] = (
    *rules_graph.RULES,
    *rules_components.RULES,
    *rules_data.RULES,
    *rules_exposure.RULES,
)

NEXT_STEPS = (
    "Tell the user the verdict first: the count of critical and high findings, then each finding in plain words "
    "(where, what can happen, the fix).",
    "Review each entry of prompts_to_review against prompt_checks: a static scan cannot judge what a prompt "
    "asks for. The langflow://security/checklist resource has the full checklist and fixes.",
    "Offer the fixes and wait. Change nothing until the user says which fixes to apply.",
    "Before the first change, call save_flow_version so the user can undo it with restore_flow_version.",
    "After the changes, run scan_flow_security again and show which findings are gone.",
)
LIMITS = (
    "Static scan of the saved flow: it does not run the flow, read the data it fetches, or inspect the services "
    "and MCP servers it calls.",
    "Prompt injection has no complete fix; a clean scan lowers the risk but does not prove a flow safe.",
    "Server checks read only the version and the public settings; reverse proxy, network and database setup are "
    "not visible.",
    "Chat Output is not counted as a way out, yet the Playground shows images from remote URLs in markdown "
    "answers, so a model can leak data in an image link.",
)


def _safe_ref(ref: dict[str, str]) -> dict[str, str]:
    """Names are typed by people and can hold what the scan masks elsewhere."""
    return {**ref, "name": redact_sensitive_text(ref["name"])}


def _safe_finding(finding: Finding) -> dict[str, Any]:
    result = finding.to_dict()
    if "evidence" in result:
        result["evidence"] = redact_sensitive_text(result["evidence"])
    if "components" in result:
        result["components"] = [_safe_ref(ref) for ref in result["components"]]
    return result


def _prompts_to_review(graph: FlowGraph) -> list[dict[str, Any]]:
    prompts = []
    for node in graph.nodes.values():
        if LLM not in node.roles and "prompt" not in node.key:
            continue
        for name in _PROMPT_FIELDS:
            text = field_text(node.value(name, ""))
            if not text.strip():
                continue
            # Redact the whole text first: a cut made before it can split a secret its pattern then misses.
            excerpt = redact_sensitive_text(text)[:PROMPT_EXCERPT_CHARS]
            prompts.append({"component": _safe_ref(node.ref()), "field": name, "chars": len(text), "excerpt": excerpt})
            if len(prompts) >= MAX_PROMPTS:
                return prompts
    return prompts


def _run_rules(ctx: ScanContext) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    failed: list[str] = []
    for rule in RULES:
        try:
            findings.extend(rule(ctx))
        except Exception as exc:  # noqa: BLE001 - one broken rule must not hide what the others found
            name = getattr(rule, "__name__", repr(rule))
            logger.debug("Security rule %s failed: %r", name, exc)
            failed.append(name)
    findings.sort(key=lambda finding: (severity_rank(finding.severity), finding.rule))
    return findings, failed


def scan_flow(
    flow: dict[str, Any],
    *,
    version: str | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Scan a flow as returned by ``GET /api/v1/flows/{id}`` and return the report."""
    graph = FlowGraph(flow)
    parsed_version = server_version(version)
    ctx = ScanContext(graph=graph, exposure=graph.exposure(), version=parsed_version, config=config or {})
    findings, failed = _run_rules(ctx)
    counts = Counter(finding.severity for finding in findings)
    limits: list[str] = list(LIMITS)
    if version_unmapped(version):
        limits.append(
            "The server reports a langflow-base version (0.x), which does not map to a Langflow release, so known "
            "Langflow vulnerabilities were not checked."
        )
    elif parsed_version is None:
        limits.append("The server version is unknown, so known Langflow vulnerabilities were not checked.")
    if failed:
        limits.append(f"These checks failed on this flow and were skipped: {', '.join(failed)}.")
    report: dict[str, Any] = {
        "flow": {
            "id": graph.flow_id,
            "name": redact_sensitive_text(graph.flow_name),
            "components": len(graph.nodes),
            "connections": len(graph.edges),
            "exposure": ctx.exposure or ["owner only"],
        },
        "server": {"version": str(parsed_version) if parsed_version else "unknown"},
        "summary": {**{severity: counts.get(severity, 0) for severity in SEVERITIES}, "total": len(findings)},
        "findings": [_safe_finding(finding) for finding in findings[:MAX_FINDINGS]],
        "prompts_to_review": _prompts_to_review(graph),
        "next_steps": list(NEXT_STEPS),
        "limits": limits,
        "knowledge_as_of": KNOWLEDGE_AS_OF,
    }
    if report["prompts_to_review"]:
        report["prompt_checks"] = list(PROMPT_CHECKS)
    if len(findings) > MAX_FINDINGS:
        report["omitted_findings"] = len(findings) - MAX_FINDINGS
    return report
