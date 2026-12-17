"""Rules about data sitting in the flow: keys, personal data and risky URLs."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from lfx.mcp.flow_scan.component_roles import FETCH, LLM
from lfx.mcp.flow_scan.detectors import (
    field_text,
    find_personal_data,
    find_secrets,
    header_credentials,
    internal_host,
    url_credentials,
    urls_in,
)
from lfx.mcp.flow_scan.findings import Finding
from lfx.mcp.redact import is_sensitive_field

if TYPE_CHECKING:
    from collections.abc import Iterator

    from lfx.mcp.flow_scan.context import ScanContext
    from lfx.mcp.flow_scan.flow_graph import FlowNode

_SKIPPED_FIELDS = {"tools_metadata", "model", "output_schema"}
_STRONG_PII = {"CPF", "CNPJ", "payment card number", "US Social Security number"}
_FETCH_URL_FIELDS = {"url_input", "urls", "url", "curl_input"}
_MIN_UNMASKED_SECRET = 12


def is_credential_field(name: str, spec: dict[str, Any]) -> bool:
    return bool(spec.get("password")) or spec.get("_input_type") == "SecretStrInput" or is_sensitive_field(name)


def _literal_credential(spec: dict[str, Any]) -> bool:
    """A credential field that holds the key itself, not the name of a global variable."""
    value = spec.get("value")
    if spec.get("load_from_db") or not isinstance(value, str) or not value.strip():
        return False
    value = value.strip()
    if value.isupper() and " " not in value:
        return False  # a variable name such as OPENAI_API_KEY
    if spec.get("password") or spec.get("_input_type") == "SecretStrInput":
        return True
    # Only the field name says it is a secret, so ask for something shaped like a key.
    return len(value) >= _MIN_UNMASKED_SECRET and " " not in value and not value.startswith("{")


def text_fields(node: FlowNode) -> Iterator[tuple[str, dict[str, Any]]]:
    """The fields of a node whose text can hold a secret or personal data.

    Stock component code is skipped: it is Langflow's own source, the same in every
    flow. Code the person edited is scanned like any other text.
    """
    for name, spec in node.template.items():
        if not isinstance(spec, dict) or name.startswith("_") or name in _SKIPPED_FIELDS:
            continue
        if is_credential_field(name, spec):
            continue
        if name == "code" and not node.edited:
            continue
        yield name, spec


def hardcoded_secrets(ctx: ScanContext) -> list[Finding]:
    findings = []
    for node in ctx.graph.nodes.values():
        masked: list[str] = []
        plain: list[str] = []
        for name, spec in node.template.items():
            if not isinstance(spec, dict) or not is_credential_field(name, spec):
                continue
            if _literal_credential(spec):
                (masked if spec.get("password") else plain).append(name)
        if not masked and not plain:
            continue
        findings.append(
            Finding(
                rule="secret-stored-in-flow",
                severity="critical" if plain else "high",
                title="A key is typed into the flow instead of a global variable",
                components=[node.ref()],
                field_name=", ".join(masked + plain),
                evidence=(
                    f"{len(plain)} field(s) show the key in plain text and export it with the flow"
                    if plain
                    else f"{len(masked)} credential field(s) hold a literal value"
                ),
                risk=(
                    "The key travels with the flow: anyone who can open, duplicate or export it can get the "
                    "key, and 'Save with my API keys' writes it into the exported JSON."
                ),
                fix=(
                    "Create a Credential global variable (Settings > Global Variables) and select it in "
                    "the field, then rotate the exposed key at the provider."
                ),
                refs=("LLM02", "ASI03", "AML.T0055", "AML.T0083"),
            )
        )
    return findings


def secrets_in_text(ctx: ScanContext) -> list[Finding]:
    findings = []
    for node in ctx.graph.nodes.values():
        for name, spec in text_fields(node):
            hits = find_secrets(field_text(spec.get("value"))) + header_credentials(spec.get("value"))
            if not hits:
                continue
            kinds = sorted({hit.kind for hit in hits})
            findings.append(
                Finding(
                    rule="secret-in-text",
                    severity="critical",
                    title="A secret is written in a text field",
                    components=[node.ref()],
                    field_name=name,
                    evidence=f"{', '.join(kinds)}: {hits[0].sample}",
                    risk=(
                        "Text fields are sent to the model provider, stored in traces and logs, and a prompt "
                        "injection can make the model repeat them. Treat the secret as leaked."
                    ),
                    fix=(
                        "Rotate the secret now, remove it from the text, and pass it through a Credential global "
                        "variable or the component's own credential field."
                    ),
                    refs=("LLM02", "LLM07", "ASI03", "AML.T0055"),
                )
            )
    return findings


def personal_data(ctx: ScanContext) -> list[Finding]:
    findings = []
    for node in ctx.graph.nodes.values():
        for name, spec in text_fields(node):
            hits = find_personal_data(field_text(spec.get("value")))
            if not hits:
                continue
            counts: dict[str, int] = {}
            for hit in hits:
                counts[hit.kind] = counts.get(hit.kind, 0) + 1
            summary = ", ".join(f"{count} {kind}" for kind, count in sorted(counts.items()))
            findings.append(
                Finding(
                    rule="personal-data-in-flow",
                    severity="medium" if _STRONG_PII & counts.keys() else "low",
                    title="Personal data is written into the flow",
                    components=[node.ref()],
                    field_name=name,
                    evidence=f"{summary} (e.g. {hits[0].sample})",
                    risk=(
                        "Personal data in prompts or settings goes to the model provider on every run, lands in "
                        "traces and message history, and a user can coax the model into repeating it "
                        "(LGPD/GDPR exposure)."
                    ),
                    fix=(
                        "Remove personal data from prompts and defaults; fetch it at run time only for the "
                        "person it belongs to, and keep it out of traces."
                    ),
                    refs=("LLM02", "LLM07"),
                )
            )
    return findings


def _url_findings(node: FlowNode, name: str, url: str) -> Iterator[Finding]:
    credential = url_credentials(url)
    if credential:
        yield Finding(
            rule="credential-in-url",
            severity="high",
            title="A URL carries a credential",
            components=[node.ref()],
            field_name=name,
            evidence=credential,
            risk="URLs end up in logs, traces, browser history and referrer headers.",
            fix="Send the credential in a header from a Credential global variable instead.",
            refs=("LLM02", "ASI03", "AML.T0055", "CWE-598"),
        )
    if name not in _FETCH_URL_FIELDS or FETCH not in node.roles or LLM in node.roles:
        return
    host = internal_host(url)
    if host:
        yield Finding(
            rule="request-to-internal-host",
            severity="medium",
            title="The flow calls an internal address",
            components=[node.ref()],
            field_name=name,
            evidence=host,
            risk=(
                "Requests from the Langflow server to localhost, private networks or cloud metadata can reach "
                "services that are not meant to be public."
            ),
            fix=(
                "Keep LANGFLOW_SSRF_PROTECTION_ENABLED on and add the host to LANGFLOW_SSRF_ALLOWED_HOSTS only "
                "if the flow is meant to reach it."
            ),
            refs=("LLM06", "ASI02", "CWE-918"),
        )


def risky_urls(ctx: ScanContext) -> list[Finding]:
    findings = []
    for node in ctx.graph.nodes.values():
        for name, spec in text_fields(node):
            for url in urls_in(field_text(spec.get("value"))):
                findings.extend(_url_findings(node, name, url))
    return findings


RULES = (hardcoded_secrets, secrets_in_text, personal_data, risky_urls)
