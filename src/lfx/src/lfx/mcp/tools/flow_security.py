"""Security scan of a flow: the tool, the review prompt and the checklist resource.

The tool only reads. It returns findings with fixes; the agent offers them, and
changes the flow with the other tools only after the person agrees.
"""

from __future__ import annotations

import asyncio
from typing import Annotated, Any

import httpx
from pydantic import Field

from lfx.mcp.flow_scan.checklist import CHECKLIST, review_prompt
from lfx.mcp.flow_scan.scanner import scan_flow
from lfx.mcp.server import _get_client, _tracked, mcp
from lfx.mcp.tool_meta import tool_kwargs
from lfx.mcp.tools._common import FLOW_HINTS, call_api, require_uuid

CHECKLIST_URI = "langflow://security/checklist"


async def _read_if_available(path: str) -> Any:
    """Server facts that sharpen the scan; the scan still runs when they cannot be read."""
    try:
        return await _get_client().get(path)
    except (RuntimeError, ValueError, httpx.HTTPError):
        return None


@mcp.tool(**tool_kwargs("scan_flow_security"))
@_tracked
async def scan_flow_security(flow_id: str) -> dict[str, Any]:
    """Scan a flow for security and privacy risks and return findings with fixes. Changes nothing.

    Checks prompt-injection paths (a model that reads untrusted content, sees private
    data and can send data out), agent tools that act without approval, model output
    used as code, SQL or URLs, code execution, keys and personal data typed into the
    flow, risky URLs, public exposure, shared chat memory, and the server's version.
    Show the findings to the person and offer the fixes; apply none until they agree.
    The security_review prompt and the langflow://security/checklist resource hold the
    full review steps.

    Args:
        flow_id: The flow's UUID (get_open_flows gives the flow on the person's screen).
    """
    flow_id = require_uuid(flow_id, "flow_id")
    flow, version_info, config = await asyncio.gather(
        call_api(_get_client().get(f"/flows/{flow_id}"), FLOW_HINTS),
        _read_if_available("/version"),
        _read_if_available("/config"),
    )
    version = version_info.get("version") if isinstance(version_info, dict) else None
    # The scan is CPU-bound; over the HTTP endpoint it would otherwise hold the Langflow server's event loop.
    return await asyncio.to_thread(
        scan_flow, flow, version=version, config=config if isinstance(config, dict) else None
    )


@mcp.prompt(
    name="security_review",
    title="Security review of a flow",
    description="Scan a flow for security and privacy risks, review its prompts, and suggest fixes.",
)
def security_review(
    flow_id: Annotated[str, Field(description="The flow's UUID; leave empty to use the flow open on screen")] = "",
) -> str:
    return review_prompt(flow_id)


@mcp.resource(
    CHECKLIST_URI,
    name="security_checklist",
    title="Flow security checklist",
    description="What to check in a Langflow flow's prompts and settings, and how to fix each risk.",
    mime_type="text/markdown",
)
def security_checklist() -> str:
    return CHECKLIST
