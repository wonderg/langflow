"""What each component can do, as far as the security scan is concerned.

A role is a capability that matters for a risk: reading content an attacker can
write (``untrusted``), reading the owner's data (``private``), sending data out or
changing something outside the flow (``outbound``), running code (``code``), and so
on. Names are matched on the component class and its type, normalized, so a bundle
key such as ``ext:slack:SlackSendAsUserComponent@official`` and a renamed node such
as ``Agent`` / ``AgentComponent`` resolve the same way. Code execution follows
Langflow's own list, the one its runtime gates use.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from lfx.utils.flow_validation import is_code_execution_component

if TYPE_CHECKING:
    from collections.abc import Iterable

UNTRUSTED = "untrusted"
PRIVATE = "private"
OUTBOUND = "outbound"
CODE = "code"
AGENT = "agent"
LLM = "llm"
CALLER_INPUT = "caller_input"
TRIGGER = "trigger"
MEMORY = "memory"
VECTOR = "vector"
GUARD = "guard"
HITL = "hitl"
MCP = "mcp"
FETCH = "fetch"
FILES = "files"
SQL = "sql"

_PREFIX = re.compile(r"^ext:[^:]+:")
_SUFFIX = re.compile(r"@[^@]*$")

_EXACT: dict[str, frozenset[str]] = {
    "chatinput": frozenset({CALLER_INPUT, UNTRUSTED}),
    "textinput": frozenset({CALLER_INPUT, UNTRUSTED}),
    "webhook": frozenset({TRIGGER, UNTRUSTED}),
    "inboundwebhooktrigger": frozenset({TRIGGER, UNTRUSTED}),
    "url": frozenset({UNTRUSTED, OUTBOUND, FETCH}),
    "apirequest": frozenset({UNTRUSTED, OUTBOUND, FETCH}),
    "htmllinkextractor": frozenset({UNTRUSTED, FETCH}),
    "file": frozenset({UNTRUSTED, PRIVATE, FILES}),
    "directory": frozenset({UNTRUSTED, PRIVATE, FILES}),
    "filecontentretriever": frozenset({UNTRUSTED, PRIVATE, FILES}),
    "filesystemtool": frozenset({PRIVATE, OUTBOUND, FILES}),
    "savetofile": frozenset({OUTBOUND, FILES}),
    "s3bucketuploader": frozenset({OUTBOUND}),
    "knowledge": frozenset({PRIVATE, VECTOR}),
    "knowledgebase": frozenset({PRIVATE, VECTOR}),
    "knowledgeingestion": frozenset({VECTOR}),
    # Chat history is the caller's own conversation; leaks between callers are the shared-memory rule's job.
    "memory": frozenset({MEMORY}),
    "memorybase": frozenset({MEMORY}),
    "storemessage": frozenset({MEMORY}),
    "sql": frozenset({PRIVATE, OUTBOUND, SQL}),
    "sqlagent": frozenset({AGENT, PRIVATE, OUTBOUND, SQL}),
    "sqldatabase": frozenset({PRIVATE, SQL}),
    "sqlgenerator": frozenset({LLM, SQL}),
    "bigqueryexecutor": frozenset({PRIVATE, OUTBOUND, SQL}),
    "custom": frozenset({CODE}),
    "dotenv": frozenset({PRIVATE}),
    "googleoauthtoken": frozenset({PRIVATE}),
    "mcptools": frozenset({MCP, UNTRUSTED, OUTBOUND}),
    "mcp": frozenset({MCP, UNTRUSTED, OUTBOUND}),
    "a2aagent": frozenset({AGENT, UNTRUSTED, OUTBOUND}),
    "runflow": frozenset({OUTBOUND}),
    "subflow": frozenset({OUTBOUND}),
    "flowtool": frozenset({OUTBOUND}),
    "agent": frozenset({AGENT, LLM}),
    "toolcallingagent": frozenset({AGENT, LLM}),
    "openaitoolsagent": frozenset({AGENT, LLM}),
    "xmlagent": frozenset({AGENT, LLM}),
    "jsonagent": frozenset({AGENT, LLM}),
    "csvagent": frozenset({AGENT, LLM, FILES}),
    "openapiagent": frozenset({AGENT, LLM, OUTBOUND, FETCH}),
    "vectorstorerouteragent": frozenset({AGENT, LLM, PRIVATE}),
    "crewaiagent": frozenset({AGENT, LLM}),
    "sequentialtaskagent": frozenset({AGENT, LLM}),
    "languagemodel": frozenset({LLM}),
    "smartrouter": frozenset({LLM}),
    "structuredoutput": frozenset({LLM}),
    "batchrun": frozenset({LLM}),
    "decisionmodel": frozenset({LLM}),
    "llmselector": frozenset({LLM}),
    "conversationchain": frozenset({LLM}),
    "retrievalqa": frozenset({LLM, PRIVATE}),
    "guardrailvalidator": frozenset({GUARD}),
    "guardrailvalidatorv2": frozenset({GUARD}),
    "policies": frozenset({GUARD}),
    "humaninput": frozenset({HITL}),
}

# Services whose components read mail, chat, tickets, documents or records, or act on them.
_SERVICES = re.compile(
    r"(gmail|outlook|slack|teams|discord|telegram|whatsapp|github|gitlab|bitbucket|jira|confluence|sharepoint|"
    r"googledrive|googledocs|googlesheets|googlecalendar|onedrive|dropbox|salesforce|servicenow|notion|hubspot|"
    r"zendesk|freshdesk|airtable|asana|linear|todoist|wrike|glean|plivo|twilio|sendgrid|mailgun|instagram|"
    r"reddit|composio)"
)
# Service actions that send data out or change something outside the flow.
_OUTBOUND_VERBS = re.compile(
    r"(send|post|reply|notify|creat|update|upload|delete|remove|write|transition|comment|addreaction|canvas|"
    r"publish|share|invite|forward|makecall|insert|archive|move)"
)
# Service readers of mail, chat, tickets, documents and records: attacker-writable and private at once.
_READER_VERBS = re.compile(r"(read|get|search|list|fetch|loader|retriev|lookup|find|query|download|export|content)")
# Components that bring web pages and search results into a flow.
_WEB_READERS = re.compile(
    r"(websearch|searchapi|serp|searx|tavily|duckduckgo|bingsearch|exasearch|firecrawl|scrapegraph|scrap|crawl|"
    r"spider|olostep|jigsawstack|agentql|apify|keenable|youtube|wikipedia|wikidata|arxiv|newssearch|rssreader|"
    r"perplexity|googlesearch|googleserper)"
)
_MODEL_NAME = re.compile(r"(model|chat(openai|ollama|anthropic)|bedrock|watsonx|generativeai|cohere$)")


def normalize_component_name(name: str) -> str:
    """``ext:slack:SlackSendAsUserComponent@official`` → ``slacksendasuser``."""
    text = _SUFFIX.sub("", _PREFIX.sub("", name or "")).strip().lower()
    text = re.sub(r"[^a-z0-9]", "", text)
    if text.endswith("component") and len(text) > len("component"):
        text = text[: -len("component")]
    return text


def _service_roles(key: str) -> set[str]:
    if not _SERVICES.search(key):
        return set()
    if "trigger" in key:
        # A trigger only receives events; "IssueCreated" names what happened, not an action.
        return {UNTRUSTED, PRIVATE}
    roles: set[str] = set()
    if _OUTBOUND_VERBS.search(key):
        roles.add(OUTBOUND)
    if _READER_VERBS.search(key) or not roles:
        roles |= {UNTRUSTED, PRIVATE}
    return roles


def _action_roles(action_names: Iterable[str]) -> set[str]:
    """Roles of the actions a service component exposes, such as ``GMAIL_SEND_EMAIL``."""
    roles: set[str] = set()
    for name in action_names:
        key = normalize_component_name(name)
        if _OUTBOUND_VERBS.search(key):
            roles.add(OUTBOUND)
        if _READER_VERBS.search(key):
            roles |= {UNTRUSTED, PRIVATE}
    return roles


def roles_for(
    class_name: str,
    type_name: str,
    *,
    has_model_input: bool = False,
    action_names: Iterable[str] = (),
) -> frozenset[str]:
    """Return the roles of a component, from its class name, its node type and its actions."""
    keys = {normalize_component_name(class_name), normalize_component_name(type_name)} - {""}
    roles: set[str] = set()
    for key in keys:
        roles |= _EXACT.get(key, frozenset())
        if "vectorstore" in key or key.startswith(("astradb", "cassandra", "chroma", "pinecone", "qdrant", "weaviate")):
            roles |= {PRIVATE, VECTOR}
        if "trigger" in key and "schedule" not in key:
            roles |= {TRIGGER, UNTRUSTED}
        service = _service_roles(key)
        if service:
            roles |= service
            roles |= _action_roles(action_names)
        elif _WEB_READERS.search(key):
            roles.add(UNTRUSTED)
    if is_code_execution_component(class_name, type_name):
        roles |= {CODE, OUTBOUND}
    if has_model_input or any(_MODEL_NAME.search(key) and "embedding" not in key for key in keys):
        roles.add(LLM)
    return frozenset(roles)
