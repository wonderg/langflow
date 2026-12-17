# Feature: Flow security scan for MCP agents

> Status: Implemented on the 1.15 line, pending review
> Owner: Engineering
> Scope: `lfx-mcp` (stdio and the `/api/v1/agentic/mcp` HTTP mount)

---

## 1. Overview

A person asks their coding agent to check a flow for vulnerabilities, personal data, and other security gaps. The agent calls `scan_flow_security`, which reads the saved flow and returns findings: severity, the components and field involved, masked evidence, the risk, the fix, and references to OWASP, MITRE ATLAS, and CWE. The agent then reviews the flow's prompts with a checklist and offers the fixes. It changes nothing until the person agrees, and it saves a flow version first so the fixes can be undone.

The scan is static and fast (milliseconds for ordinary flows). It never runs the flow or calls a model.

- **Bounded context:** Agent access (MCP toolkit).
- **Related contexts:** Flows (Customer-Supplier: the scan reads `GET /api/v1/flows/{id}`), server settings (`GET /api/v1/version`, `GET /api/v1/config`), and the flow tools the agent uses for fixes (`configure_component`, `remove_component`, `save_flow_version`).

---

## 2. Ubiquitous Language Glossary

| Term | Definition | Code Reference |
|---|---|---|
| Finding | One problem: rule, severity, components, field, masked evidence, risk, fix, references | `Finding` in `lfx/mcp/flow_scan/findings.py` |
| Rule | A function that reads the scan context and returns findings | `RULES` in each `rules_*.py`, run by `scan_flow` |
| Role | A capability of a component that matters for risk: `untrusted`, `private`, `outbound`, `code`, `agent`, `llm` and others | `roles_for` in `lfx/mcp/flow_scan/component_roles.py` |
| Lethal trifecta | One model that reads untrusted content, sees private data, and can send data out | `lethal_trifecta` in `rules_graph.py` |
| Exposure | Who besides the owner can send the flow input: public link, webhook, external trigger, MCP tool, A2A agent | `FlowGraph.exposure` |
| Caller input | Chat or text input; attacker-controlled only when the flow is exposed | `CALLER_INPUT` role |
| Approval-gated tool | A tool whose every enabled action requires approval; it is not an outbound leg | `_approval_gated` in `rules_graph.py` |
| Prompts to review | Masked excerpts of system prompts and templates, for the agent to judge with the checklist | `_prompts_to_review` in `scanner.py` |
| Security checklist | The MCP resource `langflow://security/checklist` | `CHECKLIST` in `checklist.py` |
| Security review | The MCP prompt with the review steps | `review_prompt`, `security_review` |

---

## 3. Domain Model

**Rules and severities** (severity before exposure or version adjustments):

| Rule | Severity | Trigger |
|---|---|---|
| `lethal-trifecta` | high; critical when exposed | A model's ancestors or tools (and the tools of models upstream) include untrusted content and private data, and its tools or descendants (and their models' tools) can send data out |
| `actions-without-approval` | medium; high when the agent reads untrusted content | An agent tool that sends, changes, deletes, runs code or SQL has enabled actions without `approval_actions` |
| `model-output-runs` | high; critical when exposed | Model output wired into `python_code`, `code`, `query`, `sql_query`, `url_input`, `urls`, `url` or `curl_input` |
| `untrusted-text-in-instructions` | medium | Untrusted text reaches `system_prompt`, `system_message`, `instructions` or `format_instructions` |
| `untrusted-content-indexed` | medium | Untrusted content reaches the ingest field of a knowledge base or vector store |
| `agent-limits` | low | `max_iterations` above 30 or more than 20 tools |
| `code-runs-on-server` | high; critical when exposed and reachable | Any component on Langflow's own code-execution list (`is_code_execution_component`): Python REPL and Interpreter, Python Function, Python Code Structured, CodeAct, Cuga, OpenDsStar, ToolGuard Policies |
| `custom-component-code` | medium; high when exposed | Edited component code |
| `model-writes-code` | high for the CSV agent with `allow_dangerous_code` on; Smart Transform (`LambdaFilterComponent`) critical below 1.10.3, medium above, high when the version is unknown | Generated code runs; CVE-2026-7700 below 1.10.3 |
| `model-writes-sql` | medium; high when exposed | SQL used by or as an agent tool |
| `secrets-loaded-into-process` | high | Dotenv |
| `agent-file-system-access` | low when read-only; medium when it can write; one step higher when exposed | File System tool |
| `writes-files-from-outside-input` | low | Save to File on an exposed flow |
| `mcp-server-tools` | medium; high with `verify_ssl` off | MCP Tools |
| `remote-agent` | medium | A2A agent |
| `secret-stored-in-flow` | high; critical in an unmasked field | A literal value in a credential field that is not a global variable |
| `secret-in-text` | critical | A known key format, a password or key assignment (`password:`, `"apiKey":`, `client_secret=`), a `Bearer`/`Token`/`Basic` credential, or a credential in a header row (`X-API-Key`, `Authorization`) in any text field, or in edited code |
| `personal-data-in-flow` | low; medium for CPF, CNPJ, card, SSN | Email (not role mailboxes such as support@), CPF, CNPJ, Luhn-valid card, SSN, phone |
| `credential-in-url` | high | User and password or a token parameter in a URL |
| `request-to-internal-host` | medium | A fetch component calls localhost, a private network or cloud metadata |
| `public-flow` | medium | Public link on a flow with a model |
| `webhook-without-key` | high | Webhook exposure, `webhook_auth_enable` false, and a server older than 1.13.2 or of unknown version |
| `shared-conversation-memory` | medium for webhooks (their session defaults to the flow ID); high when a component pins one session ID, on any exposure | An exposed flow with a component that reads chat history; MCP calls, A2A contexts, triggers and public-playground visitors get their own session otherwise |
| `no-guardrail` | low | Exposed flow with a model and no Guardrails or Human Input |
| `outdated-langflow` | critical below 1.10.3; high below 1.13.2 | Server version |
| `custom-code-open` | medium | Custom components allowed and not admin-only |

**Invariants**

- The scan never writes: one `GET` for the flow and two optional `GET`s for the server.
- No evidence, excerpt, component name or flow name contains a raw secret or raw personal data: the whole text is redacted before it is cut, every copy is masked, URL credentials included, and short secrets show no character (tests: `test_a_literal_key_in_a_password_field_is_high_and_never_echoed`, `test_prompts_are_excerpted_with_secrets_and_personal_data_masked`, `test_every_copy_of_personal_data_is_redacted_even_past_the_hit_cap`, `test_credentials_in_urls_are_redacted`, `test_names_typed_by_people_are_redacted_too`).
- One failing rule never hides the others; it is named in `limits` (`test_a_broken_rule_is_reported_and_the_others_still_run`).
- Text scanning is linear: every pattern starts with a lookbehind on its own character class, and each field is read up to 200,000 characters (`test_hostile_text_in_a_prompt_is_scanned_in_linear_time`).

---

## 4. Behavior Specifications (Gherkin)

```gherkin
Feature: Flow security scan
  As a person who builds flows
  I want my coding agent to find security and privacy risks in a flow
  So that I can fix them before the flow reaches other people

  Scenario: A risky agent is reported with fixes
    Given a flow whose Agent reads mail with Outlook Search, sends mail with Gmail Send and runs Python
    When the agent calls scan_flow_security
    Then the report lists lethal-trifecta, actions-without-approval and code-runs-on-server
    And each finding names the components, the risk and the fix

  Scenario: Publishing the flow raises the severity
    Given the same flow is shared as a public playground
    Then lethal-trifecta and code-runs-on-server are critical

  Scenario: Secrets and personal data stay masked
    Given a system prompt with an API key, an email address and a CPF
    Then secret-in-text is critical and personal-data-in-flow is medium
    And the report contains neither the key, the email address nor the CPF

  Scenario: Approval breaks the outbound leg
    Given every action of the Gmail Send tool requires approval
    Then Gmail Send is no longer listed as a way to send data out

  Scenario: The agent asks before fixing
    When the agent follows the security_review prompt
    Then it reports the findings and offers fixes
    And it changes nothing until the person agrees
    And it calls save_flow_version before the first change

  Scenario: An ordinary flow stays quiet
    Given any starter project kept private
    Then the scan reports no critical finding

  Scenario: A bad flow ID is a tool error
    When the agent calls scan_flow_security with "not-a-uuid"
    Then the call fails with "flow_id must be a UUID" and sends no request
```

---

## 5. Architecture Decision Records

### ADR-001: Static rules in the MCP server, judgment in the agent

- **Status:** Accepted
- **Context:** Prompt injection risk depends on the flow's shape, which code can read exactly, and on what prompts ask for, which code cannot judge well. A model-backed scanner would add cost, latency, and its own injection surface.
- **Decision:** `scan_flow_security` is deterministic and offline. It returns masked prompt excerpts and a checklist resource so the connected agent judges the prompts.
- **Consequences:** Benefits: fast, free, repeatable, testable. Trade-offs: prompt quality is only as good as the agent's review. Impact on product: works with any MCP client and any model.

### ADR-002: Suggest only; fixes go through the existing tools after consent

- **Status:** Accepted
- **Context:** Fixes change behavior: removing a tool or requiring approval changes what the flow does.
- **Decision:** The tool is read-only. The `security_review` prompt and `next_steps` tell the agent to offer fixes, wait for the person, and save a version first. Fixes use `configure_component` (including `tools_metadata` rows for approval), `remove_component` and `disconnect_components`.
- **Consequences:** No new write path to secure. Every fix is undoable with `restore_flow_version`.

### ADR-003: Roles from names, not a per-component table

- **Status:** Accepted
- **Context:** Langflow ships hundreds of components and bundles add more.
- **Decision:** A short exact-name table covers core components. Code execution follows Langflow's own list (`is_code_execution_component`), the one its runtime gates use. Components of known services (Gmail, Outlook, Slack, Jira, GitHub, Notion, Glean, Plivo, Composio and others) get roles from the verb in their name or in their actions, such as `GMAIL_SEND_EMAIL` (`Send`, `Post`, `Create` are outbound; `Read`, `Search`, `List`, triggers and service components with no verb are untrusted and private). A trigger never counts as outbound. Web readers (search, scrape and crawl components) are untrusted. Other names get no role from their verbs: on the whole catalog that fallback only produced false positives (`UpdateData`, `Notify`). An embedding model picker does not make a component a model, and only the Agent component pauses for Requires approval, so a tool gated by approval is still a way out for other agent types.
- **Consequences:** New connectors of known services are covered without code changes; a third-party component with an unusual name can be missed.

---

## 6. Technical Specification

**Dependencies:** `packaging` (version comparison), `lfx.mcp.redact.is_sensitive_field`. No new package.

**MCP surface**

| Kind | Name | Notes |
|---|---|---|
| Tool | `scan_flow_security(flow_id)` | `core` group, read-only, idempotent, not open world |
| Prompt | `security_review(flow_id="")` | Empty `flow_id` uses `get_open_flows`; local server only |
| Resource | `langflow://security/checklist` | `text/markdown`; local server only |

The HTTP mount (`/api/v1/agentic/mcp`) delegates tools to the same server but answers empty prompt and resource lists, so the report carries `prompt_checks` itself: every client gets the review checks, including clients without prompt or resource support.

**Report**

```json
{
  "flow": {"id": "...", "name": "...", "components": 6, "connections": 5, "exposure": ["public link"]},
  "server": {"version": "1.15.0"},
  "summary": {"critical": 3, "high": 1, "medium": 2, "low": 2, "info": 0, "total": 8},
  "findings": [{"rule": "lethal-trifecta", "severity": "critical", "title": "...", "components": [{"id": "...", "name": "Agent"}], "evidence": "...", "risk": "...", "fix": "...", "refs": ["LLM01", "ASI01", "AML.T0051.001"]}],
  "prompts_to_review": [{"component": {"id": "...", "name": "Agent"}, "field": "system_prompt", "chars": 164, "excerpt": "..."}],
  "prompt_checks": ["No secrets, internal URLs, hostnames or personal data in the prompt; assume the prompt leaks.", "..."],
  "next_steps": ["..."],
  "limits": ["..."],
  "knowledge_as_of": "2026-12"
}
```

`prompt_checks` appears when `prompts_to_review` is not empty, `omitted_findings` when more than 60 findings exist, and `more_components` on a finding that involves more than 20 components.

**Errors**

| Condition | Result |
|---|---|
| `flow_id` not a UUID | `ToolInputError` before any request |
| Flow missing or not visible | `ToolCallError`: "Flow not found, or not visible to this user (HTTP 404)" |
| `/version` or `/config` unreadable | The scan runs; `server.version` is `unknown` and `limits` says so |
| A rule raises | The rule is named in `limits`; other findings are returned |
| The server reports a 0.x version (a langflow-base-only install) | Version checks are skipped and `limits` says so |

---

## 7. Observability

- A failing rule logs at `debug`: `Security rule <name> failed: <exception>`.
- Tool calls go through the existing `_tracked` wrapper (telemetry and tool spans), like every MCP tool.
- The scan runs in a worker thread (`asyncio.to_thread`), so over the HTTP endpoint it never holds the Langflow server's event loop.
- No metric is added.

---

## 8. Deployment and Rollback

- **Settings:** none. The tool loads with the `core` group (`LANGFLOW_MCP_TOOLSETS` default). The prompt and resource are always listed; without `core`, the prompt tells the agent the tool is missing.
- **Migrations:** none.
- **Rollback:** revert the commit. Nothing is stored.
- **Smoke tests:**
  - [ ] `lfx-mcp` lists `scan_flow_security`, the `security_review` prompt and the checklist resource
  - [ ] A flow with an Agent, a mail reader and Gmail Send reports `lethal-trifecta`
  - [ ] A system prompt with a key reports `secret-in-text` and the key is absent from the report

---

## 9. C4 Diagrams

```mermaid
C4Container
  title Flow security scan
  Person(person, "Flow builder")
  System_Ext(agent, "Coding agent", "Claude Code, Codex, Gemini CLI, Bob")
  Container(mcp, "lfx-mcp", "Python, FastMCP", "scan_flow_security, security_review, checklist")
  Container(scan, "flow_scan", "Python", "Graph, roles, detectors, rules")
  Container(api, "Langflow API", "FastAPI", "GET /flows/{id}, /version, /config")
  Rel(person, agent, "asks for a security review")
  Rel(agent, mcp, "calls the tool, reads the prompt and checklist", "MCP")
  Rel(mcp, api, "reads the flow and server facts", "HTTPS")
  Rel(mcp, scan, "scan_flow(flow, version, config)")
  Rel(agent, mcp, "applies agreed fixes with flow tools", "MCP")
```

---

## 10. Platform Compatibility

Pure Python with the standard library plus `packaging`; no file system, subprocess or OS-specific call. It runs wherever `lfx-mcp` runs: Linux, macOS, Windows, Docker, and the HTTP mount of the Langflow server.

| OS | Unit | E2E (real lfx-mcp) |
|---|---|---|
| macOS | `src/lfx/tests/unit/mcp/flow_scan/` | Run against a local server, 2026-12-17 |
| Linux, Windows | CI cross-platform matrix | Not run separately |
