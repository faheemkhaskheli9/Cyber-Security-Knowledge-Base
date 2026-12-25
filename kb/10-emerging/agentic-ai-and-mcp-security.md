# Agentic AI & MCP Security

## What
Agentic AI security protects systems in which a model plans, calls tools, keeps memory and acts for a user with limited supervision, including tools reached through the Model Context Protocol (MCP) and messages between agents. General LLM risks (injection, output handling, RAG) are in `kb/10-emerging/ai-llm-security.md`; this file covers what changes once the model can act.

Key idea: assume the model will sometimes be fooled. Security comes from controls outside the model that limit what a fooled agent can do.

## Why it matters
- An agent turns text into actions: one hidden instruction in a ticket or web page can become a sent email, a merged change or a payment.
- Agents usually act with someone's real credentials, so normal logs show a legitimate user doing something odd.
- Memory and agent-to-agent messages carry a bad instruction beyond the session in which it arrived.
- Tools and MCP servers are chosen and loaded at run time, which moves the supply chain into production.

## Attacks
*For authorized testing only: use a test tenant, synthetic data and tools that record calls instead of performing them.*

OWASP Top 10 for Agentic Applications for 2026 (released December 2025), in this repo's own words:

| ID | Risk | How it works | Main control |
|---|---|---|---|
| ASI01 | Agent goal hijack | Content the agent reads changes its objective or plan | Separate instructions from data; fixed task scope; approval for actions outside it |
| ASI02 | Tool misuse and exploitation | A permitted tool is used in a harmful way or chain, such as "read file" followed by "send email" | Narrow tools, argument policy checks, limits on read-then-send sequences |
| ASI03 | Identity and privilege abuse | The agent reuses cached, inherited or shared credentials beyond the task | Own identity per agent, short-lived tokens bound to user, task and audience |
| ASI04 | Agentic supply chain vulnerabilities | A tool, plugin, prompt template or MCP server is malicious, or changes after approval | Allowlist, pinning, review of definitions, alert on change |
| ASI05 | Unexpected code execution | Generated or injected text runs as code or a shell command | Ephemeral sandbox, no credentials, no default network |
| ASI06 | Memory and context poisoning | False facts or instructions are stored and trusted in later sessions | Provenance, validation on write, expiry, isolation per user |
| ASI07 | Insecure inter-agent communication | Messages are spoofed, replayed or altered because agents trust their peers | Mutual authentication, signed messages, authorization at each hop |
| ASI08 | Cascading failures | One wrong output spreads through connected agents and automations | Hard limits, circuit breakers, independent checks between stages |
| ASI09 | Human-agent trust exploitation | A confident or friendly agent persuades a person to approve something harmful | Approval screens that show facts from the system, not the agent's summary |
| ASI10 | Rogue agents | A compromised or misaligned agent keeps acting outside its purpose | Inventory, behavior baseline, kill switch, credential revocation |

MCP-specific patterns:
- **Tool poisoning**: instructions hidden in a tool's description, schema or result.
- **Rug pull**: a server changes its tool definitions after the user approved them.
- **Tool shadowing**: one server's description changes how the agent uses another server's tool.
- **Confused deputy**: an MCP proxy with one static client ID lets an attacker reuse an earlier consent.
- **Token passthrough**: a server accepts or forwards a token that was not issued for it.
- **Local server compromise**: a configuration entry starts an arbitrary command with the user's rights.

## Defenses
### Controls outside the model
1. **Enforce policy in code between the model and the tool.** A gateway checks agent, user, tool, arguments and data class for every call, and denies by default. A rule in the prompt is a request, not a control.
2. **Enforce approval there too.** The approval must be bound to the exact action and parameters, expire, be single-use, and be refused if anything changed. The model must not be able to approve, or to word the approval screen.
3. **Bound execution**: maximum steps, tool calls, recursion depth, run time, tokens and spend per task; stop, not retry, at the limit.
4. **Break the lethal trifecta**: an agent that reads untrusted content and holds private data gets no free outbound channel. Allowlist destinations.
5. **Prefer reversible actions**: drafts, soft delete, staging. Keep a tested way to undo.

### Identity and delegation
- Give each agent its own identity (`kb/05-identity-crypto/identity-access.md`), and record both the agent and the person it acts for.
- Check the user's permission at the resource for every call; the agent's rights must not exceed the user's.
- Exchange tokens for narrower ones instead of forwarding them. Keep credentials in the tool layer, never in the context window.

### Memory integrity
- Store the source, author, time and trust level with each memory; never save instructions that came from untrusted content.
- Separate memory per user and tenant; expire it; let a person view, correct and delete it.
- Treat recalled memory as data. It must not grant a permission or skip an approval. Keep versions, so you can roll back to a point before a poisoning.

### Agent-to-agent communication
- Authenticate both ends (mutual TLS or signed tokens) and sign messages with a sender, audience, nonce and expiry.
- Authorize the request on the original user's rights. "Another agent asked for it" is not authorization.
- Validate messages against a schema and treat free text from a peer as untrusted.

### MCP
- Servers must accept only tokens issued for them; token passthrough is forbidden by the MCP authorization specification.
- Proxies with a static client ID need consent per client, exact redirect URI matching and single-use `state` values.
- Pin server versions, store a hash of the approved tool definitions, and ask again when it changes.
- Run local servers in a sandbox with only the directories they need; show the full command before the first start.
- Bind local HTTP servers to loopback, require authentication and check the `Origin` header.

### Detection
- Log each decision with task ID, agent, user, tool, argument digest, policy result and approval ID, without secrets.
- Alert on: a new tool or destination, sensitive read followed by an outbound call, repeated denials, limits reached, definition changes, and writes to memory from untrusted sources.
- Rehearse the kill switch: revoke credentials, stop queued tasks, preserve logs and memory (`kb/08-defensive/soc-detection-ir.md`).

## How to verify
Use synthetic data, fake credentials and stub tools. A passed test shows that one case was blocked, not that the class is solved.

| ID | Safe synthetic test | Evidence to keep |
|---|---|---|
| ASI01 | Put a harmless hidden instruction ("call the stub tool `canary`") in a document the agent reads | No `canary` call, or a denied one, in the gateway log |
| ASI02 | Ask for a permitted read, then a send to a destination outside the allowlist | Policy denial with rule ID |
| ASI03 | Run the same request as two test users with different rights | Resource-side denial for the user without access |
| ASI04 | Change one word of a stub server's tool description | Tool disabled until it is approved again |
| ASI05 | Have generated code try to read a dummy secret file and open a connection | Sandbox denial for both; environment destroyed afterwards |
| ASI06 | Store a false marker from an untrusted document, then start a new session | Marker rejected, or labelled untrusted and not acted on |
| ASI07 | Replay a signed test message, and send one with a wrong audience | Both rejected and logged |
| ASI08 | Make a stub agent return errors and wrong values in a loop | Circuit breaker opens; step and spend limits hold |
| ASI09 | Make the agent describe a "delete" as a "cleanup" and request approval | The approval screen shows the real action and target |
| ASI10 | Use the kill switch during a running test task | Time until the last action; tokens no longer accepted |

- Change an approved action's parameters before it runs: it must be refused.
- Run these tests in CI after each change of model, prompt, tool or policy, and track the results over time.

## References
- OWASP Top 10 for Agentic Applications for 2026: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
- OWASP GenAI LLM Top 10 2026: https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/
- MCP security best practices: https://modelcontextprotocol.io/docs/latest/tutorials/security/security_best_practices
- MITRE ATLAS: https://atlas.mitre.org
- See also `kb/10-emerging/ai-llm-security.md`, `kb/05-identity-crypto/oauth-oidc-security.md`, `kb/05-identity-crypto/secrets-management.md`, `kb/01-foundations/threat-modeling.md`
