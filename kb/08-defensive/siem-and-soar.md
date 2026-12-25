# SIEM and SOAR: Selection, Log Onboarding and Automation

## What
A **SIEM** (security information and event management) platform collects, normalizes, correlates and searches security logs, and raises alerts. A **SOAR** (security orchestration, automation and response) platform runs playbooks that enrich, route and act on those alerts. Many products now combine both, often with a data lake for cheaper long-term storage.

## Why it matters
- Attacks cross systems: an identity sign-in, a cloud API call and a process launch are unremarkable alone and clear together.
- Logs held only on a compromised host can be erased. Central, access-controlled copies survive for the investigation.
- A badly planned SIEM is expensive and blind. The guidance published in May 2025 by the Australian and US cyber agencies with partners warns against using a SIEM as the central repository for all logs. It advises choosing sources by threat, with EDR logs as a first priority.
- The same guidance advises getting reliable SIEM alerts before adding SOAR. Automation on top of noisy detections only produces mistakes faster.

## Attacks
*How attackers target or evade logging platforms, for authorized testing only. Each item lists the defense.*

| Attack | How it works | Defense |
|---|---|---|
| Blinding the source | Audit policy, agent or cloud trail is switched off | Alert on configuration changes and on silent sources |
| Deleting evidence | A SIEM or storage admin account removes indexes | Separate admin accounts with phishing-resistant MFA, immutable copy in another account |
| Log injection | Attacker-controlled text forges entries or executes in a viewer | Structured logs, encoding, output escaping (`kb/06-secure-sdlc/security-logging-and-monitoring.md`) |
| Abusing SOAR credentials | Playbook connectors hold powerful tokens for EDR, identity and email | Per-connector least privilege, vaulted secrets, monitored use |
| Turning response against you | Fake activity makes automation block a partner or lock out users | Allowlists, rate limits, human approval for disruptive steps |
| Prompt injection into an AI triage assistant | Instructions hidden in a log field or email sway its verdict | Treat log text as data, give read-only tools, keep a human decision (`kb/10-emerging/ai-llm-security.md`) |

## Defenses

### 1. Define use cases, then choose the platform
List the top 10 to 20 questions the platform must answer and the logs each one needs. Compare products on query speed, retention cost, parsers for your sources, detection-as-code support, access control, export in an open format and exit cost. Price a realistic daily volume with growth: ingestion charges are the usual surprise.

### 2. Onboard logs in priority order
1. Endpoint detection and response, on workstations and servers.
2. Identity: directory, single sign-on, MFA and privileged access.
3. Cloud control plane and SaaS audit logs.
4. Internet-facing systems: VPN, firewall, web application firewall, email.
5. Critical business applications and databases.
6. DNS, proxy and internal network data as budget allows.

For each source record owner, expected volume, parser, time zone, retention and the detections that use it. Move data that no detection uses to cheaper storage, still searchable for investigations.

### 3. Make the data usable
- Synchronize clocks and store UTC.
- Normalize to a common schema such as OCSF, and keep the raw event.
- Enrich with asset owner, criticality, user role and known scanners.
- Mask or drop secrets and unneeded personal data before ingestion.
- Send logs over authenticated TLS, with a local buffer for outages.

### 4. Protect the platform
Treat it as a top-tier asset: restricted admin plane, single sign-on with strong MFA, separate roles for reading, writing rules and deleting data, and an audit log sent somewhere its own administrators cannot change.

### 5. Automate in stages
| Stage | Example | Control |
|---|---|---|
| Enrich | Add user, asset and reputation data to the alert | Safe to run on every alert |
| Recommend | Suggest closing or isolating | Analyst decides |
| Act with approval | Isolate a host after one click | Log who approved |
| Act alone | Revoke sessions on a confirmed token theft | Tight conditions, limits, easy reversal |

Move a playbook to the next stage only after measuring its error rate. Every action needs a rollback, a timeout and a manual fallback for when the platform is down. Keep playbooks in source control and test them with fake alerts.

### 6. Run it as a service
Budget people as well as licenses: someone must own parsers, upgrades, rules and cost. If a managed provider runs it, contract for access to your own raw logs, rule ownership, response times and data return at exit.

## How to verify
- Compare the asset inventory with hosts that sent logs in the last 24 hours, and explain each gap.
- Generate a test event at each priority source and time its arrival.
- Try to delete data as a SIEM administrator; the independent copy must survive.
- Search for one user across identity, endpoint and cloud logs from three months ago.
- Run a playbook against a test account, then roll it back.
- List every SOAR credential and confirm that each has only the rights its playbooks use.

## References
- [CISA and partners: Guidance for SIEM and SOAR implementation](https://www.cisa.gov/resources-tools/resources/guidance-siem-and-soar-implementation)
- [ASD/ACSC: Priority logs for SIEM ingestion, practitioner guidance](https://www.cyber.gov.au/business-government/detecting-responding-to-threats/event-logging/implementing-siem-soar-platforms/priority-logs)
- [ASD/ACSC: Implementing SIEM and SOAR platforms, practitioner guidance](https://www.cyber.gov.au/business-government/detecting-responding-to-threats/event-logging/implementing-siem-soar-platforms/practitioner-guidance)
- [Open Cybersecurity Schema Framework (OCSF)](https://github.com/ocsf/ocsf-schema)
- See also `kb/08-defensive/soc-detection-ir.md`, `kb/08-defensive/detection-engineering.md`, `kb/08-defensive/cloud-incident-response.md`
