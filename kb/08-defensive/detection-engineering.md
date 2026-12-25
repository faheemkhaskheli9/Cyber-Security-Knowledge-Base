# Detection Engineering

## What
**Detection engineering** is the practice of turning knowledge of attacker behavior into tested, versioned and maintained alerts. It treats a detection like software: it has a requirement, an owner, source control, tests, a release and an end of life. `kb/08-defensive/soc-detection-ir.md` covers where detection sits in a SOC; this file covers how to build detections that last.

## Why it matters
- Vendor rules cover common tools, not your administrators, applications and critical data.
- Rules rot silently. A renamed log field, a disabled audit policy or a broken forwarder stops an alert without any error, and nobody notices until an incident.
- Noisy rules are a security problem: analysts learn to close them, and the real event is closed with the rest.
- ATT&CK gives a common structure. Since version 18 (October 2025), techniques link to **Detection Strategies** made up of platform-specific **Analytics**, in place of the old free-text detection notes. Data Sources were deprecated and **Data Components** kept, so mappings and tooling built on the old objects need updating.

## Attacks
*How attackers slip past detections, for authorized testing only. Each item lists the defense.*

| Attack | How it works | Defense |
|---|---|---|
| Changing the artifact | New hash, domain, file name or tool build defeats an indicator match | Detect the behavior the technique cannot avoid, such as a process reading credential memory |
| Renamed or built-in tools | Trusted binaries do the work, so names look normal | Use parent process, command line, signer, network destination and rarity together |
| Hiding in an exclusion | Activity runs from a path or account the rule ignores | Narrow, reviewed, expiring exclusions; alert on changes to them |
| Stopping telemetry | Logging or an agent is disabled first | Heartbeat alerts for silent sources; send logs off the host at once |
| Slow activity | Volume stays below a short-window threshold | Longer windows and per-entity baselines (`kb/08-defensive/threat-hunting.md`) |
| Alert flooding | Many low-value alerts bury one that matters | Group by entity, rate-limit, score risk across alerts |

## Defenses

### 1. Start from a requirement
Write down, before the query: which threat or technique, which asset, what the responder will do, and how quickly. If nobody would act on the alert, collect the data for hunting but do not page anyone. Prioritize with your threat model, recent incidents, red and purple team findings, and advisories relevant to your sector.

### 2. Check the data first
- Confirm the Data Component exists: is the event generated, collected, parsed and kept long enough?
- Track field names against a schema (Elastic Common Schema, OCSF or your own), so a rule survives a source change.
- Record collection gaps as risks with an owner.

### 3. Write for behavior
A Sigma rule keeps the logic portable across SIEM products. This one looks for shadow copies being deleted, a common step before ransomware encryption (`kb/08-defensive/ransomware-resilience.md`):

```yaml
title: Shadow Copy Deletion via Built-in Tools
id: 3f1c2d9e-6b7a-4c55-9d0e-1a2b3c4d5e6f
status: experimental
description: Built-in Windows tools used to delete volume shadow copies
logsource:
  category: process_creation
  product: windows
detection:
  vssadmin:
    Image|endswith: '\vssadmin.exe'
    CommandLine|contains|all: ['delete', 'shadows']
  wmic:
    Image|endswith: '\wmic.exe'
    CommandLine|contains|all: ['shadowcopy', 'delete']
  condition: vssadmin or wmic
falsepositives:
  - Backup software that rotates shadow copies
level: high
tags:
  - attack.impact
  - attack.t1490
```

Prefer several weaker signals joined on one user or host over a single fragile string match.

### 4. Document each detection
Keep these fields beside the rule: goal, ATT&CK technique, data needed, logic in plain words, known false positives, blind spots, triage steps, response action, owner and last test date. The triage steps are what make an alert usable at night.

### 5. Ship through a pipeline
1. Open a pull request with the rule, its document and test events.
2. CI checks syntax, required fields and unique IDs, and runs the rule against malicious and benign samples.
3. Run it silently against recent history to estimate volume.
4. Deploy from the repository, not by hand in the console. Alert on drift.
5. Review after a fixed period: promote, tune or drop.

### 6. Test continuously
Run small, safe simulations of the technique on test hosts, for example with Atomic Red Team or Caldera, and confirm that the alert fires with the right context (`kb/07-offensive/purple-teaming.md`). Schedule critical ones, because a test that passed last year says nothing about today's log pipeline.

### 7. Tune and retire
- Fix the cause of a false positive in the logic before adding an exclusion.
- Give each exclusion a reason, an owner and an expiry date.
- Retire rules for systems you no longer run, and rules that have a better replacement.

## How to verify
- Pick five critical detections. Trigger each one safely today and time event to alert.
- Stop a log source on a test host and confirm that you are told.
- Choose a rule at random: can you find its owner, tests, triage steps and last change?
- Compare the ATT&CK coverage map with test results, and mark as covered only what has fired recently.
- Search mappings and dashboards for the deprecated Data Source objects.

## References
- [MITRE ATT&CK: October 2025 updates (v18)](https://attack.mitre.org/resources/updates/updates-october-2025/)
- [ATT&CK Data Model: detections](https://mitre-attack.github.io/attack-data-model/docs/principles/attack-detections)
- [ATT&CK Data Components](https://attack.mitre.org/datacomponents)
- [Sigma rules and specification](https://github.com/SigmaHQ/sigma)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- See also `kb/08-defensive/soc-detection-ir.md`, `kb/08-defensive/siem-and-soar.md`, `kb/06-secure-sdlc/security-logging-and-monitoring.md`
