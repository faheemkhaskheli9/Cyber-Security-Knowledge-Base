# Threat Hunting

## What
**Threat hunting** is a proactive, human-led search for attacker activity that existing alerts have not caught. It starts from a question rather than an alert, and it ends with an answer, a documented method and usually a new detection. It is not alert triage, and it is not only matching a list of indicators.

The **PEAK** framework (Prepare, Execute, Act with Knowledge) describes three kinds of hunt: **hypothesis-driven**, **baseline** (exploratory data analysis) and **model-assisted**. It builds on the earlier Sqrrl (2015) and TaHiTI (2018) methods.

## Why it matters
- Attackers with valid accounts and built-in tools create few classic alerts.
- A hunt that finds no intruder still pays: it exposes missing logs, misconfigurations, forgotten accounts and policy violations.
- It is the research stage for detection engineering. A method that works by hand can become a rule.
- Baselines built in calm times make real incidents faster to scope.

## Attacks
*Attacker behavior worth hunting, for authorized testing only. Each item lists what to look for and the defense.*

| Behavior | Hunt idea | Defense if found |
|---|---|---|
| Valid account abuse | Sign-ins that are new for that user by country, device, application or hour | Revoke sessions, phishing-resistant MFA, conditional access |
| Built-in tool misuse | Rare parent and child process pairs; script hosts with network connections | Application control, attack surface reduction rules |
| Persistence | New services, scheduled tasks, OAuth grants or mailbox rules, sorted by rarity | Remove, then alert on creation |
| Command and control | Regular connections to rare destinations with similar sizes | Egress filtering, DNS logging (`kb/02-network/dns-security.md`) |
| Lateral movement | Admin logons from a workstation to many hosts in a short time | Tiered administration, blocked workstation-to-workstation traffic |
| Data staging | Large archives in odd folders, then an upload to a new service | Data loss controls (`kb/09-governance/data-security-and-dlp.md`) |

Attackers also work against hunters by copying normal names, spacing their beacons irregularly and clearing local logs. Compare several data sources, and rely on copies the host cannot alter.

## Defenses

### 1. Prepare
- Check that you have the data: endpoint process and network events, identity, DNS and cloud audit logs, kept long enough to see slow activity.
- Choose a topic from threat intelligence, a recent incident, a purple team gap or a critical asset.
- Write a testable hypothesis using **ABLE**: Actor (optional), Behavior, Location and Evidence. Example: "Someone uses remote management tools we do not approve (behavior) on finance laptops (location), visible as a signed remote-access binary with outbound connections (evidence)."
- Set a time box, and agree with incident response on what happens if you find something.

### 2. Execute
Move from broad to narrow:
1. **Baseline**: count values, look at the distribution, learn what normal is.
2. **Stack**: group by a field and sort by frequency. Rare is interesting, not guilty.
3. **Filter** the explained items, and record why each was explained.
4. **Pivot** on a lead to the same user, host, hash, address or time.
5. **Test the opposite**: what would you see if the hypothesis were false?

A stacking query in generic SQL:

```sql
SELECT parent_name, process_name, COUNT(DISTINCT host) AS hosts, COUNT(*) AS runs
FROM process_events
WHERE event_time >= CURRENT_DATE - INTERVAL '30' DAY
GROUP BY parent_name, process_name
HAVING COUNT(DISTINCT host) <= 3
ORDER BY hosts, runs;
```

### 3. Act with knowledge
- If you find evidence of compromise, stop hunting and start incident response. Preserve evidence, and do not alert the intruder by deleting one artifact (`kb/08-defensive/digital-forensics.md`).
- Turn repeatable logic into a detection (`kb/08-defensive/detection-engineering.md`).
- File tickets for missing logs, weak settings and stale accounts.
- Store the hunt: hypothesis, data, queries, time range, results, gaps and when to repeat.

### 4. Use models with care
Clustering, anomaly scores and language models can rank leads and draft queries. They also flag rare but normal activity and miss what looks average. Keep the query and the evidence visible, and have a person confirm each conclusion.

### 5. Respect privacy
Hunts read employee activity. Work from an approved scope, limit personal data in notes, log hunters' own access and involve HR or legal through the insider threat process when a named person becomes the subject (`kb/08-defensive/insider-threat.md`).

### 6. Measure the program
Count hunts completed, detections and fixes produced, visibility gaps closed, and time from hunt to detection. Do not measure by intruders found: that number rewards nothing useful and will often be zero.

## How to verify
- Read the last three hunt records. Could another analyst repeat them?
- Seed a harmless simulated behavior on a test host and see whether the hunt method finds it.
- Trace one hunt finding to a merged detection or a closed ticket.
- Confirm that queries over the full retention period complete in a usable time.

## References
- [Splunk SURGe: Introducing the PEAK threat hunting framework](https://www.splunk.com/en_us/blog/security/peak-threat-hunting-framework.html)
- [PEAK: hypothesis-driven hunting](https://www.splunk.com/en_us/blog/security/peak-hypothesis-driven-threat-hunting.html)
- [PEAK: baseline hunting](https://www.splunk.com/en_us/blog/security/peak-baseline-hunting)
- [MITRE ATT&CK Data Components](https://attack.mitre.org/datacomponents)
- See also `kb/08-defensive/soc-detection-ir.md`, `kb/08-defensive/deception-and-honeytokens.md`, `kb/01-foundations/frameworks-attack-models.md`
