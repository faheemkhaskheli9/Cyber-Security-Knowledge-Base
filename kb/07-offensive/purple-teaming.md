# Purple Teaming

## What
**Purple teaming** is a collaborative exercise in which people who emulate attacks and people who detect them work openly together, technique by technique, to improve detection and response. It is a way of working, not necessarily a separate team. A red team engagement asks "would we notice?"; a purple team asks "why did we not notice, and can we fix it this afternoon?"

The free Purple Team Exercise Framework (PTEF), version 4, uses four stages: **Cyber Threat Intelligence, Preparation, Exercise Execution and Lessons Learned**. It describes ad hoc, operationalized and dedicated purple teams as steps in maturity.

## Why it matters
- Red team reports arrive weeks later, when the logs have expired. Side-by-side work gives feedback in minutes.
- It checks the whole chain: was the event logged, collected, parsed, alerted on, understood and acted on?
- It replaces claimed ATT&CK coverage with observed results.
- It suits teams that are not ready for a covert red team exercise.

## Attacks
*Techniques to emulate, for authorized testing only, on named systems with written permission. Each item lists the detection and defense to confirm.*

| Technique to emulate | Typical safe test | Detection and defense to confirm |
|---|---|---|
| Phishing delivery (T1566) | A harmless attachment sent to a test mailbox | Filter verdict, user report route, message removal |
| Script execution (T1059) | A signed-in test user runs a benign encoded command | Script logging, EDR alert with command line, application control |
| Credential access (T1003) | A vendor-neutral test on a lab host with no real accounts | Memory protection, alert on access to credential storage |
| Account discovery (T1087) | Directory queries from a workstation | Rate-based detection, tiered administration |
| Remote services (T1021) | Admin logon between two test hosts | Blocked by segmentation, or alerted within target time |
| Inhibit recovery (T1490) | Delete a shadow copy created for the test | High-priority alert, isolated backups |

Risks of the exercise itself: tools left behind, real credentials exposed, a production outage, or responders treating it as real. Control these with named scope, test accounts, a deconfliction contact, a stop word, a cleanup list, and no destructive payloads. Libraries such as Atomic Red Team and Caldera run real actions, so read each test before running it and start in a lab.

## Defenses

### 1. Choose what to emulate
Use threat intelligence on actors that target your sector, your last incidents and your critical assets. Pick 5 to 15 techniques that form a plausible path. More than that turns into a checklist nobody follows up.

### 2. Prepare
- Get written authorization with systems, accounts, dates, techniques and contacts, as for any test (`kb/07-offensive/pentest-methodology.md`).
- Tell the SOC, IT operations and any managed provider. Cloud and SaaS providers may have testing rules.
- Confirm that logs arrive from every target before the day.
- Write the expected result for each technique: prevented, alerted, logged only, or nothing.
- Agree on who may change a rule during the session, and how it is reviewed later.

### 3. Execute one technique at a time
1. The operator explains the technique and its purpose, then announces the time and host.
2. The operator runs it.
3. Defenders look for it without hints for a fixed few minutes.
4. Everyone reviews the evidence: endpoint, identity, network, SIEM.
5. The group fixes what is quick (a missing audit setting, a field mapping, a rule) and repeats the test.
6. The scribe records the outcome and any longer-term action.

### 4. Record results consistently
| Outcome | Meaning | Typical action |
|---|---|---|
| Prevented | The control stopped it | Keep a regression test |
| Alerted | An alert fired with enough context | Check triage steps and time |
| Logged | Data existed, nobody was told | Write a detection |
| Not seen | No useful data | Fix collection, or accept the gap with an owner |

Also note time to alert, time to correct decision, and which team acted.

### 5. Follow through
- Turn each fix into a versioned detection or hardening change (`kb/08-defensive/detection-engineering.md`).
- Automate the passed tests, so that a broken log source shows up as a failed test.
- Clean up accounts, files, tools and temporary exclusions, and have someone else confirm.
- Share a one-page result with leadership: what we can now see that we could not before.

### 6. Grow the practice
Begin with one afternoon a quarter. Add a rolling program tied to new intelligence, then joint red team replays after each covert exercise. For regulated financial firms, supervisors' TIBER guidance includes a purple teaming phase after the red team test.

## How to verify
- Rerun three techniques from the last exercise without warning. Do the results match the record?
- Confirm that every "logged" or "not seen" result has a closed ticket or an accepted risk.
- Search for leftover test accounts, tools and exclusions.
- Compare the detection rate for the same techniques across two exercises.

## References
- [SCYTHE Purple Team Exercise Framework (GitHub)](https://github.com/scythe-io/purple-team-exercise-framework)
- [PTEF version 4](https://scythe.io/scythe-labs/purple-team-exercise-framework-v4)
- [SANS: Building an internal red team? Go purple first](https://www.sans.org/blog/building-internal-red-team-go-purple-first)
- [AFM: TIBER purple teaming guide (PDF)](https://www.afm.nl/~/profmedia/files/onderwerpen/tiber/purple-teaming-guide.pdf?la=nl-nl)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [MITRE Caldera](https://github.com/mitre/caldera)
- See also `kb/07-offensive/red-team-and-bug-bounty.md`, `kb/08-defensive/detection-engineering.md`, `kb/08-defensive/threat-hunting.md`
