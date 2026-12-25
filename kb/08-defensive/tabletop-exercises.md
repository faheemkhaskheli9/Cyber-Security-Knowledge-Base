# Tabletop Exercises

## What
A **tabletop exercise** is a facilitated discussion in which the people who would handle an incident talk through a realistic scenario, step by step, without touching live systems. It tests decisions, roles, contacts and plans. A functional exercise or purple team goes further and tests the technology (`kb/07-offensive/purple-teaming.md`).

## Why it matters
- Most painful delays in an incident are organizational: who may shut down a sales system, who calls the regulator, where the contact list is when email is down.
- Plans that were never rehearsed contain wrong phone numbers, people who left and steps that depend on the encrypted server.
- It is a cheap control to test, and auditors, insurers and rules such as DORA expect evidence of testing.
- CISA offers free Tabletop Exercise Packages with editable scenarios, slides and templates, so a small team can start without a consultant.

## Attacks
*Scenarios worth rehearsing, as discussion only and for authorized exercises. Each item lists the capability it tests.*

| Scenario | Difficult moment | Defense it tests |
|---|---|---|
| Ransomware on a Friday night | Backups are reachable from the domain; a ransom note claims stolen data | Isolation authority, offline restore, extortion decision (`kb/08-defensive/ransomware-resilience.md`) |
| Helpdesk impersonation | An administrator's MFA was reset by a caller an hour ago | Session revocation, reset procedure, admin tiering |
| Key supplier breached | They will not say what was taken | Contract contacts, access cut-off, customer notice |
| Cloud key leaked | Unknown resources are running in an unused region | Credential rotation, cloud logs, cost controls |
| Deepfake payment request | Money left 40 minutes ago | Bank recall contacts, dual approval |
| Exploited vulnerability in your own product | A reporter plans to publish tomorrow | Product response and legal reporting duties |
| Identity provider outage | Nobody can sign in, including responders | Break-glass accounts, out-of-band communication |

Scenario documents describe how to hurt your organization. Restrict them, and mark all exercise messages clearly so that nobody mistakes them for real alerts.

## Defenses

### 1. Set the objective
Choose two or three questions, such as "Can we decide on containment within 30 minutes?" Pick the audience to match: executives decide on money, law and communication; technical teams decide on isolation and evidence. Mixing both works only if each group has something to do.

### 2. Assign roles
- **Facilitator**: presents events, keeps time, asks questions, does not solve the problem.
- **Players**: act in their real roles, with their real authority.
- **Scribe**: records decisions, times, assumptions and gaps.
- **Evaluator**: compares the discussion with the plan.
- **Subject expert**: answers "what would the logs show?" so the group does not stall.

Invite legal, communications, HR, the service owner and a key supplier when the scenario needs them. Send deputies sometimes: real incidents happen during holidays.

### 3. Write the scenario
Use your own systems, names of products and recent threats. Plan three to six **injects**, each a new fact that forces a decision:
1. An odd alert or a customer call.
2. Evidence that it is larger than expected.
3. A trade-off, such as stopping production or losing evidence.
4. Outside pressure: a journalist, a regulator's clock, an attacker's message.
5. A failure of something in the plan, for example chat is down.
6. Recovery: how do you know it is safe to reconnect?

### 4. Run it
- Two hours is enough for one scenario with an hour of discussion afterward.
- State the ground rules: no blame, no trick questions, accept the scenario, speak from what you would really do.
- Ask for specifics. "We would restore" becomes "Who, from which backup, how long, tested when?"
- Let silence work. The gap that nobody can answer is the result you came for.
- Hold the first few minutes with email and chat declared unavailable.

### 5. Use the results
- Do a short review at once while memory is fresh, then write a report within two weeks: strengths, gaps, actions.
- Give each action one owner and a date, and track it with other risks.
- Update the plan, contact list and playbooks.
- Re-run the failed part. An exercise with no closed actions was a meeting.

### 6. Set a rhythm
Run at least one executive and one technical exercise a year, plus one after a major change such as a merger, new cloud platform or new regulation. Increase difficulty over time: discussion, then a walkthrough with real consoles, then a technical simulation, then a restore from backup.

## How to verify
- Read the last report and check how many actions are closed, with evidence.
- Call three numbers from the incident contact list, at least one outside office hours.
- Ask two executives separately who may take the main system offline, and compare the answers.
- Open the incident plan without the corporate network or single sign-on.
- Check that the reporting deadlines in the plan match current law (`kb/09-governance/eu-cyber-regulation.md`).

## References
- [CISA Tabletop Exercise Packages](https://cisa.gov/cisa-tabletop-exercises-packages)
- [CISA Tabletop Exercise Package documentation](https://www.cisa.gov/resources-tools/training/cisa-tabletop-exercise-package-documentation)
- [CISA exercise planner handbook (PDF)](https://www.cisa.gov/sites/default/files/2023-01/2_-_ctep_exercise_planner_handbook_2021_final_508.pdf)
- See also `kb/08-defensive/soc-detection-ir.md`, `kb/08-defensive/cloud-incident-response.md`, `kb/06-secure-sdlc/product-security-incident-response.md`
