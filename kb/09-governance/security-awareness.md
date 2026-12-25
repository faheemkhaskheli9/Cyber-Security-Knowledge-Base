# Security Awareness and Human Risk

## What
**Security awareness** is the program that helps people recognize, report and avoid security problems in their own work. It includes onboarding and role-based training, phishing simulations, reporting channels, and the design changes that remove the need for people to be perfect. "Human risk management" is the wider term for measuring and reducing risk that comes from everyday behavior.

## Why it matters
- Staff see attacks first. A quick report lets the security team remove a message from other mailboxes or block an account before more people are affected.
- Several frameworks and laws require training (PCI DSS, HIPAA, NIS2), so a program will exist anyway. The question is whether it changes anything.
- Evidence for generic training is weak. An eight-month randomized study at UCSD Health, with 10 simulated campaigns and more than 19,500 employees, found no significant difference in phishing failures according to how recently people had done annual training. Embedded lessons shown after a click had little effect: over a third of those pages were closed immediately. People who completed interactive lessons were 19% less likely to fall for a later lure.
- In the same study the lure mattered greatly: failure rates per message ranged from 1.8% to 30.8%. The authors recommend more investment in technical countermeasures.

## Attacks
*How awareness programs fail and how attackers use the gaps, for authorized testing only. Each item lists the defense.*
- **Believable context**: messages about payroll, leave or a real supplier succeed where generic lures fail. Defense: phishing-resistant MFA, email authentication and payment controls that hold after a click.
- **Other channels**: training covers email while the attack arrives by phone, SMS or chat. Defense: include them in exercises (`kb/10-emerging/social-engineering-and-deepfakes.md`).
- **Fear of blame**: a person who clicked stays silent for a day. Defense: a no-blame policy, thanks for reports, and no public click lists.
- **Click-rate theater**: easy lures produce a falling graph and no reduction in risk. Defense: compare lures of similar difficulty and track reporting instead.
- **Policy fatigue**: rules that block real work create workarounds and shadow IT. Defense: fix the process, then train.
- **Training as the only control**: risk is "accepted" because staff were told not to click. Defense: record training as a supporting control, never the sole one for a high risk.

## Defenses

### 1. Remove the hazard before training on it
Work in this order:
1. Block or filter: email authentication, attachment and link controls, web filtering (`kb/02-network/email-security.md`).
2. Make mistakes harmless: passkeys, managed devices, least privilege, application control.
3. Make the safe path the easy one: password manager, single sign-on, approved file sharing.
4. Train for what is left.

### 2. Train by role
| Group | What they need |
|---|---|
| Everyone | How to report, use of the password manager and passkeys, verifying unusual requests, lost device steps |
| Helpdesk | Identity checks for resets, pressure tactics, escalation |
| Finance and HR | Callback and dual approval, changes to bank or payroll details, handling personal data |
| Developers | Secure coding in their own language, secrets, dependency risk (`kb/06-secure-sdlc/secure-code-review.md`) |
| Administrators | Separate admin accounts, session hygiene, change control |
| Executives and assistants | Targeted impersonation, travel, crisis decisions and exercises |

Keep modules short and interactive, and time them near the relevant task: helpdesk training before the phone queue opens, not a yearly bundle.

### 3. Run phishing simulations carefully
- Get approval from leadership, HR, legal and, where required, employee representatives. State the purpose and who sees individual data.
- Avoid lures that promise bonuses or threaten jobs or health. They damage trust and teach little.
- Use them to test the reporting route and the response team as well as the recipient.
- Offer extra help to repeat clickers, and check whether their job simply requires opening mail from strangers. Give those roles stronger technical isolation.

### 4. Make reporting effortless
- One button in the mail client, and one number or chat channel for everything else.
- Answer every report. A short "this was malicious, thank you" sustains reporting better than a poster.
- Connect reports to response so that a confirmed message is removed from all mailboxes.

### 5. Build a network
Security champions in each team carry questions both ways. Give them time, early information and access to the security team, and do not make them unpaid auditors.

### 6. Measure what matters
- Reporting rate and time to first report for simulated and real messages.
- Share of accounts with phishing-resistant MFA and share of staff using the password manager.
- Number of incidents where a process control stopped the loss after a person was fooled.
- Completion rate only as compliance evidence, never as proof of effect (`kb/09-governance/security-metrics.md`).

## How to verify
- Send a report from an ordinary account, inside and outside working hours, and time the reply.
- Compare two simulations of similar difficulty, using reporting rate and time to first report.
- For your top three human-related risks, confirm that a technical control stands behind the training.
- Ask staff in different teams what happens to someone who reports their own mistake.
- Check that new helpdesk and finance staff finish role training before they get system access.

## References
- [UC San Diego: study of phishing training effectiveness](https://today.ucsd.edu/story/cybersecurity-training-programs-dont-prevent-employees-from-falling-for-phishing-scams)
- [Paper: Understanding the Efficacy of Phishing Training in Practice (PDF)](https://sysnet.ucsd.edu/~voelker/pubs/phishtrain-oakland25.pdf)
- See also `kb/09-governance/grc-compliance-privacy.md`, `kb/09-governance/security-metrics.md`, `kb/08-defensive/insider-threat.md`
