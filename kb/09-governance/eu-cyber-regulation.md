# EU Cyber Regulation: NIS2, DORA and the Cyber Resilience Act

## What
Three EU laws set most security duties for organizations and products in the European market:
- **NIS2** (Directive 2022/2555): risk management and incident reporting for essential and important entities in listed sectors. It is a directive, so national law sets the details.
- **DORA** (Regulation 2022/2554): digital operational resilience for financial entities and their technology suppliers. It has applied directly since 17 January 2025.
- **CRA** (Regulation 2024/2847, Cyber Resilience Act): security requirements for products with digital elements, meaning most connected hardware and software placed on the EU market.

The GDPR still applies to personal data, and the AI Act to AI systems (`kb/10-emerging/ai-llm-security.md`). This is an engineer's overview, not legal advice. Status checked in December 2026.

## Why it matters
- Reporting clocks start within hours. A team that first reads the law during an incident will miss them.
- CRA vulnerability and incident reporting is already in force: since 11 September 2026 manufacturers report through ENISA's Single Reporting Platform. The main product obligations apply from 11 December 2027.
- Duties reach companies outside the EU that sell there, and flow down contracts to suppliers that are not regulated themselves.
- NIS2 makes management bodies approve and oversee the measures, so this is not only an IT matter.

## Attacks
*How compliance fails during a real attack. Each item lists the defense.*

| Failure | How it happens | Defense |
|---|---|---|
| Missed clock | Nobody records when the team became aware | Log the time of awareness and classification; assign a reporting duty officer |
| Wrong authority | One incident triggers several laws | A one-page matrix of law, trigger, recipient and deadline |
| Unknown scope | A subsidiary or product line was never assessed | Yearly applicability review, and one at each merger or launch |
| Supplier silence | The provider tells you after your own deadline | Contract notice periods shorter than yours |
| Unsupported component | A shipped library has no maintainer or update path | SBOM, component owners, a stated support period |
| Paper controls | The policy exists, the control does not | Test evidence, not documents (`kb/09-governance/security-metrics.md`) |

## Defenses

### 1. Decide what applies
Ask: which sector and size are we, in which countries? Are we a financial entity, or do we supply one? Do we place software or hardware on the EU market, including free apps tied to a paid service? Record the answer, the reasoning and who approved it. Open-source stewards and non-commercial projects have lighter or no duties under the CRA; check the text.

### 2. Know the reporting clocks
| Law | First report | Next | Final |
|---|---|---|---|
| NIS2, significant incident | Early warning within 24 hours of awareness | Notification within 72 hours (24 for trust service providers) | One month after the notification |
| DORA, major ICT incident | Within 4 hours of classifying it as major, and no later than 24 hours after awareness | Intermediate report within 72 hours of the first | One month after the latest intermediate report |
| CRA, actively exploited vulnerability or severe incident | Early warning within 24 hours | Notification within 72 hours | Final report; the deadline differs by case |
| GDPR, personal data breach | Within 72 hours of awareness, where feasible | Updates in phases | None fixed |

Prepare templates, portal accounts and out-of-hours contacts in advance, and rehearse them (`kb/08-defensive/tabletop-exercises.md`).

### 3. Map the controls once
NIS2 Article 21(2) lists ten minimum measures. Most map to work you already do:

| NIS2 theme | Where in this KB |
|---|---|
| Risk analysis and policies | `kb/09-governance/grc-compliance-privacy.md` |
| Incident handling | `kb/08-defensive/soc-detection-ir.md` |
| Backup, continuity, crisis management | `kb/08-defensive/ransomware-resilience.md` |
| Supply chain security | `kb/09-governance/third-party-risk-management.md` |
| Secure acquisition, development, vulnerability handling | `kb/06-secure-sdlc/secure-sdlc-and-supply-chain.md` |
| Measuring effectiveness | `kb/09-governance/security-metrics.md` |
| Cyber hygiene and training | `kb/09-governance/security-awareness.md` |
| Cryptography | `kb/05-identity-crypto/cryptography.md` |
| Staff security, access control, assets | `kb/05-identity-crypto/identity-access.md` |
| Multi-factor and secured communication | `kb/05-identity-crypto/passkeys-and-webauthn.md` |

Digital infrastructure, managed service and online platform providers also have detailed rules in Implementing Regulation 2024/2690, with ENISA guidance that lists example evidence.

### 4. DORA specifics
The regulation has five pillars: ICT risk management, incident reporting, resilience testing, third-party risk and information sharing. Financial entities keep a **register of information** on ICT contracts, and selected ones undergo threat-led penetration testing. Suppliers should expect audit rights, exit plans, subcontractor transparency and incident support in contracts.

### 5. CRA specifics
For each product: assess risk, ship secure defaults without known exploitable vulnerabilities, provide security updates through a declared support period, keep an SBOM, publish a disclosure contact, and hold technical documentation for conformity assessment. Begin with the vulnerability intake and reporting process, because that part is already live (`kb/06-secure-sdlc/product-security-incident-response.md`).

### 6. Keep evidence as you work
Store tickets, test results, approvals and logs against each control. One control set mapped to several laws costs less than three separate programs.

## How to verify
- Run a drill in which one incident hits a product, personal data and a financial customer. Which reports are due, to whom, by when?
- Log in to the national and ENISA portals with the accounts you would use at night.
- Choose five NIS2 themes and ask for evidence dated within the last year.
- Pick a released product and produce its SBOM, support end date and vulnerability contact.
- Check the current legal text and national rules before relying on any date here.

## References
- [NIS2 Article 21 measures, overview](https://docs.modulos.ai/frameworks/nis2/cybersecurity-measures)
- [Implementing Regulation (EU) 2024/2690](https://eur-lex.europa.eu/eli/reg_impl/2024/2690)
- [ENISA: NIS2 technical implementation guidance](https://www.enisa.europa.eu/publications/NIS2-technical-implementation-guidance)
- [ENISA: NIS2 incident reporting (PDF)](https://enisa.europa.eu/topics/cybersecurity-education/awareness-campaigns/network-and-information-systems-directive-2-nis2/files/enisa_nis2_infogr05_incident-reporting.pdf)
- [EIOPA: DORA](https://www.eiopa.europa.eu/digital-operational-resilience-act-dora_en)
- [Austrian FMA: DORA incident reporting](https://www.fma.gv.at/en/dora-ict-related-incidents/)
- [European Commission: CRA reporting obligations](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting)
- [ENISA: CRA Single Reporting Platform launched](https://www.enisa.europa.eu/news/the-cra-single-reporting-platform-is-launched)
- [Cyber Resilience Act, Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj)
- See also `kb/09-governance/grc-compliance-privacy.md`, `kb/09-governance/third-party-risk-management.md`, `kb/10-emerging/ai-llm-security.md`
