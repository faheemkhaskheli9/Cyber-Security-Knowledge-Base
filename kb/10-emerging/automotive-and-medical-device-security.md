# Automotive and Medical Device Security

## What
Cars and medical devices are **safety-critical connected products**: a security flaw can injure someone. Both sectors now make cybersecurity a condition for market access. Vehicles need type approval under UN Regulation 155, and connected medical devices need security evidence for US and EU review. This file covers the shared engineering approach and the main rules of each sector.

## Why it matters
- Products stay in use for 10 to 20 years, longer than most software components are supported.
- Safety analysis assumes random failure. An attacker makes several unlikely things happen at once, so safety and security need a joint analysis.
- Owners and hospitals often cannot patch by themselves. The maker controls the update path.
- Regulators can refuse, delay or recall a product that lacks security evidence.

## Attacks
*How connected vehicles and devices are attacked, for authorized testing only, on equipment you own and never on a public road or a patient. Each item lists the defense.*

| Attack | How it works | Defense |
|---|---|---|
| Entry through connectivity | Infotainment, telematics, Bluetooth or a hospital network reaches an exposed service | Minimal services, memory-safe parsing, isolation from control functions |
| Bus injection | A node on an in-vehicle network sends forged messages, which classic CAN does not authenticate | Gateways between domains, authenticated messages (SecOC), plausibility checks |
| Keyless relay or cloning | Radio signals are extended or weak keys copied | Distance checks, modern cryptography, motion-sensing keys |
| Diagnostic port abuse | Service functions are open to any tool | Authenticated diagnostics, role-based functions, logging |
| Cloud or app takeover | A weak API lets one account control many vehicles or devices | Object-level authorization, rate limits, anomaly detection (`kb/03-application/api-security.md`) |
| Malicious update | An unsigned or old image is installed | Signed images, rollback protection, secure boot (`kb/04-cloud-infra/firmware-and-boot-security.md`) |
| Shared service password | One credential works on every unit of a medical device | Unique credentials, changeable by the hospital |
| Therapy or data manipulation | Commands or readings are changed on the way | Mutual authentication, integrity checks, safe limits enforced on the device |

## Defenses

### 1. Shared engineering lifecycle
1. Define the item, its interfaces, users and environment, including the workshop or the ward.
2. Analyze threats together with safety: which attack leads to which harm?
3. Turn risks into requirements that can be traced to design, code and test.
4. Enforce safety limits locally, so that a compromised network or cloud cannot exceed them.
5. Test with static analysis, fuzzing of every external interface, and independent penetration testing.
6. Produce an SBOM and monitor it (`kb/06-secure-sdlc/secure-sdlc-and-supply-chain.md`).
7. Plan updates, a disclosure route, end of support and secure disposal before launch.

### 2. Automotive rules
- **UN R155** requires a certified **cybersecurity management system (CSMS)** covering development, production and post-production, plus evidence for each vehicle type. **UN R156** does the same for software updates.
- In the EU the requirement applied to new whole-vehicle types from July 2022 and to existing types from July 2024.
- Great Britain added both regulations to its own type approval scheme in November 2025. For R155, new types are covered from 1 June 2026, complete and incomplete vehicles from 1 June 2027, and completed vehicles from 1 June 2028.
- **ISO/SAE 21434** is the engineering standard that maps closely to R155, including threat analysis and risk assessment (TARA). It does not grant approval by itself.
- Suppliers receive these duties through contracts, so agree on who monitors, who patches and for how long.

### 3. Medical rules
- **United States**: section 524B of the FD&C Act covers "cyber devices" and requires, among other things, an SBOM and a plan to handle vulnerabilities after release. The FDA's current premarket cybersecurity guidance dates from February 2026 and replaces the June 2025 version.
- **European Union**: the MDR and IVDR general safety requirements cover security, and MDCG 2019-16 rev. 1 explains the expectations for manufacturers.
- **IEC 81001-5-1** describes security activities in the health software lifecycle.
- Usability matters: a control that delays emergency care will be bypassed. Provide audited emergency access.

### 4. For hospitals and fleet operators
- Keep an inventory with software versions, network needs, support end date and maker contact.
- Segment devices by function, permit only required traffic and monitor for change.
- Ask for the SBOM and security documentation before purchase.
- Agree with clinical or operations staff how to isolate a device without harming a patient or stranding a driver.
- Wipe personal and patient data before resale or return.

### 5. After release
Collect vulnerability reports, component alerts and field anomalies in one place. Rate each by possible harm as well as exploitability. Tell users plainly what to do until the fix arrives, and report to the authority when the rules require it (`kb/06-secure-sdlc/product-security-incident-response.md`).

## How to verify
- Follow one threat from the analysis to a requirement, a test and a result.
- Attempt to install an unsigned image and an older signed image on a test unit; both must fail.
- Fuzz the most exposed interface on a bench, and confirm that the device reaches a safe state.
- Name a component from the SBOM and list every product and version that contains it within an hour.
- Read credentials from two units and confirm that they differ.
- Rehearse an urgent field update, including units that are offline.

## References
- [EUR-Lex: UN Regulation No 155](https://eur-lex.europa.eu/eli/reg/2025/5/oj)
- [UK Vehicle Certification Agency: Cyber security and software updating](https://www.vehicle-certification-agency.gov.uk/connected-and-automated-vehicles/cyber-security-and-software-updating/)
- [VCA: New GB type approval legislation](https://www.vehicle-certification-agency.gov.uk/blog/new-gb-type-approval-legislation-cyber-security-software-updates-introduced)
- [FDA: Medical device cybersecurity resources](https://www.fda.gov/medical-devices/medical-device-cybersecurity/cybersecurity-resources-medical-device-manufacturers-guidance-resources-and-faqs)
- [MDCG 2019-16 rev. 1: Guidance on cybersecurity for medical devices](https://ec.europa.eu/docsroom/documents/41863)
- [Comparison of medical device cybersecurity requirements (PMC)](https://www.ncbi.nlm.nih.gov/pmc/articles/PMC12301760/)
- See also `kb/10-emerging/ot-ics-security.md`, `kb/09-governance/eu-cyber-regulation.md`, `kb/01-foundations/threat-modeling.md`
