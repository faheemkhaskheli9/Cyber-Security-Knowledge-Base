# OT and Industrial Control System Security

## What
**Operational technology (OT)** monitors and controls physical processes: power, water, manufacturing, building systems, transport. **Industrial control systems (ICS)** are its core, made of PLCs, safety controllers, operator screens (HMIs), engineering workstations, historians and SCADA servers. `kb/10-emerging/iot-ot-social-physical.md` introduces the Purdue levels; this file covers running a security program for OT.

## Why it matters
- The priority order differs from IT: safety of people first, then availability and integrity of the process, then confidentiality.
- Equipment runs for decades, often without authentication, and cannot be patched or restarted on an IT schedule.
- Attackers do not need special skill. Government advisories describe hacktivists reaching operator screens that were exposed to the internet with default or weak passwords.
- Loss of IT systems alone can stop production, when operators cannot bill, schedule or trust the link between the networks.

## Attacks
*How attackers reach and affect control systems, for authorized testing only and never on a live process. Each item lists the defense.*

| Attack | How it works | Defense |
|---|---|---|
| Exposed HMI or remote access | A device is on the public internet with a default password | Remove it from the internet; VPN or broker with MFA; change defaults |
| Pivot from IT | A shared directory, dual-homed server or historian bridges both networks | DMZ, separate identity domain, no direct IT-to-control path |
| Engineering workstation compromise | The attacker uses the vendor's own software to change logic | Hardened dedicated machine, application control, controller key switch in run mode |
| Unauthenticated protocol commands | Many industrial protocols accept any write request | Segmentation, protocol-aware firewall rules, monitoring for writes from new sources |
| Supplier access | A vendor modem or always-on tunnel is abused | Enable on request, record sessions, use named accounts |
| Removable media | A technician's USB drive brings malware across the gap | Scanning station, approved media, port control |
| Loss of view or safety | Displays are falsified, or safety functions are disabled | Independent safety systems, manual procedures, alarms on logic change |

ATT&CK for ICS adds tactics that enterprise matrices lack, such as **Inhibit Response Function** and **Impair Process Control**.

Active scanning can crash old controllers. Test on a bench, a simulator or during a planned outage, with the process engineer present and written approval.

## Defenses

### 1. Know what you have
Build an asset inventory that includes firmware, communication partners, criticality and physical location. Start from passive traffic capture, project files and a walk through the plant. CISA and partners published inventory guidance in August 2025 and, in September 2025, guidance on keeping a definitive view of the whole architecture. Record connections as well as devices, including cellular modems.

### 2. Do the five basic things
1. Take OT devices off the public internet.
2. Change default passwords.
3. Secure remote access with MFA, and only when needed.
4. Segment IT from OT.
5. Practice manual operation, and keep offline backups of logic, configurations and recipes.

CISA's May 2025 fact sheet lists these same priorities for operators.

### 3. Design connectivity on purpose
- Group assets into zones by function and risk, and control each conduit between them (the IEC 62443 approach).
- Put historians, patch servers and file transfer in a DMZ, with connections started from the more trusted side.
- Use a unidirectional gateway where data must leave and nothing may enter.
- Be able to cut the IT link and continue safely. Decide in advance who may order that.

### 4. Manage change and vulnerabilities by risk
Ask whether a flaw is reachable, whether it affects safety or control, and what else protects the asset. Then patch at the next outage, isolate, disable the function or monitor. Keep a signed-off copy of controller logic, and compare it with the running version regularly.

### 5. Monitor passively
Mirror traffic to a sensor that understands industrial protocols. Alert on new devices, new talkers, logic downloads, mode changes, writes outside maintenance windows and remote sessions at unusual hours. Send alerts to people who can phone the control room.

### 6. Respond with operations
Write playbooks together with plant staff. Isolating a host may be more dangerous than leaving it on. Define safe states, local manual control, vendor contacts, and spare controllers with known-good firmware. Rehearse (`kb/08-defensive/tabletop-exercises.md`).

### 7. Buy better
Require unique credentials, authenticated protocols, signed firmware, logging, an SBOM and a stated support period in contracts (`kb/09-governance/third-party-risk-management.md`).

### Current guidance
NIST SP 800-82 Rev. 3 (September 2023) is the final OT security guide. An initial public draft of Rev. 4 was published in September 2026; use Rev. 3 until it is final.

## How to verify
- Search internet exposure services for your own address ranges and cellular modems.
- Compare the inventory with a passive capture from one production cell.
- Restore a controller's logic to a spare unit from the offline backup, on a bench.
- Trace every route from the office network to a controller, and test that the blocked ones fail.
- Disconnect the IT link during a planned window and see what stops.
- Ask the night shift whom they call when a screen behaves strangely.

## References
- [NIST SP 800-82 Rev. 3: Guide to OT Security](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [NIST SP 800-82 Rev. 4 (initial public draft)](https://csrc.nist.gov/pubs/sp/800/82/r4/ipd)
- [CISA: Primary mitigations to reduce cyber threats to OT (PDF)](https://www.cisa.gov/sites/default/files/2025-05/fact-sheet-primary-mitigations-to-reduce-cyber-threats-to-operational-technology-508c.pdf)
- [CISA and partners: OT asset inventory guidance](https://www.cisa.gov/resources-tools/resources/foundations-ot-cybersecurity-asset-inventory-guidance-owners-and-operators)
- [CISA and partners: Definitive view of your OT architecture](https://www.cisa.gov/resources-tools/resources/creating-and-maintaining-definitive-view-your-operational-technology-ot-architecture)
- [ASD/ACSC: Secure connectivity principles for OT](https://www.cyber.gov.au/business-government/secure-design/operational-technology-environments/secure-connectivity-principles-for-operational-technology)
- [Joint advisory: Pro-Russia hacktivists and critical infrastructure](https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories/pro-russia-hacktivists-conduct-opportunistic-attacks-against-us-and-global-critical-infrastructure)
- [MITRE ATT&CK for ICS](https://attack.mitre.org/matrices/ics/)
- See also `kb/10-emerging/iot-ot-social-physical.md`, `kb/02-network/secure-remote-access-and-ztna.md`, `kb/02-network/network-security.md`
