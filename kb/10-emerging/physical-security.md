# Physical Security for Information Systems

## What
**Physical security** protects people, buildings, equipment and media from unauthorized access, theft, damage and environmental failure. For information security it answers one question: what can someone do who is standing next to the system? `kb/10-emerging/iot-ot-social-physical.md` gives a short overview; this file covers zones, access cards, visitors, equipment and testing.

## Why it matters
- Physical access defeats many logical controls. A person at the machine can remove a disk, attach a device, reset a switch or walk out with a laptop.
- Ordinary spaces matter: network cabinets in corridors, printers, meeting-room ports, shared office buildings and home offices.
- Access cards are often old technology that can be copied, while the door log records the copy as the real employee.
- Doors, cameras and building controls are networked computers with their own vulnerabilities.

## Attacks
*How attackers gain physical access, for authorized testing only, with written permission from both the client and the building owner. Each item lists the defense.*

| Attack | How it works | Defense |
|---|---|---|
| Tailgating | Follows staff through a door, carrying boxes or wearing a uniform | Turnstiles for critical zones, visible badges, staff who are supported when they ask |
| Card cloning | Some systems check only the card's serial number (UID), which is easy to copy; MIFARE Classic cryptography is broken | Modern cards with mutual authentication, readers that reject legacy modes |
| Pretext visit | Claims to be a contractor, inspector or courier | Booked visits, call the host, escort |
| Rogue device | A small computer or keystroke logger is attached to a port or keyboard | Network access control, disabled spare ports, inspections, USB control |
| Unattended equipment | An unlocked screen or a laptop on a café table | Automatic lock, cable lock, remote wipe |
| Disk or memory theft | Storage is removed from a device or branch server | Full-disk encryption with TPM and PIN for high risk, locked racks |
| Discarded media | Documents, drives or copiers are thrown out with data | Shredding, verified erasure, disposal certificates |
| Power and cooling failure | Accident or sabotage stops the room | Redundant supply, sensors, tested generator |

## Defenses

### 1. Work in layers and zones
| Zone | Example | Typical control |
|---|---|---|
| Public | Reception, parking | Lighting, cameras, no live network ports |
| General | Offices | Badge, visitor escort, clean desk |
| Restricted | Finance, security operations | Separate access group, logged entry |
| Critical | Data center, network rooms, key storage | Two factors, two people for sensitive work, camera, regular access review |

Deter, detect, delay, respond: a lock only buys time, so someone must notice and arrive before that time ends.

### 2. Modernize access cards
- Find out what the reader really checks. If it is the UID or a legacy card, assume that it can be copied.
- NXP recommends its newer MIFARE Plus or DESFire families instead of Classic for new access systems. Configure them in the secure mode: a modern card running in Classic-compatible mode keeps the old weakness.
- Use keys unique to your organization and per card, not the supplier's defaults.
- Plan the migration by zone. Dual-technology cards help, but the old side stays exploitable until the last old reader is disabled.
- Add a PIN or phone credential for critical zones.
- Connect badge removal to HR leaving processes, and review access groups every quarter.

### 3. Handle visitors and suppliers
Register in advance, check identity, issue a dated badge that looks different, escort, and collect the badge on exit. Give cleaners, guards and maintenance staff the same vetting and logging as other people with keys. Keep a log of physical keys and re-key when one is lost.

### 4. Protect equipment and media
- Lock racks and cabinets, and label cables without revealing purpose.
- Encrypt every portable device and branch server.
- Set boot passwords and disable boot from external media (`kb/04-cloud-infra/firmware-and-boot-security.md`).
- Track media from purchase to destruction, and hold evidence of destruction.
- Give travelers clean devices when the destination or data justifies it.

### 5. Secure the security systems
Put cameras, door controllers and alarms on their own network segment. Change default passwords, patch them, and restrict remote access by the installer. Keep footage only as long as policy and privacy law allow, tell people that they are recorded, and synchronize clocks with other logs.

### 6. Plan for the environment
Assess fire, water, heat, power and access loss for each site. Test failover, battery and generator under load. Decide which doors fail open for escape and which fail locked, always putting life safety first.

### 7. Link physical and digital detection
Alert when a badge is used in one city while the same person signs in from another, when a critical door is held open, or when an unknown device appears on a wired port. Give guards a direct route to the security team.

## How to verify
- Commission an authorized walk-through. The tester carries a signed letter with two emergency contacts, and the police or guards are informed where needed.
- Copy your own test card with owned equipment, and try it at one agreed reader.
- Compare active badges with the current staff list.
- Plug an unapproved device into five wall ports and see what connects.
- Pick three retired drives and find their destruction records.
- Ask for footage of a given door and time, and measure how long it takes.

## References
- [NXP: MIFARE Classic information for system integrators](https://www.mifare.net/products/chip-card-ics/mifare-classic/information-for-system-integrators/)
- [NXP: MIFARE Classic FAQ](https://www.mifare.net/products/chip-card-ics/mifare-classic/frequently-asked-questions/)
- [Securing: How MIFARE Classic cards work](https://www.securing.pl/en/how-mifare-classic-cards-work/)
- [GuidePoint Security: How attackers copy RFID cards](https://www.guidepointsecurity.com/blog/how-hackers-steal-your-rfid-cards/)
- See also `kb/10-emerging/iot-ot-social-physical.md`, `kb/10-emerging/social-engineering-and-deepfakes.md`, `kb/04-cloud-infra/os-hardening.md`
