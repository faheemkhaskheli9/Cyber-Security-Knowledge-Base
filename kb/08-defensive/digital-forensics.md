# Digital Forensics: Evidence Collection and Analysis

## What
**Digital forensics** is the collection, examination, analysis and reporting of data from computers, networks, phones and cloud services in a way that preserves its integrity. NIST SP 800-86 describes these four phases and places them inside incident response. This file is about planning and process; `kb/08-defensive/dfir-malware-threat-intel.md` holds the command-level artifacts and Volatility notes.

## Why it matters
- Containment decisions depend on scope: which accounts, hosts and data were touched, and since when.
- Reimaging too early destroys the only record of the entry point, and the attacker returns the same way.
- Evidence may end up with a regulator, insurer, employment tribunal or court. RFC 3227 lists what it must be: admissible, authentic, complete, reliable and believable.
- Volatile data is lost at power-off. Keys, injected code and live connections may exist only in memory.

## Attacks
*How evidence is destroyed or doubted, for authorized testing only. Each item lists the defense.*

| Problem | How it happens | Defense |
|---|---|---|
| Log clearing | Attacker erases local event logs or shell history | Central logs with separate access; alert on clearing |
| Timestamp changes | File times are altered to blend in | Compare several time sources: file system journal, logs, backups |
| Memory-only tools | Nothing is written to disk | Capture memory before shutdown; keep EDR telemetry |
| Encryption or wiping | Disk content is unreadable or gone | Recovery keys in escrow, snapshots, off-host logs |
| Short-lived systems | A container or serverless instance is gone in minutes | Snapshot on alert; ship logs and runtime events off the node |
| Responder damage | Running tools on, rebooting or "cleaning" the machine | Trained first responders, trusted tools from read-only media, recorded actions |
| Chain-of-custody gaps | Nobody can say who held the disk | A signed log for each transfer, sealed storage, hashes |

## Defenses

### 1. Get ready before the incident
- Decide who may authorize collection, including for personal devices and for staff in other countries. Ask legal about privacy, employment law and privilege.
- Prepare a kit: write blockers, encrypted storage, tested acquisition tools, forms, and roles in each cloud account that can snapshot and read logs.
- Set log retention from realistic detection delays, not disk price alone.
- Keep clocks synchronized. Record the offset of any system that is not.
- Sign a retainer with an outside forensic firm if you lack the skills in-house, and test the contact route.

### 2. Collect by order of volatility
Following RFC 3227, take the most volatile first:
1. Processor registers and cache (rarely practical).
2. Memory, process table, routing table, ARP cache and network connections.
3. Temporary file systems.
4. Disk.
5. Remote logging and monitoring data.
6. Physical configuration and network topology.
7. Archives and backups.

Do not shut the system down until volatile collection is finished. Isolate it from the network if the attacker might act, preferably with EDR isolation, which keeps it running and reachable for you.

### 3. Preserve
- Make a bit-level copy, then work on a copy of that copy.
- Hash the source and image at acquisition, and verify the hash before each analysis.
- Write down who, what, when, where and why for each action, with UTC times.
- Store originals sealed, encrypted and access-logged.

```bash
# Hash an image at acquisition, then verify before each use
sha256sum evidence-0042.raw | tee evidence-0042.raw.sha256
sha256sum --check evidence-0042.raw.sha256
```

### 4. Analyze
- Start with the questions: how did they get in, what did they run, where did they go, what did they take, are they still here?
- Build one timeline from many sources, and mark each entry as a fact, an inference or unknown.
- Look for evidence against your theory as well as for it.
- Have a second analyst reproduce key findings.

### 5. Handle cloud and SaaS
You cannot seize a provider's disk. Snapshot volumes into an isolated account, export control-plane and identity logs before they expire, record instance metadata, and preserve mailbox and OAuth audit records. See `kb/08-defensive/cloud-incident-response.md` for provider specifics.

### 6. Report
Write for two readers: a one-page summary for decision makers, and a technical section that another examiner could repeat. State the tools and versions, hashes, limits, gaps and confidence. Never claim that data was not taken when the honest finding is "no evidence in the logs we have".

## How to verify
- Practice on a test machine: capture memory, then disk, and complete the custody form.
- Change one byte in a copied image and confirm that the hash check fails.
- Ask for sign-in and process logs from six months ago and time how long they take to arrive.
- Snapshot a test cloud instance using only the responder role.
- Give an old report to a colleague and see whether they can reproduce one conclusion.

## References
- [NIST SP 800-86: Guide to Integrating Forensic Techniques into Incident Response](https://www.nist.gov/publications/guide-integrating-forensic-techniques-incident-response)
- [RFC 3227: Guidelines for Evidence Collection and Archiving](https://datatracker.ietf.org/doc/html/rfc3227)
- [Volatility 3](https://github.com/volatilityfoundation/volatility3)
- See also `kb/08-defensive/dfir-malware-threat-intel.md`, `kb/08-defensive/malware-analysis-basics.md`, `kb/08-defensive/insider-threat.md`
