# Secure Remote Access and ZTNA

## What
Secure remote access lets staff, administrators and vendors reach internal systems from outside without exposing those systems to the internet. The traditional answer is a VPN that joins a device to the network. **Zero trust network access (ZTNA)** instead connects one verified user and device to one application, and checks again as conditions change. ZTNA is often sold inside a **security service edge (SSE)** or **SASE** bundle with a web gateway and cloud access control.

## Why it matters
- A VPN login usually gives broad network reach, so one stolen password can become lateral movement.
- VPN gateways sit on the internet and are frequent targets of exploited vulnerabilities (`kb/02-network/edge-device-security.md`).
- In June 2024 CISA, the FBI and partner agencies urged organizations to move from legacy VPNs toward zero trust, SSE and SASE.

## Attacks
*How attackers abuse remote access, for authorized testing only. Each item lists the defense.*

- **Stolen credentials without MFA**: password spraying or infostealer logs against the VPN portal. Defense: phishing-resistant MFA for every account, including service and vendor ones.
- **Session token theft**: a copied cookie skips MFA. Defense: device-bound sessions, short lifetimes, managed devices only.
- **Gateway exploitation**: a flaw before login gives control of the appliance. Defense: fast patching, no exposed management, fewer appliances.
- **Over-broad reach**: a contractor's tunnel sees the whole network. Defense: per-application access, segmentation.
- **Unmanaged or infected device**: valid user, bad endpoint. Defense: posture checks, browser isolation for personal devices.
- **Remote tool abuse**: attackers install legitimate remote monitoring and management software. Defense: allowlist one tool, block and alert on the rest.
- **Exposed RDP or SSH**: found by scanning within hours. Defense: no direct exposure; a broker or bastion.
- **Connector compromise**: a ZTNA connector or its token is a path inside. Defense: harden it like a gateway, restrict its outbound targets, rotate tokens.
- **Help-desk reset**: a caller has MFA re-enrolled. Defense: strong identity proofing (`kb/10-emerging/social-engineering-and-deepfakes.md`).

## Defenses
### 1. Choose the access pattern

| Pattern | Good for | Watch out for |
|---------|----------|---------------|
| VPN, hardened | Site links, protocols a proxy cannot carry | Broad reach, exposed appliance |
| ZTNA with agent | Managed devices, many protocols | Agent rollout, vendor dependency |
| ZTNA through the browser | Contractors, personal devices, web apps | Web, SSH and RDP mostly |
| Bastion or session broker | Administrator access to servers | Must be the only path |
| Publish the app with SSO | Modern web apps | The app itself is internet-facing, so harden it |

### 2. Decide access per request
Combine user, group, device state, application sensitivity and risk signals. Deny by default. Write policies against applications ("finance staff on a compliant device may open the ledger") and not against subnets.

### 3. Handle privileged and vendor access separately
- Time-limited access with approval, through a broker that records the session.
- Named accounts for each person at a vendor, disabled when not in use, with a contact who confirms each session.
- Separate admin identities and admin workstations (`kb/05-identity-crypto/identity-access.md`).

### 4. If you keep a VPN
- MFA for all, no local accounts except one monitored emergency account.
- Per-group access rules in place of "allow any"; no direct user-to-user traffic.
- Management interface off the internet; logs sent elsewhere; patch within days of a known exploited flaw.
- Decide on split tunneling with a reason: full tunnel gives visibility, split tunnel gives performance.

### 5. Migrate in steps
1. Inventory who uses remote access and for which applications.
2. Move web applications first, then SSH and RDP, then the rest.
3. Shrink VPN rules as each group moves, and remove unused rules.
4. Turn off the old portal and check that nothing still listens.

NIST SP 1800-35 (2025) documents 19 example zero trust builds with commercial products; use it to compare architectures, not as a product endorsement.

### 6. Plan for failure
A cloud broker is a single point of failure. Keep a tested emergency path for administrators, and know what users can still do when the identity provider is down.

## How to verify
- Scan your public ranges: no RDP, SSH, VNC or management interface should answer.
- Log in with a test account from an unmanaged device, without MFA, and from an unusual country: each must be denied and logged.
- From a normal user session, try an application outside the user's group and scan one internal subnet: expect nothing.
- Disable a test user and measure how long an open session survives.
- Compare vendor accounts with current contracts every quarter.
- Detection: first use of a remote tool on a host, one account from two distant places, gateway configuration exports, and sessions with unusual data volume.

## References
- [CISA and partners: Modern Approaches to Network Access Security](https://cisa.gov/resources-tools/resources/modern-approaches-network-access-security) · [PDF](https://www.ic3.gov/CSA/2024/240618.pdf)
- [NIST SP 1800-35: Implementing a Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/1800/35/final) · [online version](https://pages.nist.gov/zero-trust-architecture/)
- See also `kb/01-foundations/zero-trust-architecture.md`, `kb/02-network/edge-device-security.md`, `kb/05-identity-crypto/identity-access.md`, `kb/09-governance/third-party-risk-management.md`
