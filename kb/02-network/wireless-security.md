# Wireless (Wi-Fi) Security

## What
Wireless security protects Wi-Fi networks and the clients that join them: encryption, authentication, separation of users, and detection of rogue access points. The current generation is **WPA3**: SAE replaces the pre-shared key handshake for password networks, and WPA3-Enterprise uses 802.1X. A short overview next to DNS and DDoS is in `kb/02-network/wireless-dns-ddos.md`.

## Why it matters
- The radio signal leaves the building, so an attacker does not need a badge.
- A shared password is known to everyone who ever had it, and with WPA2 one captured handshake can be guessed offline.
- Guest, office and IoT devices often share the same access points, and "client isolation" is frequently the only thing between them.

## Attacks
*How attackers abuse Wi-Fi, for authorized testing only. Radio tests need written permission from the network owner. Each item lists the defense.*

| Attack | How it works | Defense |
|--------|--------------|---------|
| Offline guessing of WPA2-PSK | A captured handshake or PMKID is tested against password lists | WPA3-SAE; else a long random passphrase |
| Transition-mode downgrade | A rogue AP offers only WPA2 for a mixed WPA2/WPA3 network, then the handshake is guessed offline | WPA3-only SSID; Transition Disable |
| Evil twin | A look-alike AP captures credentials or traffic | 802.1X with server certificate validation; VPN or HTTPS everywhere |
| Enterprise credential theft | Clients accept any RADIUS certificate and send password-based EAP to the attacker | EAP-TLS; pin the CA and server name by device policy |
| Deauthentication | Forged management frames disconnect clients | Protected Management Frames (PMF) required |
| Client isolation bypass (AirSnitch, NDSS 2026) | A client already on the network reaches others through weak spots such as shared group keys or isolation applied at only one layer | Separate VLANs, block traffic that turns around inside a subnet, firmware updates |
| Rogue AP on the wired LAN | An employee or intruder plugs in an access point | 802.1X on ports, wireless intrusion detection |
| Weak onboarding | WPS PIN, shared QR codes, default admin login | Disable WPS, unique per-device credentials |

AirSnitch does not break the SAE or CCMP cryptography. It shows that isolation between clients is a feature each vendor builds differently.

## Defenses
### 1. Choose the right mode

| Network | Use |
|---------|-----|
| Corporate devices | WPA3-Enterprise with EAP-TLS and device certificates from your MDM |
| Small site without RADIUS | WPA3-SAE with a long random passphrase |
| Old devices that lack WPA3 | A separate WPA2 SSID with its own passphrase and VLAN, and a removal date |
| Guests | Own VLAN, internet only; Enhanced Open (OWE) in place of an open network |
| IoT | Own SSID and VLAN, per-device keys where supported, egress allowlist |

Avoid leaving WPA2/WPA3 transition mode on as a permanent state: it keeps the WPA2 attacks alive. WPA2 is not permitted on the 6 GHz band.

### 2. Require Protected Management Frames
WPA3 requires PMF. Set it to "required", not "capable", wherever clients allow.

### 3. Make clients check the server
Push Wi-Fi profiles by device management: trusted CA, expected RADIUS server name, no user prompt to accept a new certificate. A user who can click "trust" undoes 802.1X.

### 4. Separate by network, not by a checkbox
- Give each trust level its own VLAN and filter between them at a firewall.
- Block same-subnet traffic that returns to the same interface where clients have no reason to talk to each other.
- Test isolation in both directions, across bands and across access points.

### 5. Run the infrastructure
- Management only from an admin network with MFA; unique credentials; signed firmware kept current.
- Rotate shared passphrases when people leave, or avoid shared ones.
- Lower transmit power where coverage goes far beyond the site. This reduces exposure but is not a control by itself.

### 6. Detect
Use the controller's wireless intrusion detection to alert on your SSID from an unknown BSSID, on deauthentication bursts and on access points seen on the wired side. Do not use automatic "containment" that jams others: it can be illegal and can hit neighbors.

## How to verify
- Survey the site with Kismet or the controller: list SSIDs, security mode and PMF state. Nothing should be open, WEP, WPA or have WPS.
- With permission, bring up a test AP with your SSID and another certificate: managed clients must refuse to connect.
- From one guest device, try to reach another guest, the gateway's admin page and an internal host. All must fail. Repeat across two access points.
- Review RADIUS logs for password-based EAP and for old accounts.
- Confirm that a removed device can no longer join after its certificate is revoked.

## References
- [WPA3 Specification v3.4 (Wi-Fi Alliance)](https://www.wi-fi.org/system/files/WPA3%20Specification%20v3.4.pdf) · [Wi-Fi Alliance security](https://www.wi-fi.org/discover-wi-fi/security) · [SecureW2: WPA3 transition mode](https://securew2.com/blog/wpa3-transition-mode)
- [AirSnitch paper (NDSS 2026)](https://www.cs.ucr.edu/%7Ezhiyunq/pub/ndss26_airsnitch.pdf) · [SANS: AirSnitch, what security teams need to know](https://www.sans.org/blog/airsnitch-wi-fi-client-isolation-what-security-teams-actually-need-know) · [Cisco recommendations](https://www.cisco.com/c/en/us/support/docs/wireless/catalyst-9800-series-wireless-controllers/225587-review-and-recommendations-for.html)
- [NIST SP 800-153: Securing WLANs](https://csrc.nist.gov/pubs/sp/800/153/final)
- See also `kb/02-network/network-security.md`, `kb/02-network/wireless-dns-ddos.md`, `kb/10-emerging/iot-ot-social-physical.md`
