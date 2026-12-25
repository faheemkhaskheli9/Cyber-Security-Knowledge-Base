# DNS Security

## What
DNS security protects the system that turns names into addresses, in three roles: the **domain registration**, the **authoritative** servers that publish your records, and the **recursive resolvers** your users and servers ask. It also uses DNS as a control point: a resolver sees almost every connection before it happens and can block or log it.

## Why it matters
- Whoever controls your DNS controls your website, your mail and your ability to obtain TLS certificates, without touching a server.
- Most malware needs a name lookup. Blocking and logging at the resolver is cheap and covers devices that cannot run an agent.
- NIST replaced its 2013 secure DNS guide with SP 800-81 Revision 3 in March 2026. It adds protective DNS, encrypted DNS and DNS as part of zero trust.

## Attacks
*How attackers abuse DNS, for authorized testing only. Each item lists the defense.*

| Attack | How it works | Defense |
|--------|--------------|---------|
| Registrar or DNS account takeover | Phished or reused login changes name servers or records | Phishing-resistant MFA, registry lock, change alerts |
| Subdomain takeover | A CNAME or NS record still points at a deleted cloud resource that anyone can claim | Delete the record before the resource; scan for dangling records |
| Expired domain | A lapsed domain is re-registered and receives your mail and logins | Auto-renew, inventory, keep retired domains that had accounts |
| Cache poisoning | A forged answer is accepted by a resolver | DNSSEC validation, source port randomization, patched resolver |
| DNS tunneling | Data is encoded in query names to an attacker's zone | Force the approved resolver, detect by volume and name length |
| Domain generation and fast flux | Malware rotates through many names or addresses | Block newly seen domains, behavioral detection |
| Encrypted DNS bypass | An application uses its own DoH provider and skips your filter | Endpoint policy, block known public DoH endpoints |
| Reflection and amplification | Open resolvers answer spoofed queries toward a victim | No open recursion, response rate limiting, BCP 38 |
| Zone data leakage | Open zone transfers or public records reveal internal names | Restrict transfers with TSIG, split internal and external zones |

## Defenses
### 1. Protect the registration and the zone
- Put registrar and DNS-provider accounts under phishing-resistant MFA, with two or more named owners and no shared login.
- Enable registry lock for critical domains: changes then need out-of-band approval.
- Manage records as code with review, and alert on any change to NS, MX, DS, CAA or apex records.
- Publish CAA records to limit which certificate authorities may issue, and watch Certificate Transparency logs.
- For domains that send no mail, publish `v=spf1 -all`, a DMARC reject policy and a null MX.

### 2. Run authoritative service safely
- Do not serve recursion from authoritative servers.
- Use at least two independent name server locations; consider a second provider for critical zones.
- Allow zone transfers only to named secondaries, authenticated with TSIG.
- Sign zones with DNSSEC and automate key rollover. A failed rollover takes the domain offline for validating resolvers, so monitor signature expiry.

### 3. Run recursive service safely
- Answer only your own networks. Validate DNSSEC. Keep the resolver patched and separate from authoritative service.
- Limit information leaks: query name minimization, and no forwarding of internal names to public resolvers.

### 4. Use protective DNS
Filter lookups against threat intelligence, through a provider or a local response policy zone (RPZ). Decide in advance:
- What happens on a block (NXDOMAIN or a block page) and who handles false positives.
- How roaming devices use it, and what happens when the service is down.
- How long query logs are kept; they are personal data in many places.

### 5. Encrypt without losing control
Use DNS over TLS (port 853), HTTPS (443) or QUIC between clients and **your** resolver, set through device management. Block outbound port 53 and 853 except from the resolvers. Encryption hides queries from the network path; it does not make the answer trustworthy, which is the job of DNSSEC.

### 6. Log and hunt
Record client, query, type, response and time. Useful detections: many unique subdomains under one parent, long random labels, large TXT or NULL volume, first-seen domains from servers, lookups for known-bad names, and direct queries to outside resolvers.

## How to verify
```sh
dig +dnssec example.com A @<your-resolver>        # "ad" flag: the answer validated
dig dnssec-failed.org A @<your-resolver>          # must be SERVFAIL on a validating resolver
dig example.com AXFR @<your-authoritative-server> # must be refused
dig example.com CAA +short
dig example.org A @<your-public-ip>               # from outside: must be refused (no open recursion)
```
- Compare every CNAME and NS target with your cloud inventory; each must exist and be yours.
- From a managed laptop, try an outside resolver on port 53 and a public DoH endpoint: both should fail or be logged.
- Query a test domain on your block list from each site and from a roaming device, and confirm the block and the log entry.
- Rehearse a provider outage and a wrong-record rollback.

## References
- [NIST SP 800-81 Rev. 3: Secure DNS Deployment Guide](https://csrc.nist.gov/pubs/sp/800/81/r3/final) · [APNIC: what operators need to know about the update](https://blog.apnic.net/2026/04/14/nist-updates-its-secure-dns-deployment-guide-what-operators-need-to-know)
- [OWASP WSTG: Test for Subdomain Takeover](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover) · [RFC 2827 / BCP 38](https://www.rfc-editor.org/rfc/rfc2827)
- See also `kb/02-network/wireless-dns-ddos.md`, `kb/02-network/email-security.md`, `kb/09-governance/attack-surface-management.md`, `kb/05-identity-crypto/pki-and-tls.md`
