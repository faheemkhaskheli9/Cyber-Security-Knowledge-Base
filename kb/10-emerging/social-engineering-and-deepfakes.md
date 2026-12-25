# Social Engineering, Vishing and Deepfakes

## What
**Social engineering** gets a person, rather than a system, to hand over access, money or information by exploiting trust, urgency or helpfulness. Phishing by email is one channel; this file covers the others and the synthetic media that strengthens them:
- **Vishing**: phone or voice-message pretexts, often aimed at an IT helpdesk.
- **Smishing**: the same through SMS and messaging apps.
- **Helpdesk impersonation**: posing as an employee to have a password or MFA device reset.
- **MFA fatigue**: repeated push prompts until one is approved.
- **Deepfakes**: AI-generated or cloned voice, video and images that impersonate a known person.

## Why it matters
- It bypasses technical controls by using a legitimate process. A helpdesk that resets MFA for anyone with a convincing story is an authentication bypass.
- The joint advisory on **Scattered Spider**, updated in July 2025, describes actors posing as employees to persuade helpdesk staff to reset passwords and move MFA to a device the actors control, then using legitimate remote access tools.
- The FBI warned in May 2025 of a campaign that used texts and AI-generated voice messages to impersonate senior US officials and to move targets onto another platform. "I recognized the voice" is no longer evidence of identity.
- A process that verifies through a second, known channel works whether the impersonation is human or synthetic, so the defense does not depend on spotting the fake.

## Attacks
*How attackers abuse trust, for authorized testing only. Each item lists the defense.*

| Attack | How it works | Defense |
|---|---|---|
| Helpdesk reset | Caller knows an employee's name, role and ID, and asks for a new password and MFA enrollment | Verified reset procedure, no reset on knowledge-based answers, alert the user and manager |
| Fake IT support | Caller or chat message tells staff to run a tool or share a one-time code | Staff know that IT never asks for codes; allowlist remote support tools |
| Executive or vendor voice clone | Urgent payment or data request in a familiar voice | Callback to a number already on file, dual approval for payments |
| Deepfake video meeting | Synthetic participants on a call approve a transfer | Approval happens in the finance system, never on the call |
| MFA push fatigue | Many prompts, sometimes with a call explaining them away | Phishing-resistant MFA; number matching as a stopgap; alert on repeated denials |
| Platform shift | Contact starts on SMS or email and moves to a private messaging app | Keep business in managed channels; treat a move request as a warning sign |
| Fake candidate or contractor | A synthetic identity passes remote interviews and receives a laptop and access | Identity proofing at hire, supervised onboarding, least privilege for new starters |

A test needs written authorization that names the pretexts, channels and people in scope, and it must exclude impersonating real authorities or causing distress. Do not clone a real person's voice without their documented consent.

## Defenses

### 1. Fix the reset and recovery process first
- Require a strong check before a password, MFA or SIM-related change: in person with ID, a manager's confirmation over a known channel, or an existing registered authenticator.
- Do not accept employee number, date of birth or manager's name as proof. Those are easy to find or buy.
- For administrators and finance staff, require two people and a delay.
- Notify the account owner on every old channel when a factor changes, and revoke sessions when a change is disputed (`kb/05-identity-crypto/account-takeover-and-credential-stuffing.md`).

### 2. Make stolen words worthless
- Use passkeys or FIDO2 security keys: there is no code to read out over the phone (`kb/05-identity-crypto/passkeys-and-webauthn.md`).
- Require a managed device for sensitive applications, so a reset account alone is not enough.
- Block or allowlist remote access tools with application control (`kb/08-defensive/endpoint-security-and-edr.md`).

### 3. Move decisions out of the conversation
- Payments, bank detail changes and bulk data exports need approval in a system with an audit trail, by someone other than the requester.
- Call back on a number from your own directory, never one given in the message.
- Agree on a challenge phrase for high-risk teams, and rotate it if it is ever used in an unmanaged channel.
- State in writing that nobody is punished for delaying an urgent request to verify it, including one from the chief executive.

### 4. Treat deepfake detection as a weak signal
Detection tools and visual tells (odd lighting, lip sync, flat intonation) change as generators improve. Use them to raise suspicion, never to clear a request. Provenance metadata can help show where genuine media came from, but its absence proves nothing.

### 5. Prepare the people most targeted
- Rehearse with helpdesk, finance, executive assistants and HR using realistic calls (`kb/09-governance/security-awareness.md`).
- Give one simple reporting route for calls and messages as well as email.
- Limit what the organization publishes about reporting lines, tools and travel.

### 6. Detect and respond
- Alert on MFA factor changes followed by a sign-in from a new device or network, on helpdesk resets for privileged accounts, and on new remote access tools.
- When an impersonation succeeds: revoke sessions and tokens, remove new factors, check mailbox rules and OAuth grants, call the bank at once for payment fraud, and warn others who may be next.

## How to verify
- Run an authorized vishing test against the helpdesk and record how many reset requests were refused or verified correctly.
- Sample ten recent MFA resets and confirm that each has a recorded identity check.
- Try to change a supplier's bank details with only an email and a phone call; the workflow must stop you.
- Simulate a reset plus new-device sign-in on a test account and time the alert.
- Ask five staff how they would confirm an urgent voice message from an executive.

## References
- [FBI PSA: Senior US officials impersonated in malicious messaging campaign (May 2025)](https://ic3.gov/PSA/2025/PSA250515)
- [Joint advisory: Scattered Spider (updated July 2025, PDF)](https://www.ic3.gov/CSA/2025/250729.pdf)
- [ASD/ACSC: Scattered Spider advisory](https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories/scattered-spider)
- [Infosecurity Magazine: FBI warning on deepfake videos of IC3 leadership](https://www.infosecurity-magazine.com/news/fbi-deepfake-videos-ic3/)
- See also `kb/02-network/email-security.md`, `kb/10-emerging/iot-ot-social-physical.md`, `kb/09-governance/security-awareness.md`
