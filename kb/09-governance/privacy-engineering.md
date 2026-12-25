# Privacy Engineering

## What
**Privacy engineering** builds data protection into systems, so that personal data is collected for a clear purpose, kept to a minimum, visible to the person it concerns and deleted on time. Security asks who can reach the data. Privacy also asks whether you should hold it at all, and what authorized users may do with it. `kb/09-governance/grc-compliance-privacy.md` covers the legal background; this file covers design.

## Why it matters
- Data you never collected cannot leak, be subpoenaed or be misused.
- Many privacy harms happen without a breach: unexpected sharing, tracking, inference of health or belief, or a dataset that turns out not to be anonymous.
- Rights to access, correct and delete data are engineering problems. They fail when nobody knows which tables, logs, backups and vendors hold a person's data.
- NIST released version 1.1 of its **Privacy Framework** in December 2026, aligned with Cybersecurity Framework 2.0, so that both programs can share one structure.

## Attacks
*How privacy is lost in otherwise working systems, for authorized testing only. Each item lists the defense.*

| Attack or failure | How it works | Defense |
|---|---|---|
| Linkage | "Anonymous" records are joined with another dataset by postcode, birth date or location trail | Test re-identification risk, aggregate, limit release and combine rules |
| Reversing pseudonyms | Unsalted hashes of emails or phone numbers are guessed | Keyed hashing or tokenization, with the key held elsewhere |
| Inference from aggregates | Repeated queries reveal one person's value | Minimum group size, query limits, differential privacy |
| Leakage by telemetry | Personal data lands in URLs, logs, crash reports and analytics | Allowlisted fields, scrubbing before sending, review of third-party scripts |
| Insider browsing | Staff look up neighbors or celebrities | Purpose-based access, reason prompts, audit of lookups |
| Purpose creep | Support data is reused for marketing or model training | Purpose tags, review before new use, separate stores |
| Rights request abuse | A stranger asks for someone else's data | Verify identity in proportion, and send only to a known contact |
| Model memorization | A trained model repeats personal data | Minimize training data, test outputs (`kb/10-emerging/ai-llm-security.md`) |

## Defenses

### 1. Map the data
For each personal data element record purpose, legal basis, source, stores, recipients, country, retention and owner. Generate as much as possible from schemas, and annotate fields in code, because a spreadsheet is wrong within a month. Include logs, caches, search indexes, exports, test systems and backups.

### 2. Review designs early
Add privacy questions to threat modeling (`kb/01-foundations/threat-modeling.md`). LINDDUN lists categories that STRIDE misses, such as linking, identifying and unawareness. Do a data protection impact assessment when the risk to people is high, and start it while the design can still change.

### 3. Collect and keep less
- Ask why each field is needed. Make optional fields optional, and drop those nobody uses.
- Reduce precision: birth year for birth date, city for coordinates, a yes/no result for an identity document.
- Process on the device when the server needs only the result.
- Give every table a retention rule enforced by a job, and alert when the job fails.

### 4. Separate and protect
- Keep identifiers apart from behavior data, joined by a token.
- Encrypt sensitive fields, with keys per tenant or per person where possible. Destroying a key can then help delete copies in backups.
- Use synthetic data in test environments. Masked production data often stays identifiable.

```python
import hashlib, hmac, os

# The key belongs in a secrets manager, not beside the data.
KEY = os.urandom(32)

def pseudonym(value: str, purpose: str) -> str:
    """Stable within one purpose, unlinkable across purposes."""
    msg = f"{purpose}\x00{value.strip().lower()}".encode()
    return hmac.new(KEY, msg, hashlib.sha256).hexdigest()

assert pseudonym("a@example.com", "stats") == pseudonym("A@example.com ", "stats")
assert pseudonym("a@example.com", "stats") != pseudonym("a@example.com", "support")
```

Pseudonymized data is still personal data under the GDPR, because someone holds the key.

### 5. Use privacy-enhancing technology where it fits
- **Differential privacy** adds measured noise to statistics. NIST SP 800-226 explains how to judge a vendor's guarantee, including the privacy parameter and what counts as one person's contribution.
- **Aggregation and small-group suppression** suit simple reports.
- **Federated learning** keeps raw data local, but updates can still leak and need protection.
- **Secure computation** protects data in use, at a cost in speed and complexity.

None of them fixes an unjustified purpose.

### 6. Build rights into the product
Provide export, correction, consent withdrawal and deletion as tested features. Propagate deletion to processors, indexes and caches, and document how backups age out. Record what was done without keeping a copy of the deleted data. Make refusing consent as easy as giving it, and set the most private option as the default.

### 7. Plan for a breach
Keep contact and data-type lists ready, so that you can say quickly whose data was involved. The clock for regulators is short (`kb/09-governance/grc-compliance-privacy.md`).

## How to verify
- Create a test person, use the product, request deletion, then search every store, log and vendor for them.
- Capture traffic from the app and site before consent, and list the third parties contacted.
- Search production logs for email addresses, tokens and phone numbers.
- Pick five tables and check that the oldest row is younger than the retention rule allows.
- Try to re-identify yourself in a dataset labeled anonymous.
- Review a month of staff lookups for entries with no matching support case.

## References
- [NIST: Privacy Framework 1.1 release](https://csrc.nist.gov/news/2026/nist-privacy-framework-1-1)
- [NIST Privacy Framework version 1.1](https://www.nist.gov/privacy-framework/privacy-framework-version-11)
- [NIST SP 800-226: Evaluating Differential Privacy Guarantees](https://csrc.nist.gov/pubs/sp/800/226/final)
- [OWASP User Privacy Protection Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/User_Privacy_Protection_Cheat_Sheet.html)
- See also `kb/09-governance/grc-compliance-privacy.md`, `kb/09-governance/data-security-and-dlp.md`, `kb/05-identity-crypto/cryptography.md`
