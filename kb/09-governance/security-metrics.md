# Security Metrics and Reporting

## What
**Security metrics** are repeatable measurements that show whether security work reduces risk and that support a decision. NIST SP 800-55 (December 2024) separates *measures*, the individual data points, from *metrics*, which use them to track progress. Volume 1 covers choosing measures and Volume 2 covers building the program.

## Why it matters
- Leaders fund what they can understand. "4,000 vulnerabilities closed" says nothing about whether the payment system is safer.
- Measuring exposes failing controls: the backup that did not restore, or the servers without an agent.
- Bad metrics cause harm. People optimize the number, and risk moves somewhere unmeasured.
- NIS2 and other frameworks require you to assess whether your measures work (`kb/09-governance/eu-cyber-regulation.md`).

## Attacks
*How metrics mislead. Each item lists the defense.*

| Trap | Example | Defense |
|---|---|---|
| Vanity count | "Blocked 10 million attacks" | Report outcomes and exposure instead of volume |
| Missing denominator | "98% patched", but only of known, managed machines | Show coverage of the asset inventory beside every percentage |
| Gaming | Findings are downgraded or closed as accepted before the deadline | Sample closed items, and track reopen and exception rates |
| Averages that hide the tail | Mean fix time is 12 days, one critical server took 200 | Use median and 90th percentile, and list the outliers |
| Color without rule | Everything is amber | Define thresholds in advance, with the action each one triggers |
| Punishing good detection | Reported incidents rise after a new tool, and the team is blamed | Explain visibility changes; separate detection from occurrence |
| Leaked report | A dashboard lists unpatched systems | Restrict detail and publish summaries |

## Defenses

### 1. Start from a decision
For each metric write: the question, who decides, the formula, source, owner, frequency, target, and what happens when it is missed. If no decision would change, drop it. Eight good metrics beat fifty.

### 2. Choose a balanced set
| Question | Metric | Read it with |
|---|---|---|
| Do we know what we have? | Share of discovered assets with an owner and an agent | Newly discovered unknown assets |
| Are we exposed? | Internet-facing systems with a known exploited vulnerability past its deadline | Exceptions and their age |
| Is identity strong? | Share of users, and of administrators, with phishing-resistant MFA | Accounts exempt from MFA |
| Would we notice? | Share of priority techniques detected in the last test | Date of that test |
| How fast do we act? | Median and 90th percentile time to detect and to contain | Number of incidents |
| Can we recover? | Critical services restored within target in a real test | Date and scope of the test |
| Do we build safely? | Severe flaws found in production versus before release | Release volume |
| Do suppliers matter? | Critical suppliers reviewed, with open high risks | Suppliers without an owner |

Mix *leading* measures, such as MFA coverage, with *lagging* ones, such as incidents and losses.

### 3. Calculate honestly
- Write one definition for start and stop times. "Time to detect" begins at the first attacker action, which is often known only later.
- Collect automatically from source systems, and keep the query in version control.
- State coverage and confidence. "Unknown" is a valid value.
- Avoid comparing yourself with industry averages unless definitions match.

```python
from statistics import median, quantiles

def fix_time_summary(days: list[int], open_overdue: int) -> dict:
    """Closed findings alone look good when the hard ones stay open."""
    return {
        "median_days": median(days),
        "p90_days": quantiles(days, n=10, method="inclusive")[8],
        "still_open_past_deadline": open_overdue,
    }

print(fix_time_summary([2, 3, 3, 5, 6, 8, 9, 12, 30, 200], open_overdue=7))
```

### 4. Express risk in business terms
For the largest risks, describe scenarios with a likelihood range and a loss range, then show what an investment changes. Ranges with stated assumptions are more honest than a single score. Multiplying ordinal scores such as "4 x 3" gives a rank at best, not an amount (`kb/09-governance/grc-compliance-privacy.md`).

### 5. Report to the audience
- **Board**: top risks, direction, whether we are inside appetite, the decision needed. One page.
- **Executives**: progress on commitments, overdue items by owner, resource needs.
- **Teams**: their own queue, trends and next actions, updated daily.

Say what got worse as clearly as what improved. Annotate changes in definition or tooling so that nobody misreads a jump.

### 6. Review the metrics themselves
Every six months ask which number changed a decision. Remove the rest, look for side effects, and check for gaming. Rotate deeper checks through areas that no metric covers.

## How to verify
- Recalculate one reported number from raw data, independently.
- Take 20 assets from a source the security team does not own, such as finance or DHCP, and check whether they count in the coverage figure.
- Sample 10 closed findings and confirm that the fix is present.
- Ask a board member what they would do differently after the last report.
- Find a metric that has been green for a year, and test the control behind it.

## References
- [NIST SP 800-55 Vol. 1: Identifying and Selecting Measures](https://csrc.nist.gov/pubs/sp/800/55/v1/final)
- [NIST SP 800-55 Vol. 2: Developing an Information Security Measurement Program](https://csrc.nist.gov/pubs/sp/800/55/v2/final)
- See also `kb/09-governance/vulnerability-management.md`, `kb/08-defensive/soc-detection-ir.md`, `kb/09-governance/security-awareness.md`
