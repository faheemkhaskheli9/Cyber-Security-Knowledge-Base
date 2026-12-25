# Smart Contract and Blockchain Application Security

## What
A **smart contract** is a program stored on a blockchain that holds assets and runs when someone sends it a transaction. Anyone can read it, call it and combine it with other contracts, and it usually cannot be edited after deployment. Security covers the contract code, the economic design, the admin keys, and the ordinary web and signing systems around it.

## Why it matters
- Transactions are final. There is no bank to reverse a theft.
- Code is public, and a flaw is worth exactly the money it guards.
- The largest losses often start outside the contract. The FBI attributed the February 2025 Bybit theft, about 1.5 billion US dollars, to North Korean actors. A compromised developer machine at the wallet provider led to altered web code, which showed the signers an ordinary transaction while they approved a different one.
- An audit describes one version at one moment. Upgrades, new integrations and market changes create new risk.

## Attacks
*How contracts and their operators are attacked, for authorized testing only, on local forks, test networks or a program's stated scope. Each item lists the defense. The first ten follow the OWASP Smart Contract Top 10:2026.*

| Risk | How it works | Defense |
|---|---|---|
| SC01 Access control | A sensitive function lacks a role check | Explicit roles, multisignature and time delay for admin actions |
| SC02 Business logic | Rules allow a profitable sequence nobody intended | Written invariants, invariant fuzzing, economic review |
| SC03 Price oracle manipulation | The price comes from a pool that one trade can move | Robust oracle, time-weighted price, staleness and deviation limits |
| SC04 Flash loans | Huge temporary capital amplifies a small flaw | Do not trust balances or votes within one block; use caps |
| SC05 Missing input validation | Unchecked addresses, amounts or lengths | Validate at the boundary, revert early |
| SC06 Unchecked external calls | A failed or hostile call is ignored | Check results, use safe wrappers, limit trust in callees |
| SC07 Arithmetic errors | Rounding and unit mistakes leak value | Round in the protocol's favor, test extremes, track decimals |
| SC08 Reentrancy | An external call re-enters before state is updated | Checks-effects-interactions, reentrancy guard |
| SC09 Integer overflow | Unchecked blocks, casts or old compilers wrap numbers | Current compiler, safe casts, review each unchecked block |
| SC10 Proxy and upgrade flaws | An open initializer or storage clash gives control away | Lock initializers, storage layout checks, delayed upgrades |
| Signing interface tampering | The screen shows one action and the wallet signs another | Decode and simulate on an independent device |
| Key theft | A deployer or admin key is on a laptop | Hardware-backed keys, multisignature, separation of people |

## Defenses

### 1. Decide what must always be true
Write invariants in plain words first, such as "the sum of user balances never exceeds assets held". Then list who can change what, which external contracts you trust, and what happens if each one fails or lies.

### 2. Write simple code
Use reviewed libraries, a pinned current compiler and small functions. Update state before calling out:

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract Vault {
    mapping(address => uint256) public balanceOf;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "insufficient"); // check
        balanceOf[msg.sender] -= amount;                          // effect
        (bool ok, ) = msg.sender.call{value: amount}("");         // interaction
        require(ok, "transfer failed");
    }
}
```

### 3. Test in layers
1. Unit tests for each rule and each failure path.
2. Fuzz and invariant tests with many random sequences.
3. Fork tests against real external contracts.
4. Static analysis in CI, with findings triaged.
5. Formal verification for the few properties that guard the most value.
6. Independent review by people who did not write the code, repeated for material changes.

### 4. Protect admin power
- Use a multisignature wallet with signers in different places, devices and roles.
- Put a public delay on upgrades and parameter changes, so that users and monitors can react.
- Separate the role that pauses quickly from the role that changes logic slowly.
- Tell users what the administrators are able to do.

### 5. Secure the signing path
Signers verify the target address, function, amounts and operation type on a second, independent device, and compare the hash shown by the hardware wallet. Simulate the transaction first. Refuse blind signing. Treat the web interface and its build pipeline as critical infrastructure (`kb/06-secure-sdlc/cicd-security.md`), with content integrity checks and short-lived cloud credentials.

### 6. Launch slowly and watch
Start with low deposit caps. Monitor large withdrawals, price deviations, role changes and upgrades. Run a bug bounty with a reward proportionate to value at risk and a clear safe harbor (`kb/07-offensive/vulnerability-disclosure.md`).

### 7. Prepare for the bad day
Decide who can pause, how to reach signers at night, which exchanges, analytics firms and authorities to call, and what to tell users. Practice on a test network. Plan how users withdraw if your website is offline.

## How to verify
- For every state-changing function, name who may call it, then prove with a test that others cannot.
- Break an invariant on purpose, and confirm that the fuzzer finds it.
- Compare deployed bytecode with a clean build of the audited commit.
- List all privileged roles on the live contract, with their holders and delays.
- Give signers a tampered test transaction, and see whether they reject it.
- Time a pause drill from alert to effect.

## References
- [OWASP Smart Contract Top 10](https://scs.owasp.org/sctop10/)
- [OWASP Smart Contract Weakness Enumeration](https://scs.owasp.org/SCWE/)
- [OWASP Smart Contract Security checklists](https://scs.owasp.org/checklists/)
- [SecurityWeek: FBI attribution of the Bybit theft](https://www.securityweek.com/fbi-says-north-korea-hacked-bybit-as-details-of-1-5b-heist-emerge/)
- [The Hacker News: Bybit theft traced to Safe{Wallet} supply chain](https://thehackernews.com/2025/02/bybit-hack-traced-to-safewallet-supply.html)
- See also `kb/03-application/business-logic-and-race-conditions.md`, `kb/05-identity-crypto/secrets-management.md`, `kb/06-secure-sdlc/secure-code-review.md`
