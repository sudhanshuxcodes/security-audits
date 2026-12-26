# ZKP Parameter Bypass via s=1 — Why It Was Marked Duplicate

Date: Dec 2026

Severity: High (if exploited) / Informational (as triaged)

Status: Duplicate of s=n family, independently reproduced

## TL;DR
I found that a ZKP verifier for commitment parameters only checked `gcd(s,n)==1` but never checked `s != 1`. Since `gcd(1,n)==1`, an attacker could send `s=1` and forge a valid proof without knowing the secret. It was marked Duplicate + Informational because a similar edge-case (`s=n`) was already reported.

This writeup is about what I learned, not about claiming a bounty.

## The Idea
In MPC, one party generates commitment parameters `(n, s, t)` and sends them + a ZKP to the other party. The other party only runs `verify()`.

If the verifier does not reject trivial values, the proof becomes meaningless.

## Root Cause
Verifier checked:
- `n` is not prime
- `gcd(n, t) == 1`
- `gcd(n, s) == 1`

Missing checks:
- `s != 1`, `t != 1`
- `s < n`, `t < n`
- `s % n != 1`

## The Attack — Simplified
Attacker sets `s = 1`, `t = random`.

Fake proof: pick any `z_i`, set `A_i = t^{z_i} mod n`.

Verifier logic:
- If `e_i == 0`: check `t^{z_i} == A_i` → Pass
- If `e_i == 1`: check `t^{z_i} == A_i * s = A_i * 1 = A_i` → Pass

All rounds pass. `verify()` returns SUCCESS.

Same math applies to Damgard-Fujisaki variant where `s[j] = 1`.

## Impact — Why It Matters
Commitment: `C = s^x * t^r`

If `s = 1`:
`C = 1^x * t^r = t^r`

`x` is no longer bound. Same commitment can be opened to any `x` e.g. `commit(x=5) == commit(x=999)`.

In MPC, this means a malicious participant can change their secret share / amount after committing.

## What I Verified
1. Built a local test harness against the library's `verify()` function.
2. With `s=1`, `verify()` returned SUCCESS.
3. Checked binding: two different `x` values produced the SAME commitment.
4. Checked the real protocol flow: the ZKP verify is the SOLE gate before peer-supplied params are used for commitments. So this is not just a theoretical isolated function bug.
5. Also verified the Damgard-Fujisaki variant separately with `t=1, s=1`.

## Why It Was Marked Duplicate
Another researcher had already reported a related edge-case: `s = n` allowed due to missing upper-bound check.

My finding was `s = 1` / `t = 1` — different trivial value, same family of missing validation. The triage team treated it as the same issue family.

I appealed with reasoning: different function, different fix location, independently reproduced. It stayed Duplicate.

## Lessons Learned — This Is The Real Value
1. **Always search for related edge cases first.** If `s=n` is a bug, `s=1`, `s=0`, `t=1`, `t=0` are in the same family. Check all trivial values, not just one.
2. **In crypto, `gcd == 1` is not enough.** `1` passes every gcd check. Always check `!= 0, != 1, < n`.
3. **Duplicate != Bad finding.** Duplicate means your thinking was correct, someone was just faster. It still proves you can audit crypto code.
4. **Prove end-to-end, not just the function.** I traced it to the real setup flow where peer params are verified. That is what separates an auditor from a scanner.

## Suggested Fix
In `verify()`, after deserialization, reject trivial values:
if (is_one(s) || is_zero(s) || s >= n) fail;
if (is_one(t) || is_zero(t) || t >= n) fail;
// For DF: check every s[j] similarly

## PoC - Reproduction

```python
# PoC: s=1 bypass
n = 1234567  # example modulus
s = 1
t = 98765
z_i = 42

A_i = pow(t, z_i, n)

# Verifier check:
# if e_i == 0: check t^z_i == A_i -> PASS
# if e_i == 1: check t^z_i == A_i * s = A_i * 1 -> PASS


# Binding broken:
# C = s^x * t^r = 1^x * t^r = t^r
# commit(x=5) == commit(x=999) for same r
```


## Takeaway
For AuditOne / Smart Contract Auditing: Always audit parameter validation for trivial values — `0, 1, n, n-1`. The most dangerous bugs are often a single missing `!= 1` check.
