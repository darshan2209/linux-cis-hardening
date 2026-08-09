# CIS-Aligned Linux Hardening Baseline

A repeatable hardening baseline for **Ubuntu Server 22.04**: one **Bash** script that takes
a stock install to a **CIS-aligned** state, a second that re-verifies it, and **Lynis**
before and after to put a number on the result. Written so it can run on one host or a
hundred and leave each in the same state.

> 📌 This repository is the **write-up plus the scripts**: the baseline, the verifier and
> the audit rules, with the reasoning inline. It carries no dump of a real host's config.
> Full run instructions are in [`SETUP.md`](SETUP.md).
>
> Part of the same body of work on my portfolio:
> **[darshan2209.github.io/darshangiri-goswami](https://darshan2209.github.io/darshangiri-goswami/)**

## What I actually did

1. **Wrote the baseline as code, not a checklist.** `harden.sh` sets SSH to key-only,
   applies the CIS kernel network parameters, enforces a password policy, brings up a
   default-deny host firewall, disables services a server has no reason to run, and loads
   audit rules. Every change is idempotent, so a second run is a no-op and the state is the
   same every time.
2. **Made it fail safe.** The script backs up every file it edits, and it refuses to
   disable password login unless it can see an installed SSH key first. I locked myself out
   of an early version once. I did not do that twice.
3. **Verified separately.** `verify.sh` is read-only and re-checks every control, exiting
   with the number of failures so it can gate a build. Run on a fresh host it fails almost
   everything, which is the before-picture; run after hardening it passes, which is the
   after.
4. **Measured it with Lynis.** The run order is deliberate: Lynis and `verify.sh` on the
   stock host first, then `harden.sh`, then both again. That gives a hardening index before
   and after on the same machine, so the improvement is a number rather than an adjective.
   Capture both figures on your own host; the point of the lab is that you can.
5. **Fed the audit rules into detection.** The auditd rules here generate the privileged
   execution and auth-file events my detection lab alerts on, so hardening and monitoring
   are one system rather than two.

## What it taught me

- **Idempotent is the whole point.** A script that only works on a clean host is a one-off.
  One that converges any host to the same state is configuration management, and that is
  what systems administration actually asks for.
- **Fail-safe is a design requirement, not a nicety.** A hardening script that can lock you
  out of the box you are hardening is worse than no script. Deciding that up front changed
  how I wrote it.
- **A number beats a claim.** "I hardened it" is an adjective. A Lynis index that moved
  from one figure to another is something a reviewer can trust, and it took ten seconds to
  capture.

## Mapped controls

| Practice in this lab | ISO/IEC 27001:2022 |
|---|---|
| Secure configuration baseline | A.8.9 |
| Hardening and least functionality | A.8.9, A.8.19 |
| Audit logging | A.8.15 |
| Repeatable, verifiable configuration | A.8.9, A.5.37 |

---

**Darshangiri Goswami** · SecOps · Detection Engineering · Cloud Security ·
[Portfolio](https://darshan2209.github.io/darshangiri-goswami/) ·
[LinkedIn](https://linkedin.com/in/darshangiri-goswami-033283213)
