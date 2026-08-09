# Setup guide: Linux hardening

Step-by-step build for the CIS baseline described in the README. Takes a stock Ubuntu
Server 22.04 install to a CIS-aligned baseline with one repeatable script, verifies it with
a second, and measures the result with Lynis before and after.

Budget about a day, most of it capturing the before/after evidence properly.

## What is here

| File | Does |
|---|---|
| `harden.sh` | Applies the baseline. Idempotent, backs up every file it edits, refuses to lock you out of SSH. `--dry-run` shows changes without making them. |
| `verify.sh` | Read-only re-check. Exit code is the failed-check count. |
| `auditd.rules` | Audit rules that also feed lab 01's detection rules 100008 and 100010. |

## Run it

On a **fresh, snapshotted** VM (snapshot first so you can show the before-state again):

```bash
# 1. BEFORE: baseline the unhardened host
sudo apt update && sudo apt install -y lynis
sudo lynis audit system --quick | tee lynis-before.txt
grep "Hardening index" lynis-before.txt        # <-- record this number

sudo ./verify.sh | tee verify-before.txt        # everything should FAIL here

# 2. APPLY
sudo ./harden.sh --dry-run                       # read what it will do first
sudo ./harden.sh

# 3. AFTER
sudo ./verify.sh | tee verify-after.txt          # should now mostly PASS
sudo lynis audit system --quick | tee lynis-after.txt
grep "Hardening index" lynis-after.txt          # <-- record this number
```

The two Hardening index numbers are the evidence for the CV line. A typical fresh Ubuntu
Server sits around 60 and lands in the high 70s to 80s after this. Report the numbers you
actually get, not those.

## Important before you run

- **Install your SSH public key first.** `harden.sh` disables password login. It checks for
  an `authorized_keys` file and reverts that one setting if none exists, but do not rely on
  the safety net: `ssh-copy-id` yourself in first.
- **Snapshot the VM.** You will want the unhardened state again for a clean before-run, and
  as a rollback if a change locks something up.
- `auditd.rules` ends with `-e 2`, which makes the audit config immutable until reboot.
  Fine for a finished baseline; comment it out while you are still adding rules.

## Talking about it

The interview angle is not "I hardened a box." Anyone can run a benchmark tool. It is:

- **Idempotent and repeatable.** The same script on 1 host or 100 gives the same state.
  That is configuration management thinking, which is what "systems administration" on the
  CV should mean.
- **It fails safe.** It will not lock you out. Say why that mattered and how you handled it.
- **It feeds detection.** The audit rules here generate the events lab 01 alerts on. You
  built hardening and monitoring as one system.

Record everything in `EVIDENCE.md`.
