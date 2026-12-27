# Human gate: reviewing the agent's draft

The agent (`qwen2.5:14b`, local) produced a fast, plausible-looking Sigma rule.
A human detection engineer reviewed it before anything was trusted. This is that
review. The full raw model output is in [`agent-run.md`](agent-run.md); this file
records what was **wrong** and what was **changed**, because the corrections are
the real lesson.

## What the model got right

- Correct event: **4662**, and it understood the event carries no credential material.
- Identified the two primary replication GUIDs (`...dcd2` Get-Changes, `...f6ad` Get-Changes-All).
- Correct technique and intent (replication-rights abuse by a non-DC principal).
- Its self-critique raised some genuine points (service accounts, renamed Administrator breaking a SID filter, evasion by using a different account).

## What the human had to fix

| # | Agent's draft | Problem | Correction |
|---|---------------|---------|------------|
| 1 | `SubjectUserName: "Administrator"` in `selection` | **Overfits to the sample.** DCSync runs under *any* account granted replication rights. Keying on the username catches this one capture and misses every real variation. | Removed the username from `selection` entirely. Detection keys on the **GUIDs + AccessMask**. |
| 2 | (no `AccessMask`) | Dropped the `0x100` Control-Access mask, widening the match and losing a core signal. | Added `AccessMask: '0x100'`. |
| 3 | 2 GUIDs | Missed `89e95b76-...` (Get-Changes-In-Filtered-Set), a known DCSync variant. | Added the third GUID. |
| 4 | `Properties: "*...GUID...DS-Replication-Get-Changes*"` | Matched on the **human-friendly annotation text** that only exists in the sample file. Real 4662 `Properties` contains the GUID, not that text -> would fail on live logs. | `Properties|contains:` the GUID strings only. |
| 5 | `filter:` block + `condition: selection` | The filter was **orphaned** - never referenced by the condition, so it did nothing. Its logic (match Administrator / `*-500`) was also backwards: wired in, it would *exclude* the thing we want to catch. | Proper `filter_machine_accounts` (`SubjectUserName endswith '$'`) + `filter_sync_accounts`, and `condition: selection and not 1 of filter_*`. |
| 6 | `logsource: category: security` | Invalid Sigma field for the Windows Security log. | `service: security`. |
| 7 | invalid regex on `Computer` | Wrong field and non-Sigma syntax for machine-account exclusion. | Machine accounts excluded correctly via `SubjectUserName endswith '$'`. |

## The moment that justifies the human gate

In Stage 3 the model **itself wrote**: *"an attacker could use a different account
to avoid detection."* That is a precise diagnosis of flaw #1 in its own rule. Then,
in its "improved" version, it **added more Administrator-specific filters** - walking
straight into the hole it had just described.

A model that can name its own fatal flaw and then fail to fix it is exactly why an
agentic detection pipeline needs a human approval gate, not auto-commit. The AI is a
fast first-drafter. The engineer is still accountable for the rule that ships.

## Result

The reviewed rule ([`../sigma/dcsync_agentic_reviewed.yml`](../sigma/dcsync_agentic_reviewed.yml))
converges on the independently validated Module 02 rule. Verified programmatically:
both telemetry events carrying a replication GUID fire, machine (`$`) and sync
(`MSOL_`/`AAD_`) accounts are excluded, and an arbitrary non-replicator account fires.
Keying on the GUID means no replication signal, no detection - the correct behaviour.
