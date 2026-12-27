# Module 03 — Agentic Detection-as-Code (with a human gate)

**Question this module answers:** can a *local* LLM usefully draft a detection rule
from raw attack telemetry — and what breaks if you trust it without a human reviewing?

Short answer: it's a genuinely useful first-drafter and a dangerous final author.
This module shows both, with the full transcript and the exact corrections.

> **Honesty note.** Nothing here is cloud AI and nothing is hidden. The drafting
> model is **Qwen 2.5 14B running locally via Ollama** on my own machine — no data
> leaves the host. The agent's output is shown **unedited**, including the mistakes,
> and every correction a human made is documented line by line.

---

## The pipeline

```
 DCSync telemetry (real 4662 events, from Module 02)
        │
        ▼
 ┌──────────────────────────────┐
 │  LOCAL AGENT  (qwen2.5:14b)   │   agent/agent_loop.ps1
 │  1. summarize the telemetry   │
 │  2. draft a Sigma rule        │
 │  3. critique its own draft    │
 └──────────────────────────────┘
        │   transcript/agent-run.md  (unreviewed model output)
        ▼
 ┌──────────────────────────────┐
 │   HUMAN GATE  (me)            │   transcript/human-gate-review.md
 │   find the flaws, fix them    │
 └──────────────────────────────┘
        │   sigma/dcsync_agentic_reviewed.yml
        ▼
 validate on the sample  →  privacy gate  →  publish
```

The loop is deliberately small and readable (`agent/agent_loop.ps1`, ~80 lines, no
framework). The point isn't a clever agent — it's an *honest, reproducible* one.

## What happened

The agent correctly identified the event (4662), the technique (replication-rights
abuse), and the two primary replication GUIDs. Then it produced a rule that would
**fail in production in several ways** — most importantly by hard-coding
`SubjectUserName: Administrator`, which overfits to the one captured sample when
DCSync can be run by *any* account holding replication rights.

The sharpest finding: in its self-critique the model wrote *"an attacker could use a
different account to avoid detection"* — correctly naming its own worst flaw — and
then **doubled down on Administrator** in its "improved" rule. It saw the hole and
walked into it. That single moment is the entire argument for a human approval gate
instead of auto-commit.

Full list of what was wrong and how each was corrected:
**[transcript/human-gate-review.md](transcript/human-gate-review.md)**.

## The local model, caught in the act

A second run, this time live in the Open WebUI dashboard (same local model,
`qwen2.5:14b`), shows the failure mode even more starkly:

![Qwen 2.5 14B drafting a wrong DCSync rule in Open WebUI](evidence/qwen14b-dashboard-draft.png)

Asked for a DCSync rule, the model emitted YAML titled **"Detect Service
Installation Attempts"** (an unrelated detection it hallucinated), a nonsense
`Properties: "*-*-{*}-*"` instead of the real GUID, and `level: info` for a
credential-dumping attack. Its own follow-up then admitted *"The current Sigma
rule doesn't match the MITRE ATT&CK technique T1003.006."*

Confident, well-formatted, and wrong — which is exactly why it drafts and a
human signs off. (No cloud: this is a 14B model on local hardware via Ollama.)

## The reviewed rule

[`sigma/dcsync_agentic_reviewed.yml`](sigma/dcsync_agentic_reviewed.yml) is the
human-corrected result. It keys on the replication **GUIDs + Control-Access mask**
(never the username), excludes legitimate machine and directory-sync accounts, and
converges on the independently built Module 02 rule.

**Verified programmatically** (not asserted): the three replication GUIDs match
Microsoft's AD schema exactly; both telemetry events that carry a replication GUID
(`DS-Replication-Get-Changes` and `-Get-Changes-All`, exercised by `Administrator`)
fire; a machine account (`DC01$`) and a sync account (`MSOL_...`) are correctly
excluded; and an arbitrary non-replicator account fires. Keying on the GUID means
"no replication signal, no detection" — which is the correct, conservative behaviour.

> Note: `input/dcsync-telemetry.json` is the verbatim snapshot the agent was given,
> kept unchanged so the transcript is faithful to what the model actually saw.

## Takeaways

- A 14B model running on a laptop can read event telemetry and produce a
  structurally-correct Sigma draft in seconds. That is real leverage.
- It also overfits to the sample, invents field matches, and mis-wires filter logic
  — and it cannot be trusted to approve its own work.
- The honest pattern is **AI drafts, human decides.** The engineer stays accountable
  for what ships. That's the whole thesis of this portfolio, made concrete.

## Reproduce it

```powershell
# local Ollama with qwen2.5:14b pulled
powershell -ExecutionPolicy Bypass -File agent/agent_loop.ps1 `
  -Telemetry input/dcsync-telemetry.json -Model qwen2.5:14b
```

Output lands in `transcript/agent-run.md`. Your run will differ in wording (and
likely in *which* mistakes it makes) — that variation is itself part of the lesson.

## ATT&CK

| Tactic | Technique |
|---|---|
| Credential Access | [T1003.006 — OS Credential Dumping: DCSync](https://attack.mitre.org/techniques/T1003/006/) |

Related: **[Module 02 — DCSync detection](../02-dcsync-detection/)** (the
hand-built rule this module's agent was independently measured against).
