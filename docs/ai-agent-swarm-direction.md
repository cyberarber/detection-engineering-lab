# AI Agent Swarms in Security — Direction & Module 03 Design

*A working design doc: the landscape, the thesis, and the concrete thing I'm building.*

## 1. The landscape (late 2026)

"Agent swarms" — multiple LLM-driven agents that plan, call tools, and hand work to
each other — have moved from demos into security products. Two fronts:

**Offensive**
- Autonomous pentest platforms: XBOW, ARTEX, NodeZero, Pentera, and open frameworks
  like **PentestGPT** and **0.security**. A planner agent decomposes an objective; worker
  agents do recon, exploitation, and reporting. The interesting claim isn't speed — it's
  *coverage*: agents try the tedious long tail a human skips.
- Red-team-of-agents: PyRIT, AgentDojo, DeepTeam — agents that adversarially probe
  *other* agents (prompt injection, tool abuse, data exfiltration).

**Defensive**
- Agentic SOC: alert triage, auto-investigation, and enrichment (Microsoft Security
  Copilot agents, and a wave of startups).
- **Detection-as-code generation**: an agent reads telemetry from a detonation and
  proposes a detection rule. This is the front I care about.

**Common orchestration patterns**: planner + workers, debate/critique, blackboard
(shared memory), tool-sharing over MCP, and — the one that matters for security —
**human-in-the-loop approval gates** on any consequential action.

## 2. Thesis

The commodity skill is *running* the attack. The durable skill is **deciding what to
detect and why, and being able to scale that judgment**. Agents are a force multiplier
for the second skill *if* the human stays the source of judgment and every
consequential step is gated. That is exactly the gap a portfolio can demonstrate.

This maps onto the five-verb model I use for any agent system:

| Verb | Question | In this project |
|------|----------|-----------------|
| **DELEGATE** | What does the agent own? | Drafting candidate Sigma from telemetry |
| **BREAK** | How could it go wrong? | Hallucinated fields, over-broad rules, FP storms |
| **TRACE** | Can I see what it did? | Every prompt, tool call, and draft is logged |
| **CONTAIN** | What can it *not* do unapproved? | No rule is deployed without human sign-off |
| **PROVE** | How do I know it worked? | Rule validated against captured attack + benign baseline |

## 3. Module 03 — Agentic detection-as-code (design)

**Goal:** given a detonated technique, produce a *validated* Sigma rule with minimal
human typing but full human judgment.

**Pipeline**
```
  detonate (Atomic Red Team)  ->  collect telemetry (Wazuh/Sysmon)
        -> [Agent: summarize the technique's telemetry footprint]
        -> [Agent: draft a Sigma rule on the most durable field(s)]
        -> [Agent: self-critique — list evasions & false positives]
        -> ** HUMAN REVIEW GATE **  (approve / edit / reject)
        -> validate: does it fire on the attack? does it stay quiet on benign baseline?
        -> commit to detection-engineering-lab with evidence
```

**Models**: local **Qwen 2.5** (via Ollama/Open WebUI) for cheap bulk summarization;
**Claude** for the reasoning-heavy draft + critique. Keeping routine work local saves
cost and keeps lab data off third-party APIs.

**Safety / honesty rules baked in**
- The agent *proposes*; it never deploys. CONTAIN is a hard gate, not a setting.
- Every rule ships with its false-positive surface documented — no "100%" claims.
- No credential material or PII leaves the lab (enforced by `publish-check.sh`).
- Benchmarked against **SigmaHQ** equivalents so I can see where mine is weaker.

## 4. Datasets (industry-standard, public)

| Source | Use |
|--------|-----|
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) | Reproducible detonations per ATT&CK technique |
| [OTRF Security-Datasets (Mordor)](https://github.com/OTRF/Security-Datasets) | Pre-recorded attack telemetry — write detections without re-running |
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | Windows event logs per technique |
| [SigmaHQ](https://github.com/SigmaHQ/sigma) | Reference rule library + benchmark |

## 5. Roadmap

1. Module 01 — NTLM relay detection ✅ (done; the manual version of the loop above)
2. Module 02 — credentialed scan detection (manual loop, builds the benign baseline)
3. Module 03 — wrap the loop in the agent pipeline, one technique end-to-end
4. Write up the safety findings: where the agent was wrong, and why the gate mattered

> The portfolio story is not "an AI did my security work." It's "I can direct AI agents
> to do detection engineering at scale, and I know exactly where they fail."
