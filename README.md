# Detection Engineering Lab

A self-built Active Directory + SIEM lab where I run real adversary techniques,
capture the telemetry they produce, and write and validate the detections that
catch them. Each module is reproducible end-to-end: attack → telemetry → detection
→ validation → ATT&CK mapping.

The goal is not to collect tools. It is to be able to answer, for any technique:
*what does this actually look like in the logs, and what is the most durable signal
to detect it on?*

---

## Lab architecture

| Host | Role | OS | Notes |
|------|------|----|-------|
| DC01 | Domain controller | Windows Server | SMB signing **required** (hardened) |
| WS02 | Domain workstation | Windows 10/11 | SMB signing **off** (realistic weak host) |
| Kali | Attacker | Kali Linux | Isolated segment |
| Wazuh | SIEM / collector | Amazon Linux 2023 | Dual-homed: reaches the isolated segment |

Windows endpoints run **Sysmon** (SwiftOnSecurity-derived config) and ship both the
Security and `Microsoft-Windows-Sysmon/Operational` channels to Wazuh. Detections are
written as **Sigma** (vendor-neutral) and validated against live alerts in the Wazuh
indexer.

```
[ Kali attacker ] --(isolated LAN)--> [ DC01 / WS02 ]
                                            |
                                     Sysmon + Security logs
                                            v
                                     [ Wazuh manager ] --> Sigma-based detections
```

---

## Modules

| # | Module | Technique | Status |
|---|--------|-----------|--------|
| 01 | [NTLM relay → privileged logon detection](01-ntlm-relay-detection/) | T1557.001, T1550.002, T1003.002 | ✅ live |
| 02 | [DCSync — AD replication-rights abuse](02-dcsync-detection/) | T1003.006 | ✅ live |
| 03 | Agentic detection-as-code (AI-assisted Sigma authoring) | — | 🧪 in design — see [docs/ai-agent-swarm-direction.md](docs/ai-agent-swarm-direction.md) |
| 04 | [Credentialed vuln-scan — authentication-burst detection](04-vuln-scan-detection/) | T1046, T1078.002 | ✅ base live · ⚠ Wazuh composite = documented limitation |

Each module folder contains: a written analysis (`README.md`), the detection
(`sigma/*.yml`), and redacted evidence (`evidence/`).

---

## Method

1. **Reproduce** the technique in the lab with standard offensive tooling.
2. **Observe** the telemetry it generates — not what a blog says it should, what it
   *actually* emits on these hosts.
3. **Write** a detection keyed on the most durable signal, not an easily-changed artifact.
4. **Validate** it against the captured telemetry, and document the false-positive
   surface and tuning honestly.
5. **Map** to MITRE ATT&CK.

## How this lab is built (transparency)

The lab *infrastructure* — VM orchestration, log shipping, attack execution, evidence
collection — is heavily automated, including with AI agents. That automation is itself
part of the work: see Module 03. The **security reasoning** — why a signal is durable,
where a rule breaks, how an attacker would evade it — is the part that matters, and it
is written to be defensible line by line.

## Datasets & references

Detections are cross-checked against industry-standard public corpora:
[SigmaHQ](https://github.com/SigmaHQ/sigma),
[OTRF Security-Datasets (Mordor)](https://github.com/OTRF/Security-Datasets),
[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES),
[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team).

> Lab IP ranges are RFC 1918 and internal to an isolated environment. No real
> credentials, hashes, or personal data appear in this repository — a `gitleaks`
> gate + a forbidden-string scan run before every publish.
