# Module 04 — Credentialed Vulnerability Scan: the authentication-burst signature

**Behaviour:** a burst of successful network logons from one source in a short window
**Signal:** Windows Security Event **4624**, **LogonType 3**, high count grouped by source IP
**Detections:** [`sigma/vuln_scan_auth_burst.yml`](sigma/vuln_scan_auth_burst.yml) (vendor-neutral Sigma *correlation*) · [`wazuh/local_rules.xml`](wazuh/local_rules.xml) (Wazuh rule — honest limitation write-up, §4)
**Evidence:** [`evidence/`](evidence/) — the live Wazuh capture + a representative decoded event
**Data source:** generated in-lab — a Nessus (Tenable) credentialed scan of DC01, caught live in Wazuh.

---

## TL;DR

A credentialed vulnerability scanner logs into each target **over and over** — often many times per authenticated check it runs. On Windows that produces a dense wall of **Event 4624 / Logon Type 3** from a *single source IP* in a very short window. That volumetric fingerprint is the detection: not the tool, not a port, not a user-agent — the **rate of authentication from one source**, which a scanner cannot avoid producing and an operator cannot rename away.

This is the first **correlation / threshold** module in the lab (Modules 01–02 match single events). It doubles as an attacker detection: credentialed host *enumeration* by an adversary holding valid accounts produces the same burst.

In the lab, a Nessus credentialed scan of `DC01` from `10.10.10.60` generated **~1,400 Event 4624 / Type-3 logons in ~11 minutes** — see below.

> **Why this matters / the practitioner angle.** Most teams *run* authenticated scans but never *detect* one they didn't authorize. A rogue or attacker-staged scanner looks exactly like the sanctioned one — same burst. So the real detection isn't "find scanning," it's "find scanning **I didn't approve**": allow-list your sanctioned scanner's IP and alert on everything else. That inversion is the whole design.

## 1. The behaviour

| | |
|---|---|
| Trigger | Any credentialed scanner (Nessus/Tenable, Qualys, Rapid7, OpenVAS) running authenticated checks |
| Mechanism | It authenticates (SMB / Remote Registry / WMI) repeatedly to run each local-security plugin |
| Account | Whatever credential the scan is configured with — here, a domain account |
| Footprint | A burst of **4624 / LogonType 3** (network logon): one source IP, one or few target accounts, minutes long |

> **Fun fact / origin.** Nessus began in 1998 as an open-source scanner by Renaud Deraison; it went closed-source in 2005 — which is *why* OpenVAS exists (a fork of the last GPL release). Two and a half decades later the detection surface is unchanged: an authenticated scan is a legitimate account logging in a thousand times in a few minutes. The tooling modernized; the telemetry didn't.

## 2. The telemetry (from the live scan)

Every logon the scanner made landed as a 4624 the Wazuh agent on `DC01` shipped. One representative event (full copy in [`evidence/dc01-4624-authburst-sample.json`](evidence/dc01-4624-authburst-sample.json)):

```
EventID        : 4624   (An account was successfully logged on)
LogonType      : 3      (network)
IpAddress      : 10.10.10.60          <- the scanner, one source
TargetUserName : Administrator        <- one account, repeated
AuthPackage    : NTLM
WorkstationName : nessus.arber.si      <- the scanner's own hostname (see note)
```

What makes it a *detection* rather than one benign logon is the **shape in aggregate**:

![Wazuh: 1,620 hits, auth-burst histogram, workstationName nessus.arber.si](evidence/wazuh-authburst-nessus-scan.jpg)

**1,620 events from `10.10.10.60` in the window**, a flat-line→wall histogram, 100% from one source and one identity. A human admin, a service, or a file-share client does not generate hundreds of distinct network logons to one DC in 90 seconds. The scanner does — it has no choice.

> **Forensic footnote — the `WorkstationName` tell.** NTLM carries a client-supplied `WorkstationName`; the scanner here announced `nessus.arber.si`. Two lessons: (1) it's a free *attribution pivot* — hunt for a workstation name that matches no asset in your inventory; (2) it's **client-controlled**, so an attacker can forge it — treat it as a lead, never as identity. (In this lab the appliance's hostname was corrected to `nessus.arber.si` partway through; the earlier name still surfaced afterward — a neat demonstration that old names linger in historical logs, which are immutable and never rewrite.)

## 3. Detection rationale

Fire when **one source IP** produces **N+ successful Type-3 logons within T minutes**:

```
base       = 4624 AND LogonType 3            (a single network logon)
correlate  = count(base) group by IpAddress  (how many from each source...)
condition  = count >= 50 within 5 minutes    (...in a short window)
allow-list = sanctioned scanner IPs -> "logged, not alerted"
```

Keying on the **rate**, not an artifact, is what makes it durable:
- **vs. a tool/port signature** — the scanner can change ports, plugins, even protocol (SMB→WMI); it cannot run authenticated checks without authenticating a lot.
- **vs. `WorkstationName`** — client-forgeable (above); useful for triage, not as the trigger.

**Distinguishing it from a password spray (T1110.003).** Same "many logons, one source" shape, opposite details: a spray is mostly **4625 failures** across **many usernames**; a credentialed scan is **4624 successes** for **one** account. The count-by-source rule catches both; the triage fields (`success vs failure`, `distinct TargetUserName`) tell them apart. Read the burst, then its composition.

## 4. Validation

Validated against the **real captured telemetry**, not asserted:

- The live scan produced **1,418 events matching the base** (`rule.id 92657`, `LogonType 3`) from the single source `10.10.10.60` in ~11 minutes — the `firedtimes` counter and the `workstationName: nessus.arber.si` field summary (100% of 1,620 sampled) both confirm one source, one identity.
- That rate is **~28× the 50-in-5-min threshold** — the correlation condition is cleared decisively, leaving wide margin for a much slower, stealthier scan to still trip it.
- The base event's fields were read from the decoded event verbatim (see the evidence JSON): `data.win.system.eventID 4624`, `data.win.eventdata.logonType 3`, `data.win.eventdata.ipAddress` — matching the rule's `selection` exactly.

The Wazuh rule ([`wazuh/local_rules.xml`](wazuh/local_rules.xml)) builds the same logic on Wazuh's built-in **rule 92657** (the per-logon match) with `frequency` / `timeframe` / `same_field` → one **level-12** alert (intended), plus an allow-list rule that downgrades the sanctioned scanner to level 3. **Important:** in this Wazuh 4.14 build the composite does **not** actually fire — the honest write-up is directly below.

### The Wazuh composite does not fire in this build — and why (honest write-up)

I deployed this rule to the live Wazuh manager (4.14) and could **not** get the level-12 composite to fire — even though the base rule 92657 fires **hundreds of times per scan** and the rule loads cleanly (`wazuh-analysisd -t` reports no error). I worked it to root cause rather than quietly dropping the module. Tested against a confirmed live burst (500–1,600 `92657` events from one source per scan):

| Correlation form | Result |
|---|---|
| `if_matched_sid` + `same_source_ip` | ✗ — the `windows_eventchannel` decoder never populates the standard `srcip` field for 4624 events (the IP exists only as `win.eventdata.ipAddress`), so the grouping key is empty |
| `if_matched_sid` + `same_field win.eventdata.ipAddress` | ✗ |
| `if_matched_sid` + `frequency` only (no grouping) | ✗ |
| `if_sid` + `frequency` + `same_field` | ⛔ rejected at load — `(1113) Invalid use of frequency/context options` (frequency/context options require `if_matched_sid`/`if_matched_group`, not `if_sid`) |

**Conclusion:** in this Wazuh 4.14 build an `if_matched_sid` frequency composite does not tally these `windows_eventchannel` 4624 events, even though the rule is syntactically valid and the referenced base rule fires continuously. Confirming the cause further would need source-level `analysisd` debugging, beyond this module's scope.

**What ships as the working detection.** The behaviour and the detection *logic* are validated against the live burst above. The detections that actually fire / are portable are **(1)** the per-logon base signal — built-in rule **92657**, live — and **(2)** the vendor-neutral **Sigma `event_count` correlation** in [`sigma/`](sigma/). The Wazuh rule is kept as the correct intended logic **and** as documentation of a real platform limitation. Publishing the failure is the point — this is what the work actually looked like.

## 5. Tuning & honest limitations

- **#1 false positive is your own scanner.** This detection exists to catch an *unapproved* one. Enumerate your sanctioned scanners and allow-list their **specific IPs** (`local_rules.xml` shows the pattern). Everything else that bursts is the signal.
- **Threshold is environment-specific.** 50-in-5-min is a lab starting point. Auth proxies, VPN concentrators, SCCM/patch collectors, and backup agents can also front many logons from one IP — **baseline first**, then set N above normal peak.
- **Kerberos-first environments.** The lab scan used NTLM (and base rule 92657 is NTLM-specific). A Kerberos-configured scanner emits 4624 Type-3 with `AuthenticationPackageName: Kerberos`; broaden the base to all Type-3 success (noted in both the Sigma and Wazuh files) to catch it.
- **Least-privilege scan accounts.** The lab scanned as a Domain Admin for convenience — **don't do this in production.** Use a dedicated, least-privilege scan account (local admin only where a check requires it). A scanner holding DA is one compromise away from a domain takeover; it's the thing most worth both allow-listing *and* watching closely.
- **NTLMv1 observed.** Many lab logons carried `lmPackageName: NTLM V1` — `DC01` is accepting the weak NTLMv1 protocol. That's a real hardening finding surfaced *by* reading this telemetry: enforce `LmCompatibilityLevel = 5` (NTLMv2 only). Detection work doubles as an audit.

## 6. ATT&CK

| Tactic | Technique |
|---|---|
| Discovery | **[T1046](https://attack.mitre.org/techniques/T1046/)** — Network Service Discovery |
| Defense Evasion / Persistence / Priv-Esc / Initial Access | **[T1078.002](https://attack.mitre.org/techniques/T1078/002/)** — Valid Accounts: Domain Accounts |

Behavioural overlap (triage, not mapping): **T1110.003** — Brute Force: Password Spraying.

## 7. Relationship to the other modules

Modules 01–02 detect a **single** decisive event (a relayed admin logon; a replication request). This module detects a **pattern over time** — the first volumetric / correlation rule in the lab, and a different muscle: thresholds, grouping, baselining, allow-list-by-exception. Module 01's rule **92657** is the *same* built-in that fires here per-logon: there it was one relayed admin logon, here it's a thousand from a scanner. Same telemetry, different question — *who authenticated as admin once?* vs *who is authenticating hundreds of times from one place?*
