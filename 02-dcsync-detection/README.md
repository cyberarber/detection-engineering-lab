# Module 02 — DCSync: detecting AD replication-rights abuse

**Technique:** T1003.006 (OS Credential Dumping: DCSync)
**Signal:** Windows Security Event **4662** with directory-replication control-access GUIDs
**Detection:** [`sigma/dcsync_replication_rights_abuse.yml`](sigma/dcsync_replication_rights_abuse.yml)
**Evidence:** [`evidence/dc1-4662-dcsync-replication.json`](evidence/dc1-4662-dcsync-replication.json)
**Data source:** public [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (`CA_DCSync_4662.evtx`) — analyzed, not assumed.

---

## TL;DR

DCSync lets an attacker with the right privileges pull password hashes for *any*
account — including `krbtgt` — straight out of Active Directory, **without running
code on a domain controller and without touching LSASS**. It does this by speaking the
same replication protocol (MS-DRSR) that domain controllers use to sync with each
other, so to the DC it looks like a peer asking for an update.

Because nothing executes on the DC, host-based and LSASS-focused detections miss it
entirely. The one durable server-side signal is the directory-access audit event
**4662**, where the `Properties` field contains the replication extended-rights GUIDs.

## 1. The technique

| | |
|---|---|
| Tool | Mimikatz `lsadump::dcsync`, impacket `secretsdump.py -just-dc` |
| Mechanism | `IDL_DRSGetNCChanges` over MS-DRSR — the legitimate DC-to-DC sync call |
| Right required | **DS-Replication-Get-Changes** + **-Get-Changes-All** on the domain object |
| Who has it | Domain Admins, Enterprise Admins, DCs — or any principal an attacker can grant it to via a delegated ACL |

> **Why it exists / fun fact.** DCSync was added to Mimikatz by Benjamin Delpy
> (gentilkiwi) around 2015. Its elegance — and its danger — is that it is not an
> exploit: it is Active Directory working exactly as designed. Replication *is*
> "give me every secret in the domain." The attack is simply asking for that as a
> non-DC. That's why you can't patch it away; you can only watch for who asks.

## 2. The telemetry (from the real sample)

The sample shows the canonical DCSync pair — two `4662` events on `DC1`, where
`Administrator` exercises each replication right in turn:

```
EventID      : 4662  (An operation was performed on an object)
SubjectUser  : Administrator          <- NOT a machine ($) or sync account
ObjectServer : DS
ObjectType   : {19195a5b-6da0-11d0-afd3-00c04fd930c9}   (domainDNS)
AccessMask   : 0x100                   (Control Access)
Properties   : {1131f6aa-...}  DS-Replication-Get-Changes
               {1131f6ad-...}  DS-Replication-Get-Changes-All
```

The two GUIDs are **control-access rights defined by the AD schema**. An attacker
cannot rename or avoid them — requesting replication *means* requesting these rights.
That is what makes the signal durable: it keys on the protocol, not on a tool name,
a command line, or a hash that an attacker can change.

| Replication right | GUID |
|---|---|
| DS-Replication-Get-Changes | `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` |
| DS-Replication-Get-Changes-All | `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` |
| DS-Replication-Get-Changes-In-Filtered-Set | `89e95b76-444d-4c62-991a-0facbeda640c` |

## 3. Detection rationale

Fire when a `4662` shows a replication right being exercised by a principal that is
**not** a legitimate replicator:

```
selection  = 4662 AND AccessMask 0x100 AND Properties contains a replication GUID
filter     = SubjectUserName ends with '$'  (real DCs are machine accounts)
             OR SubjectUserName starts with MSOL_ / AAD_  (Azure AD Connect sync)
condition  = selection AND NOT filter
```

The logic is "replication is normal — but only from the things that are supposed to
replicate." Everything else asking for domain secrets is the detection.

## 4. Validation

Verified programmatically, not asserted:

- Both sample events (the `Get-Changes` + `Get-Changes-All` pair exercised by
  `Administrator`) match the `selection`, and neither is removed by `filter_*`.
- A genuine DC machine account (`DC01$`) performing the same operation **is** excluded
  by `filter_machine_accounts`, and a sync account (`MSOL_...`) by
  `filter_sync_accounts` — which is the whole point of the filters.
- An arbitrary non-replicator account fires.
- All three replication GUIDs the rule matches were checked against Microsoft's AD
  schema documentation.

See [the evidence file](evidence/dc1-4662-dcsync-replication.json). Keying on the GUID
means **no replication signal, no detection** — the conservative, correct behaviour.

## 5. Tuning & honest limitations

- **Biggest caveat — it's often not even logged.** 4662 for these rights only appears
  if *Audit Directory Service Access* (Success) is enabled **and** a SACL on the domain
  object audits these access rights. Out of the box, many environments never generate
  this event, so the first deployment step is *turning the telemetry on* — a detection
  is worthless against a log you don't collect.
- **Volume.** 4662 is high-volume on busy DCs; the `AccessMask 0x100` + GUID filter is
  what keeps it tractable. Still scope to DCs only.
- **Allow-list by exception, not by pattern.** `MSOL_`/`AAD_` is a starting point —
  enumerate the *actual* sync/service accounts in your domain and allow-list those
  specific SIDs. A startswith match is weaker than a known-SID list.
- **RODCs** legitimately use the filtered-set right; exclude them explicitly.

## 6. ATT&CK

| Tactic | Technique |
|---|---|
| Credential Access | **T1003.006** — OS Credential Dumping: DCSync |

## 7. Relationship to Module 01

Module 01 caught an attacker *relaying* an identity onto a weak host. This module
catches an attacker who already holds domain privilege and now wants *every* secret at
once. Together they trace a path: get a foothold → escalate → own the domain. The
detections sit at different rungs of that ladder.
