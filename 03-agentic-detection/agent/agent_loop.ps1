<#
  agent_loop.ps1 - Module 03: agentic detection-as-code (draft stage)

  A deliberately simple, fully transparent agent loop. It drives a LOCAL LLM
  (Qwen via Ollama) through three stages against real attack telemetry:

    1. SUMMARIZE  - what happened, which fields carry the signal
    2. DRAFT      - write a Sigma rule to detect it
    3. CRITIQUE   - the model reviews its own rule for FPs / evasion / gaps

  No cloud, no secrets. Output is a full transcript the human then reviews
  (the human gate) before anything is trusted or published.

  Usage: pwsh ./agent_loop.ps1 -Telemetry <path-to-json> -Model qwen2.5:14b
#>
param(
  [string]$Telemetry = "../input/dcsync-telemetry.json",
  [string]$Model     = "qwen2.5:14b",
  [string]$OutFile   = "../transcript/agent-run.md",
  [string]$Endpoint  = "http://localhost:11434/api/chat"
)

$ErrorActionPreference = "Stop"
$tele = Get-Content -Raw -LiteralPath $Telemetry

$system = @"
You are a senior detection engineer. You write Sigma rules for Windows
Security event logs. Be precise, cite exact field names and values, and be
honest about the limits of a detection. Output only what is asked for.
"@

# Running message history so the critique stage sees its own draft.
$messages = [System.Collections.Generic.List[object]]::new()
$messages.Add(@{ role = "system"; content = $system })

function Invoke-Qwen([string]$userText) {
  $script:messages.Add(@{ role = "user"; content = $userText })
  $body = @{
    model    = $Model
    messages = $script:messages
    stream   = $false
    options  = @{ temperature = 0.2 }
  } | ConvertTo-Json -Depth 8
  $resp = Invoke-RestMethod -Uri $Endpoint -Method Post -Body $body -ContentType "application/json" -TimeoutSec 600
  $out  = $resp.message.content
  $script:messages.Add(@{ role = "assistant"; content = $out })
  return $out
}

$p1 = @"
Here is Windows Security telemetry captured on a domain controller.
Summarize in plain terms what the attacker did, and list the exact event
fields and values that carry the detection signal.

TELEMETRY:
$tele
"@

$p2 = @"
Now write a single Sigma detection rule (valid YAML) that would catch this
activity in Windows Security logs. Include logsource, detection selection,
any filters you think are needed, a condition, falsepositives and level.
Output only the YAML.
"@

$p3 = @"
Critique the rule you just wrote as if you were a skeptical blue-team lead.
Where will it throw false positives? How could an attacker evade it? What
did you miss (think about legitimate accounts that also use these rights,
and any detection values you may have gotten wrong)? Be specific and honest.
"@

$stamp = (Get-Date).ToString("u")
$log = @()
$log += "# Module 03 - Agent run transcript"
$log += ""
$log += "- Model: ``$Model`` (local, via Ollama)"
$log += "- Run: $stamp"
$log += "- Human gate: the output below is UNREVIEWED model output. A human edits and validates before trust."
$log += ""
$log += "---"
$log += ""
$log += "## Stage 1 - Summarize"; $log += ""
Write-Host "[*] Stage 1: summarize..." ; $r1 = Invoke-Qwen $p1 ; $log += $r1 ; $log += ""
$log += "## Stage 2 - Draft Sigma rule"; $log += ""
Write-Host "[*] Stage 2: draft rule..." ; $r2 = Invoke-Qwen $p2 ; $log += '```yaml'; $log += $r2; $log += '```'; $log += ""
$log += "## Stage 3 - Self-critique"; $log += ""
Write-Host "[*] Stage 3: self-critique..." ; $r3 = Invoke-Qwen $p3 ; $log += $r3 ; $log += ""

$dir = Split-Path -Parent $OutFile
if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
$log -join "`n" | Out-File -FilePath $OutFile -Encoding utf8
Write-Host "[+] Transcript written to $OutFile"
