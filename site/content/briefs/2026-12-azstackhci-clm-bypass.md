---
brief_id: brief-2026-12-12-azstackhci-clm-bypass
event_id: brief-2026-12-12-azstackhci-clm-bypass
revision: 1
activity_at: "2026-12-12T17:42:32Z"
title: Microsoft AzStackHci PowerShell module potential CLM bypass
slug: 2026-12-azstackhci-clm-bypass
description: The AzStackHci.EnvironmentChecker module version 10.2605.0.2006 contains a Test-DesiredProperty function that accepts user-controlled input and executes it via Invoke-Command, potentially facilitating Constrained Language Mode bypass.
date: "2026-12-12T17:42:32Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
has_poc: true
tags:
  - Defense Evasion
  - Execution
  - PowerShell
  - Windows
vendors:
  - Microsoft
products:
  - AzStackHci.EnvironmentChecker
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1562
    technique_name: Impair Defenses
    evidence: Test-DesiredProperty in that module compiles the caller-supplied InstanceIdStr parameter with ScriptBlock.Create and runs it through Invoke-Command.
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.001
    subtechnique_name: PowerShell
    evidence: Identifies PowerShell Script Block Logging of AzStackHci.EnvironmentChecker.Utilities.psm1 version 10.2605.0.2006.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/windows/defense_evasion_posh_azstackhci_clm_bypass_module.toml
  - https://gist.github.com/enigma0x3/d48f22cf6eac24e64990a35464ba1afb#file-poc-ps1
  - https://x.com/enigma0x3/status/2123570667110977831?s=20
action_plan:
  hunt_leads:
    - lead: Identify the loading of the vulnerable AzStackHci.EnvironmentChecker.Utilities.psm1 module (version 10.2605.0.2006) via PowerShell Script Block Logging, which provides a sink for CLM bypass.
      technique_id: T1562
      data_needed:
        - powershell.file.script_block_text
        - file.path
        - event.code
      priority: medium
      confidence: high
      disposition: convert_to_detection
      evidence: Test-DesiredProperty in that module compiles the caller-supplied InstanceIdStr parameter with ScriptBlock.Create and runs it through Invoke-Command, which can execute in a Constrained Language session.
---

## Overview

The PowerShell module AzStackHci.EnvironmentChecker, version 10.2605.0.2006, includes a Test-DesiredProperty function that passes an InstanceIdStr parameter to [scriptblock]::Create() and subsequently to Invoke-Command. Because this module is signed and trusted, the function sink is available even within a PowerShell Constrained Language Mode (CLM) session. The associated detection alerts on the loading of this module, but does not confirm that a caller has passed malicious data to the vulnerable function.

## Attack Chain

1. The signed AzStackHci.EnvironmentChecker module (version 10.2605.0.2006) is imported into a PowerShell process.
2. The Test-DesiredProperty function is called with a user-controlled InstanceIdStr parameter.
3. The parameter is compiled into a script block and executed via Invoke-Command, operating in the module's trusted context.

## Impact

Execution of arbitrary code within the context of a trusted, signed module may allow an attacker to bypass PowerShell Constrained Language Mode security constraints.

## Recommendation

- Enable PowerShell Script Block Logging (Event ID 4104) to monitor for the use of the Test-DesiredProperty function.
- Investigate whether the loading of version 10.2605.0.2006 is consistent with authorized Azure Stack HCI validation workflows.
- If the version is not required, remove 10.2605.0.2006 from user and system PowerShell module paths.
- If the Test-DesiredProperty function is invoked with unexpected parameters, treat the associated process as a potential compromise and audit subsequent activity.
