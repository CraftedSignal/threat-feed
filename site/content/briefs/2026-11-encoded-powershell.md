---
brief_id: brief-2026-11-30-encoded-powershell
event_id: brief-2026-11-30-encoded-powershell
revision: 1
activity_at: "2026-11-30T17:29:55Z"
title: Detection of Encoded PowerShell Command Execution
slug: 2026-11-encoded-powershell
description: This analytic detects the use of the EncodedCommand parameter in PowerShell processes to identify potentially obfuscated script execution.
date: "2026-11-30T17:29:55Z"
type: threat
types:
  - threat
severities:
  - medium
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-11-30T17:29:55Z"
  confidence: high
source_assessment:
  reliability: B
  credibility: "1"
  rating: B1
  likelihood: likely
cpes:
  - cpe:2.3:o:microsoft:windows_server_2012:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2012:-:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2012:r2:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2016:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2019:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2022_23h2:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2025:*:*:*:*:*:*:*:*
tags:
  - powershell
  - execution
  - defense-evasion
  - endpoint
vendors:
  - Microsoft
products:
  - Windows Server 2012
  - Windows Server 2012 (Server Core installation)
  - Windows Server 2012 R2
  - Windows Server 2012 R2 (Server Core installation)
  - Windows Server 2016
  - Windows Server 2016 (Server Core installation)
  - Windows Server 2019
  - Windows Server 2019 (Server Core installation)
  - Windows Server 2022
  - Windows Server 2022, 23H2 Edition (Server Core installation)
  - Windows Server 2025
  - Windows Server 2025 (Server Core installation)
product_versions:
  - product: Windows Server 2012
    range: '>= 6.2.9200.0, < 6.2.9200.25728'
  - product: Windows Server 2012 (Server Core installation)
    range: '>= 6.2.9200.0, < 6.2.9200.25728'
  - product: Windows Server 2012 R2
    range: '>= 6.3.9600.0, < 6.3.9600.22826'
  - product: Windows Server 2012 R2 (Server Core installation)
    range: '>= 6.3.9600.0, < 6.3.9600.22826'
  - product: Windows Server 2016
    range: '>= 10.0.14393.0, < 10.0.14393.8524'
  - product: Windows Server 2016 (Server Core installation)
    range: '>= 10.0.14393.0, < 10.0.14393.8524'
  - product: Windows Server 2019
    range: '>= 10.0.17763.0, < 10.0.17763.7922'
  - product: Windows Server 2019 (Server Core installation)
    range: '>= 10.0.17763.0, < 10.0.17763.7922'
  - product: Windows Server 2022
    range: '>= 10.0.20348.0, < 10.0.20348.4297'
  - product: Windows Server 2022, 23H2 Edition (Server Core installation)
    range: '>= 10.0.25398.0, < 10.0.25398.1916'
  - product: Windows Server 2025
    range: '>= 10.0.26100.0, < 10.0.26100.6905'
  - product: Windows Server 2025 (Server Core installation)
    range: '>= 10.0.26100.0, < 10.0.26100.6905'
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.001
    subtechnique_name: PowerShell
    evidence: The following analytic detects the use of the EncodedCommand parameter in PowerShell processes.
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1027
    technique_name: Obfuscated Files or Information
    evidence: Adversaries often use encoded commands to obfuscate malicious scripts, making detection harder.
cves:
  - id: CVE-2025-59287
    cvss: 9.8
    epss: 0.28304
    kev: true
    kev_status: "true"
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/malicious_powershell_process___encoded_command.yml
  - https://cveawg.mitre.org/api/cve/CVE-2025-59287
rules:
  - title: Malicious PowerShell Process - Encoded Command
    description: The analytic detects the use of the EncodedCommand parameter in PowerShell processes, including shortened forms and different switch types, which is a common technique for obfuscating malicious scripts.
    platform: sigma
    severity: medium
    tactics:
      - defense_evasion
      - execution
    techniques:
      - T1027
      - T1059.001
    data_sources:
      - process_creation
      - windows
rules_count: 1
---

## Overview
This detection analytic identifies the use of the EncodedCommand parameter (and its variations) in PowerShell processes, which is a technique often used by adversaries to obfuscate malicious scripts.

## Attack Chain
Adversaries use encoded commands to obfuscate scripts, which hinders detection efforts. If successful, this can lead to unauthorized access, privilege escalation, or persistent threats.

## Impact
The use of encoded PowerShell commands can allow attackers to execute hidden code, facilitating various malicious outcomes within an environment.

## Recommendation
Deploy the provided logic to monitor PowerShell execution events using EDR telemetry. Ensure that logs contain process GUIDs, names, parent processes, and full command-line arguments. Review identified events for legitimacy, as false positives may arise from administrative scripting.
