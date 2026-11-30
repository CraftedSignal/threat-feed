---
brief_id: brief-2026-11-30-get-aduser-resultant-password-policy
event_id: brief-2026-11-30-get-aduser-resultant-password-policy
revision: 1
activity_at: "2026-11-30T17:16:25Z"
title: Detection of Active Directory Password Policy Discovery via PowerShell
slug: 2026-11-get-aduser-resultant-password-policy
description: This analytic detects the execution of the Get-ADUserResultantPasswordPolicy PowerShell cmdlet, a technique used for Active Directory discovery.
date: "2026-11-30T17:16:25Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "1"
  likelihood: likely
qa_status:
  verdict: pass
tags:
  - active-directory
  - discovery
  - powershell
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1201
    technique_name: Password Policy Discovery
    evidence: This activity is significant as it indicates potential enumeration of domain policies, a common tactic for situational awareness and Active Directory discovery by adversaries.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/get_aduserresultantpasswordpolicy_with_powershell.yml
  - https://attack.mitre.org/techniques/T1201/
  - https://docs.microsoft.com/en-us/powershell/module/activedirectory/get-aduserresultantpasswordpolicy?view=windowsserver2019-ps
rules:
  - title: Get ADUserResultantPasswordPolicy with Powershell
    description: Detects the execution of powershell.exe or cmd.exe running the Get-ADUserResultantPasswordPolicy cmdlet.
    platform: sigma
    severity: medium
    tactics:
      - discovery
    techniques:
      - T1201
    data_sources:
      - process_creation
      - windows
rules_count: 1
---

## Overview

The `Get-ADUserResultantPasswordPolicy` PowerShell cmdlet can be used to obtain the password policy in a Windows domain. Adversaries leverage this to perform situational awareness and Active Directory discovery.

## Attack Chain

Adversaries execute `powershell.exe` or `cmd.exe` containing the `Get-ADUserResultantPasswordPolicy` command-line argument to enumerate domain password policies.

## Impact

Discovery of domain password policies may assist adversaries in further attacks such as password spraying or brute force attempts by identifying the specific requirements to compromise user accounts.

## Recommendation

Deploy the provided detection rule to your SIEM. Ensure that EDR or logging solutions capture the process GUID, process name, parent process, and complete command-line arguments. Investigate findings to differentiate between legitimate administrative troubleshooting and potential discovery activity.
