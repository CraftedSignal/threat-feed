---
brief_id: brief-2026-12-03-rce-silverstripe-ghsa-32cf-mp5x-gv7j
event_id: brief-2026-12-03-rce-silverstripe-ghsa-32cf-mp5x-gv7j
revision: 1
activity_at: "2026-12-03T20:02:18Z"
title: Symbiote silverstripe-advancedworkflow server-side code execution (CVE-2026-88990)
slug: 2026-12-rce-silverstripe-ghsa-32cf-mp5x-gv7j
description: The silverstripe-advancedworkflow module allows an authenticated user with permission to edit workflow definitions to execute code on the server through Notify Users email templates.
date: "2026-12-03T20:02:18Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:symbiote:silverstripe-advancedworkflow:*:*:*:*:*:*:*:*
vendors:
  - Symbiote
products:
  - silverstripe-advancedworkflow
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: A CMS user who can edit workflow definitions could use template code in this field to run code on the server.
cves:
  - id: CVE-2026-88990
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-32cf-mp5x-gv7j
  - https://www.silverstripe.org/download/security-releases/ss-2026-002
action_plan:
  hunt_leads:
    - lead: Identify modifications to 'Notify Users' workflow action templates within the CMS that contain suspicious template syntax or functions capable of executing system commands or evaluating arbitrary PHP code.
      technique_id: T1059
      data_needed:
        - Web application audit logs
        - CMS database records for advanced workflow definitions
        - Application error logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: A CMS user who can edit workflow definitions could use template code in this field to run code on the server.
---

## Overview
The silverstripe-advancedworkflow module is vulnerable to server-side code execution. When the "Notify Users" email template is rendered during a workflow action, an authenticated CMS user with permission to edit workflow definitions can inject arbitrary template code, which is then executed by the server.

## Attack Chain
An attacker with CMS user privileges capable of modifying workflow definitions can leverage the "Notify Users" action field to input malicious template syntax. This code is rendered server-side when the workflow action is executed.

## Impact
Successful exploitation allows an authenticated user to achieve server-side code execution.

## Recommendation
Refer to the security advisory for SS-2026-002, as this vulnerability is resolved by the fixes provided in that release. Users are advised to upgrade to 6.4.6 or later for the 6.x branch and 7.2.4 or later for the 7.x branch.
