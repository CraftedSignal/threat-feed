---
brief_id: brief-2026-12-10-o365-mailbox-forwarding
event_id: brief-2026-12-10-o365-mailbox-forwarding
revision: 1
activity_at: "2026-12-10T18:35:57Z"
title: 'Microsoft Office 365: Email forwarding configuration detection'
slug: 2026-12-o365-mailbox-forwarding
description: This analytic detects the configuration of email forwarding on Office 365 mailboxes by monitoring the Set-Mailbox operation for specific forwarding parameters.
date: "2026-12-10T18:35:57Z"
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
  rating: B1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Detection logic sourced from verified Splunk security content repository.
tags:
  - cloud
  - o365
  - collection
vendors:
  - Microsoft
products:
  - Office 365
mitre_ttps:
  - tactic_id: TA0009
    tactic_name: Collection
    technique_id: T1114
    technique_name: Email Collection
    subtechnique_id: T1114.003
    subtechnique_name: Email Forwarding Rule
    evidence: The following analytic identifies instances where email forwarding has been enabled on mailboxes within an Office 365 environment.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/cloud/o365_mailbox_email_forwarding_enabled.yml
  - https://attack.mitre.org/techniques/T1114/003/
  - https://learn.microsoft.com/en-us/exchange/recipients/user-mailboxes/email-forwarding?view=exchserver-2019
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Implement the Splunk detection for O365 mailbox forwarding enabled events.
      owner: Detection Engineering
      due: 48h
      evidence: Analytics content in repository identifies specific Set-Mailbox operations as actionable threat signals.
  hunt_leads:
    - lead: Identify recently modified mailboxes with ForwardingAddress or ForwardingSmtpAddress set, potentially indicating unauthorized persistent access.
      technique_id: T1114.003
      data_needed:
        - O365 Management Activity Logs
        - Set-Mailbox Operation
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: This activity is significant as unauthorized email forwarding can lead to data exfiltration and unauthorized access to sensitive information.
---

## Overview
This detection identifies when email forwarding is enabled on mailboxes within an Office 365 environment by monitoring the Set-Mailbox operation via O365 management activity logs. It specifically flags changes to the ForwardingAddress or ForwardingSmtpAddress parameters. Unauthorized enabling of email forwarding can be a sign of mailbox compromise, potentially leading to data exfiltration and the interception of sensitive communications.

## Impact
Attackers may leverage this configuration to redirect emails to an external or unauthorized mailbox, resulting in the compromise of confidential data or persistent access to an organization's communications.

## Recommendation
- Deploy the provided detection logic to monitor Set-Mailbox operations in your O365 tenant.
- Audit existing mailbox forwarding configurations to identify unauthorized or legacy rules.
- Investigate events where ForwardingAddress or ForwardingSmtpAddress parameters are modified, particularly those involving high-privilege accounts or accounts handling sensitive information.
