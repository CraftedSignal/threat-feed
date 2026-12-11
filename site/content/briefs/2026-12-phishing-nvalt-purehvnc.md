---
brief_id: brief-2026-12-10-phishing-nvalt-purehvnc
event_id: brief-2026-12-10-phishing-nvalt-purehvnc
revision: 1
activity_at: "2026-12-10T18:53:08Z"
title: Phishing campaign delivering Nvalt RMM and PureHVNC RAT
slug: 2026-12-phishing-nvalt-purehvnc
description: A phishing campaign leveraging fake customer complaints is distributing the Nvalt Python-based RMM tool and the PureHVNC remote access trojan.
date: "2026-12-10T18:53:08Z"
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
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Content reviewed against the provided FortiGuard summary.
tags:
  - phishing
  - remote-access-trojan
  - rmm
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1566.001
    technique_name: Spearphishing Attachment
    evidence: FortiGuard Labs analyzes a phishing campaign that uses fake customer complaints to deliver Nvalt, a Python-based RMM tool, and the PureHVNC remote access trojan.
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1219
    technique_name: Remote Access Software
    evidence: FortiGuard Labs analyzes a phishing campaign that uses fake customer complaints to deliver Nvalt, a Python-based RMM tool, and the PureHVNC remote access trojan.
    confidence_band: high
references:
  - https://feeds.fortinet.com/~/976502435/0/fortinet/blog/threat-research~Malicious-Customer-Complaints-Deliver-a-New-RMM-Tool-and-PureHVNC-RAT
action_plan:
  priority: elevated
  owners:
    - SOC
    - CTI
  immediate_actions:
    - action: Review email gateway logs for suspicious attachments or links associated with customer complaint themes.
      owner: SOC
      due: 24h
      evidence: Phishing campaign using fake customer complaints.
  hunt_leads:
    - lead: Search for Python-based process execution or unauthorized RMM tool installation in the environment.
      technique_id: T1219
      data_needed:
        - Process creation events including command line arguments
        - Network connection logs to unknown remote management endpoints
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Campaign delivers Nvalt, a Python-based RMM tool.
---

## Overview

FortiGuard Labs reports a phishing campaign that lures victims with fake customer complaints to deliver two malicious tools: Nvalt, a Python-based RMM tool, and PureHVNC, a remote access trojan. The campaign focuses on obtaining unauthorized remote access to target systems.

## Impact

Successful execution grants the adversary unauthorized remote access to the victim's system, potentially leading to data exfiltration or additional malware deployment.

## Recommendation

- Educate employees on identifying and reporting suspicious emails posing as customer complaints.
- Review email logs for recent incoming messages with business-themed lures, specifically those requesting document review or action on customer-related issues.
- Monitor endpoint process activity for unauthorized remote management tools (RMMs) or suspicious Python script execution.
