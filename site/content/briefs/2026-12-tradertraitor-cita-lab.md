---
brief_id: brief-2026-12-19-tradertraitor-cita-lab
event_id: brief-2026-12-19-tradertraitor-cita-lab
revision: 1
activity_at: "2026-12-19T01:39:43Z"
title: 'TraderTraitor: Social engineering campaign using fictitious ''CITA Lab'' to target DevOps employees'
slug: 2026-12-tradertraitor-cita-lab
description: The North Korean actor TraderTraitor is using a fake company named 'CITA Lab' to lure DevOps employees in the blockchain and cryptocurrency sector into cloning and executing malicious code for credential theft and asset exfiltration.
date: "2026-12-19T01:39:43Z"
type: threat
types:
  - threat
severities:
  - high
actors:
  - TraderTraitor
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Source material is an official federal law enforcement advisory.
tags:
  - social-engineering
  - cryptocurrency
  - devops
  - espionage
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1566
    technique_name: Phishing
    subtechnique_id: T1566.002
    subtechnique_name: Spearphishing Link
    evidence: TraderTraitor actors operated a fictitious company, 'CITA Lab,' to lure targets into fraudulent employment interviews and 'code review tests' that surreptitiously installed malware on victims' computers.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1204
    technique_name: User Execution
    subtechnique_id: T1204.002
    subtechnique_name: Malicious File
    evidence: The staged repository contained malware that enabled TraderTraitor actors to gain access to victim devices once the repository was cloned and run locally.
    confidence_band: high
references:
  - https://www.ic3.gov/PSA/2026/PSA261217
iocs:
  - type: domain
    value: citalab.com
  - type: domain
    value: git.citalab.com
  - type: domain
    value: citalab.net
  - type: domain
    value: git.citalab.net
ioc_counts:
  domain: 4
action_plan:
  priority: elevated
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Block the domains citalab.com, git.citalab.com, citalab.net, and git.citalab.net at the enterprise DNS resolver and proxy.
      owner: SOC
      due: 24h
      evidence: FBI alert lists these domains as associated with the campaign.
  hunt_leads:
    - lead: Search proxy or DNS logs for connections to citalab.com or citalab.net subdomains.
      data_needed:
        - DNS query logs
        - Proxy logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The FBI is aware of the following domains associated with this campaign.
---

## Overview

Since at least July 2026, the North Korean threat actor TraderTraitor has conducted a social engineering campaign targeting DevOps employees at blockchain and cryptocurrency firms. The actors created a fictitious company, 'CITA Lab', which they presented as a blockchain infrastructure provider to facilitate fraudulent recruitment. They advertised roles on platforms including LinkedIn, Job3.co, Medium, dejob.ai, bebee.com, jooble.org, X, and Facebook, and performed direct outreach via LinkedIn and Maimai.

## Attack Chain

1. Actors establish a fictitious company, 'CITA Lab', and build a professional digital presence.
2. Actors post fraudulent job advertisements and conduct direct outreach to DevOps employees on professional networking platforms.
3. Actors invite targets to participate in a skills assessment or code review test.
4. Targets are instructed to clone a repository from an actor-controlled domain (git.citalab.com or git.citalab.net).
5. Targets run the repository code locally on their company or personal devices.
6. The executed code delivers malware to the victim device.
7. Actors gain unauthorized access to credentials and escalate privileges on the infected device.
8. Actors exfiltrate cryptocurrency assets from the victim organization.

## Impact

Successful compromise leads to credential theft, privilege escalation, and the exfiltration of cryptocurrency holdings from the victim's organization.

## Recommendation

- Prohibit the downloading, cloning, or execution of code from unverified sources on company or personal devices used for company work.
- Verify the legitimacy of all recruiting entities through independent channels, including business registries and industry contacts, before engaging in recruitment-related activities.
- Utilize WHOIS lookups to identify newly registered domains associated with potential recruitment contacts.
- Deploy EDR solutions across all endpoints that access corporate networks.
- Implement protocols requiring the use of contained environments for any necessary testing or code review tasks.
