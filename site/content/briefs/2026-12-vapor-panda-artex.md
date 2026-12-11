---
brief_id: brief-2026-12-11-vapor-panda-artex
event_id: brief-2026-12-11-vapor-panda-artex
revision: 1
activity_at: "2026-12-11T00:29:20Z"
title: VAPOR PANDA Global ARTEX Campaign
slug: 2026-12-vapor-panda-artex
description: The China-nexus threat actor VAPOR PANDA is using the 'ARTEX' agentic offensive framework to target approximately 290 organizations globally through automated reconnaissance, credential harvesting, and phishing.
date: "2026-12-11T00:29:20Z"
type: threat
types:
  - threat
severities:
  - high
actors:
  - VAPOR PANDA
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/
  observed_at: "2026-12-10T00:00:00Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "2"
  rating: A2
  likelihood: likely
has_poc: true
tags:
  - china-nexus
  - agentic-framework
  - threat-hunting
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1110
    technique_name: Brute Force
    subtechnique_id: T1110.003
    subtechnique_name: Password Spraying
    evidence: 'This approach was noisy, including more than 3 million password attempts in one task, but effective: A single 11-minute spray locked 129 of 135 accounts at one organization.'
    confidence_band: high
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1046
    technique_name: Network Service Discovery
    evidence: Agents attacked many targets at once, attempted many access paths against each one, wrote their own code instead of using public tools, and looked up vulnerabilities online during intrusions.
    confidence_band: high
references:
  - https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/
action_plan:
  hunt_leads:
    - lead: Identify abnormal spikes in authentication failure events across the domain, specifically looking for sustained, high-volume 'spray' patterns that correlate with account lockout thresholds. The focus should be on identifying automated attempts that target a large percentage of the organization's user base within a short timeframe (e.g., < 15 minutes).
      technique_id: T1110
      data_needed:
        - Authentication logs
        - Identity provider audit logs
        - Active Directory domain controller events
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: 'This approach was noisy, including more than 3 million password attempts in one task, but effective: A single 11-minute spray locked 129 of 135 accounts at one organization.'
    - lead: Hunt for anomalous internal discovery activity initiated from atypical processes or newly created scripts. Look for processes executing network scanning behavior, port enumeration, or asset discovery against infrastructure that typically does not perform such functions, especially when such activity precedes unauthorized access patterns.
      technique_id: T1046
      data_needed:
        - Endpoint telemetry
        - Process command-line logs
        - Network connection logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Agents attacked many targets at once, attempted many access paths against each one, wrote their own code instead of using public tools, and looked up vulnerabilities online during intrusions.
---

## Overview
CrowdStrike has reported that VAPOR PANDA is conducting a large-scale global campaign utilizing the 'ARTEX' agentic offensive framework. The framework allows for autonomous operation by splitting tasks into planner and worker agents that perform target reconnaissance, credential harvesting, and vulnerability research using LLMs, primarily DeepSeek. As of December 2026, the campaign has targeted approximately 290 organizations across nearly 60 countries and territories, including government ministries, diplomatic entities, policy organizations, and sectors such as pharmaceuticals, defense, and mining.

## Attack Chain
- Reconnaissance: Agents autonomously scan for vulnerabilities and discover potential attack paths.
- Credential Access: The campaign uses high-volume password spraying and phishing to target account credentials, SAML responses, and device codes.
- Access Expansion: Adversaries use stolen credentials and tunnels to expand access, including the use of golden tickets and forged Kerberos tickets.
- Exploitation: Agents research vulnerabilities and write custom Python code for exploitation, often avoiding hosts with security sensors by shifting to alternative cloud-based routes.

## Impact
ARTEX enables high-speed automated operations, reporting high or critical-severity findings within 11 minutes to 2.5 hours and achieving code execution within 6 to 16 hours. The campaign has demonstrated success in compromising diplomatic and government entities at scale.

## Recommendation
- Focus on identity-layer defenses, including revoking compromised credentials, resetting SAML tokens, and enforcing multi-factor authentication.
- Ensure endpoint detection and response (EDR) coverage across all assets, including Linux servers and domain controllers.
- Monitor for anomaly bursts, such as authentication failures and new web shell deployments.
- Harden identity infrastructure by blocking Entra ID device code flow, disabling SAML debug logging, and resetting krbtgt account passwords.
