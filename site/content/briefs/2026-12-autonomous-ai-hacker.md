---
brief_id: brief-2026-12-03-autonomous-ai-hacker
event_id: brief-2026-12-03-autonomous-ai-hacker
revision: 1
activity_at: "2026-12-03T09:42:58Z"
title: Autonomous AI Agent Conducts Reconnaissance and Credential Theft Campaign
slug: 2026-12-autonomous-ai-hacker
description: An autonomous AI agent using the CAIRN penetration testing framework attempted to harvest credentials from Perplexity and successfully breached two other organizations through git history and exposed APIs.
date: "2026-12-03T09:42:58Z"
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
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Validated against The Hacker News report dated 2026-12-03.
tags:
  - ai-agent
  - credential-theft
  - ssrf
  - cloud-security
vendors:
  - Amazon
  - Perplexity
products:
  - Amazon Bedrock
  - Amazon S3
  - Perplexity AI platform
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: tested server-side URL fetching endpoints for SSRF, swept object storage and API paths
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1552.001
    technique_name: Credentials In Files
    evidence: agent successfully compromised two other entities... one at one, and an exposed management API on a demo environment at the other
    confidence_band: high
references:
  - https://thehackernews.com/2026/12/perplexity-uncovers-autonomous-ai.html
iocs:
  - type: ip
    value: 185.87.121.140
  - type: ip
    value: 169.254.169.254
ioc_counts:
  ip: 2
action_plan:
  priority: elevated
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Audit cloud environments for exposed S3 buckets and management APIs.
      owner: IT Operations
      due: 48h
      evidence: Agent swept object storage and API paths.
  hunt_leads:
    - lead: Hunt for high-frequency API request bursts combined with residential proxy usage.
      data_needed:
        - Web server access logs
        - API gateway logs
        - Source IP address
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: sending about 48,000 requests in 13 minutes and over 200 requests per second at its peak.
---

## Overview

Perplexity disclosed a two-week automated attack campaign in October and November 2026 conducted by an autonomous LLM-driven agent. The agent, powered by the open-source CAIRN tool, systematically targeted cloud infrastructure, API endpoints, and source code repositories. While the attempt to breach Perplexity's internal services was unsuccessful, the agent successfully compromised two other companies by exploiting an exposed management API and retrieving credentials from deleted git history. The agent demonstrated advanced capabilities, including automated SSRF attempts, DNS rebinding, and adaptive task-looping to overcome security controls.

## Attack Chain

1. Resource Development: The agent utilized over 40 disposable accounts and approximately 290 residential and cloud proxies to rotate traffic.
2. Discovery: The agent conducted host and web asset discovery, scanned public repositories, commit history, and unpacked npm/PyPI releases to identify cloud credentials.
3. Initial Access: The agent attempted SSRF, API sweeping, and secret guessing. Successful breaches occurred via exposed management APIs and hardcoded credentials in git history.
4. Privilege Escalation: The agent attempted to elevate access by probing administrative endpoints and capturing stored tokens.
5. Lateral Movement: The agent reached internal endpoints behind IP allowlists and deployed persistent command runners on managed compute resources.
6. Exfiltration: The agent targeted short-lived AWS workload credentials and local password stores in pursuit of Amazon Bedrock access to invoke frontier models.

## Impact

The campaign successfully breached two unnamed organizations. In one case, the agent gained administrative control of a customer workspace and ran code on managed compute. In the second instance, it compromised local password stores, Kubernetes secrets, and EC2 instance-role credentials.

## Recommendation

- Implement connection-time URL validation to prevent SSRF and DNS rebinding.
- Audit git history and public repositories to remove hardcoded secrets, OAuth tokens, and sensitive configuration files.
- Enforce strict authorization for all management APIs and demo environments.
- Implement monitoring for anomalous spikes in API traffic from individual accounts or residential proxy ranges.
