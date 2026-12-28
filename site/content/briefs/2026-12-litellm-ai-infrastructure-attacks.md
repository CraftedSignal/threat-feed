---
brief_id: brief-2026-12-28-litellm-ai-infrastructure-attacks
event_id: brief-2026-12-28-litellm-ai-infrastructure-attacks
revision: 3
activity_at: "2026-12-28T18:00:06Z"
revision_history:
  - revision: 2
    at: "2026-12-28T18:00:06Z"
    checksum: sha256:0ca86ebafb97c70aaea4178bc3d35eee65f749aaa7179177363155b6f4d1b5fa
    summary: KEV CVE-2025-55182
    changed_fields:
      - cves
      - iocs
      - lastmod
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 3
    at: "2026-12-28T22:27:59Z"
    checksum: sha256:6f38268ce38d96ca10e333e68d9e2826f5a533a432fb713ab8c52121aa7ea6ae
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: LiteLLM Proxy Infrastructure Exploitation and Credential Theft
slug: 2026-12-litellm-ai-infrastructure-attacks
description: Threat actors are targeting AI gateways and LiteLLM proxy deployments using a combination of web-based vulnerability exploitation and MCP-specific injection to steal credentials and compromise cloud environments.
date: "2026-12-28T17:00:58Z"
lastmod: "2026-12-28T17:59:14Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-12-28T17:00:58Z"
  confidence: high
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Verified against provided CNA data and article text.
cpes:
  - cpe:2.3:a:litellm:litellm:*:*:*:*:*:*:*:*
  - cpe:2.3:a:redhat:openshift_ai:*:*:*:*:*:*:*:*
  - cpe:2.3:a:redhat:openshift_ai:3.4:*:*:*:*:*:*:*
tags:
  - ai-security
  - cloud-security
  - vulnerability
  - credential-theft
vendors:
  - BerriAI
  - Meta
products:
  - LiteLLM (1.74.2 - 1.83.6)
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1595
    technique_name: Active Scanning
    evidence: The attacker sprayed key management endpoints such as /key/list and /config with default and guessed bearer tokens within a seven-second window.
    confidence_band: high
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Compromising an internet-accessible LiteLLM gateway using a now-patched SQL injection flaw (CVE-2026-42208)
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1552
    technique_name: Unsecured Credentials
    evidence: extract the LiteLLM master key from the app's environment
    confidence_band: high
cves:
  - id: CVE-2025-55182
    epss: 0.99731
    kev: true
    kev_status: "true"
  - id: CVE-2026-42208
    cvss: 9.8
    epss: 0.91269
    kev: true
    kev_status: "true"
  - id: CVE-2026-42271
    cvss: 8.8
    epss: 0.9519
    kev: true
    kev_status: "true"
references:
  - https://thehackernews.com/2026/12/react2shell-attacker-steals-litellm.html
  - https://cveawg.mitre.org/api/cve/CVE-2025-55182
  - https://cveawg.mitre.org/api/cve/CVE-2026-42208
  - https://cveawg.mitre.org/api/cve/CVE-2026-42271
iocs:
  - type: ip
    value: 192.255.229.92
  - type: ip
    value: 172.86.86.97
  - type: ip
    value: 15.235.119.50
  - type: ip
    value: 39.43.191.75
ioc_counts:
  ip: 4
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Patch LiteLLM to version 1.83.7 or later across all environments.
      owner: IT Operations
      due: 24h
      evidence: CVE-2026-42208 and CVE-2026-42271 patch notes.
  hunt_leads:
    - lead: Search for unusual POST requests to /mcp-rest/test/connection or /mcp-rest/test/tools/list containing 'transport':'stdio'.
      technique_id: T1190
      data_needed:
        - Web server access logs
        - API gateway logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The request is consistent with CVE-2026-42271
  mitigation_plan:
    - priority: immediate
      action: Update to LiteLLM 1.83.7
      owner: IT Operations
      addresses: CVE-2026-42208, CVE-2026-42271
      evidence: CVE program and vendor disclosures.
updates:
  - at: "2026-12-28T17:59:14Z"
    level: L3
    summary: KEV CVE-2025-55182
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

## Overview
Cybersecurity researchers have identified active campaigns targeting AI infrastructure, specifically focusing on LiteLLM proxy servers and Model Context Protocol (MCP) interfaces. Attackers are exploiting vulnerabilities and misconfigurations to gain unauthorized access to cloud metadata, environment variables, and sensitive database tables containing AI provider keys. 

## Attack Chain
1. Reconnaissance phase involves spraying key management endpoints and querying model aliases to identify functional AI gateways.
2. Initial access is achieved via exploit chains including CVE-2025-55182 (React2Shell) on front-end components or SQL injection flaws such as CVE-2026-42208 in LiteLLM proxies.
3. The attacker moves laterally into internal clusters or secrets managers to extract environment variables and master keys.
4. Privilege escalation occurs via command injection (CVE-2026-42271) or the use of stolen master keys to mint fraudulent virtual keys with high budgets.
5. Credential exfiltration targets internal secrets managers, financial databases, and connected cloud services like Gmail, Drive, and App Store Connect.

## Impact
Attackers successfully exfiltrated high-privilege AI provider keys and accessed enterprise cloud infrastructure. Observed impacts include the creation of virtual keys with $1,000,000 budgets and potential "LLMjacking" to abuse victim AI workflows.

## Recommendation
- Patch all LiteLLM deployments to version 1.83.7 to resolve CVE-2026-42208 and CVE-2026-42271.
- Audit and restrict access to MCP tool-calling endpoints, ensuring they are not exposed to unauthenticated users.
- Rotate all API keys and secrets stored within LiteLLM proxies or associated secrets managers if compromise is suspected.
- Monitor logs for repeated requests to '.git/config' and unauthorized access attempts to '/key/list' or '/config' endpoints.
