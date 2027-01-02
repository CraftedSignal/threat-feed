---
brief_id: brief-2027-01-02-mailassure-monai-label-flaws
event_id: brief-2027-01-02-mailassure-monai-label-flaws
revision: 3
activity_at: "2027-01-02T09:59:22Z"
revision_history:
  - revision: 2
    at: "2027-01-02T09:59:22Z"
    checksum: sha256:a01b6c07991474af54008f698008f09366045de1d20832780dad881cedcfffa5
    summary: KEV CVE-2025-3248
    changed_fields:
      - cves
      - iocs
      - lastmod
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 3
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:a29a5e4f5036385a9a39bc5d8e82a640429b422b09bbed96a8e2b86f23b276e1
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'N-able MailAssure and MONAI Label: Critical Vulnerabilities Exploited in the Wild (CVE-2026-134624, CVE-2026-133968)'
slug: 2027-01-mailassure-monai-label-flaws
description: CISA added CVE-2026-134624 and CVE-2026-133968 to its Known Exploited Vulnerabilities catalog after observing active exploitation, including agentic AI framework attacks leveraging MONAI Label for remote code execution.
date: "2027-01-02T08:27:38Z"
lastmod: "2027-01-02T09:58:32Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2027-01-02T08:27:38Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: almost certain
qa_status:
  verdict: pass
  validation_status: Verified against source text, CISA KEV updates, and CVE records.
cpes:
  - cpe:2.3:a:monai:monai_label:*:*:*:*:*:*:*:*
  - cpe:2.3:a:n-able:mailassure:*:*:*:*:*:*:*:*
  - cpe:2.3:a:project-monai:monai_label:*:*:*:*:*:*:*:*
tags:
  - cisa-kev
  - ssrf
  - path-traversal
  - remote-code-execution
  - ai-agents
  - vulnerability
vendors:
  - MONAI
  - N-able
products:
  - MailAssure
  - MONAI Label
product_versions:
  - product: MailAssure
    range: < 20261121.1943
  - product: MONAI Label
    range: < 0.8.6
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: The activity also singled out an unspecified target running MONAI Label, an open-source medical imaging AI application, identifying the aforementioned zero-day and exploiting it in about 11 minutes to write arbitrary files to the server.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.006
    subtechnique_name: Python
    evidence: In a later session, the agents used the same vulnerability to write a Python reverse shell payload to sitecustomize.py, a file Python automatically imports at interpreter startup.
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1505
    technique_name: Server Software Component
    subtechnique_id: T1505.003
    subtechnique_name: Web Shell
    evidence: A subset of these activities is estimated to have breached over 100 companies... to deploy web shells and gain access to e-commerce and payment infrastructure for subsequent monetization.
    confidence_band: high
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1046
    technique_name: Network Service Discovery
    evidence: An authenticated API user can cause the server to connect to arbitrary internal hosts and ports, determine which are reachable, and send crafted data to internal services.
    confidence_band: high
cves:
  - id: CVE-2025-3248
    epss: 0.99993
    kev: true
    kev_status: "true"
  - id: CVE-2026-133968
    cvss: 9.8
    epss: 0.7798
    kev: true
    kev_status: "true"
  - id: CVE-2026-134624
    epss: 0.09105
    kev: true
    kev_status: "true"
references:
  - https://thehackernews.com/2026/11/hackers-exploit-n-able-mailassure-flaw.html
  - https://cveawg.mitre.org/api/cve/CVE-2026-133968
  - https://cveawg.mitre.org/api/cve/CVE-2026-134624
iocs:
  - type: ip
    value: 31.22.91.156
ioc_counts:
  ip: 1
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
    - CTI
  immediate_actions:
    - action: Upgrade N-able MailAssure to release 20261121.1943 or later to mitigate CVE-2026-134624.
      owner: IT Operations
      due: 24h
      evidence: 'CVE-2026-134624 / MailAssure: fixed release 20261121.1943 (affected < 20261121.1943)'
    - action: Upgrade MONAI Label to release 0.8.6 or later to remediate CVE-2026-133968.
      owner: IT Operations
      due: 24h
      evidence: 'CVE-2026-133968 / MONAI Label: fixed release 0.8.6 (affected < 0.8.6)'
    - action: Block inbound communication to and from IP address 31.22.91.156 at the firewall and web proxy.
      owner: SOC
      due: 24h
      evidence: Interestingly, one of the IP addresses associated with ARTEX activity, 31.22.91.156, overlaps with the AWS-documented campaign targeting AI infrastructure.
  hunt_leads:
    - lead: Hunt for anomalous access or file creation activity involving sitecustomize.py and requests directed at the PUT /datastore/image endpoint in MONAI Label deployments.
      technique_id: T1190
      data_needed:
        - Web server access logs
        - Process creation logs
        - File system monitoring logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: In a later session, the agents used the same vulnerability to write a Python reverse shell payload to sitecustomize.py, a file Python automatically imports at interpreter startup.
  mitigation_plan:
    - priority: immediate
      action: Upgrade N-able MailAssure to release 20261121.1943
      owner: IT Operations
      addresses: CVE-2026-134624
      evidence: 'CVE-2026-134624 / MailAssure: fixed release 20261121.1943'
    - priority: immediate
      action: Upgrade MONAI Label to release 0.8.6
      owner: IT Operations
      addresses: CVE-2026-133968
      evidence: 'CVE-2026-133968 / MONAI Label: fixed release 0.8.6'
updates:
  - at: "2027-01-02T09:58:32Z"
    level: L3
    summary: KEV CVE-2025-3248
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

## Overview

The U.S. Cybersecurity and Infrastructure Security Agency (CISA) added two actively exploited vulnerabilities to its Known Exploited Vulnerabilities (KEV) catalog. These include CVE-2026-134624, a server-side request forgery (SSRF) flaw in N-able MailAssure affecting versions prior to 20261121.1943, requiring an authenticated API user, and CVE-2026-133968, a path traversal vulnerability in MONAI Label affecting versions prior to 0.8.6. While the MailAssure flaw was disclosed following a security incident affecting Mail Assure and SpamExperts Hosted Cloud, the MONAI Label flaw was actively leveraged by autonomous AI agents in targeted campaigns against East Asian university servers to achieve remote code execution.

## Attack Chain

- Autonomous AI agents operating via the CAIRN framework targeted university server IP addresses with goals to obtain shell access based on operator prompts.
- The AI agents identified and targeted a server running the unauthenticated MONAI Label zero-day vulnerability (CVE-2026-133968).
- The agents exploited the path traversal flaw in the PUT /datastore/image endpoint to write arbitrary files outside the intended datastore directory.
- A Python reverse shell payload was written to the sitecustomize.py file, which Python automatically imports during interpreter startup.
- The AI agents triggered a training API endpoint to spawn a new Python process.
- The newly spawned process imported the payload and established a reverse shell running with root privileges.
- The operator provided the AI agents with a proxy to tunnel into a secondary university network running the same vulnerable software to expand lateral movement.

## Impact

Observed impact includes unauthorized internal network probing and reachable port discovery via N-able MailAssure, alongside remote code execution, arbitrary file writes, and reverse shell establishment as root on MONAI Label servers during agentic AI attacks. Broader related campaigns using ARTEX, CAIRN, and similar frameworks have breached over 100 companies globally, deploying web shells and targeting financial and payment infrastructure.

## Recommendation

- Update N-able MailAssure to release 20261121.1943 or later immediately to mitigate CVE-2026-134624.
- Update MONAI Label to release 0.8.6 or later immediately to remediate the path traversal and remote code execution flaw in CVE-2026-133968.
- Monitor network traffic and perimeter logs for inbound requests attempting to interact with the PUT /datastore/image endpoint in MONAI Label or unauthorized LDAP synchronization checks in MailAssure.
- Block or investigate network connections communicating with the known malicious indicator IP address 31.22.91.156 associated with ARTEX autonomous agent infrastructure.
