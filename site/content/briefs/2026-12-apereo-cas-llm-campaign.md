---
brief_id: brief-2026-12-07-apereo-cas-llm-campaign
event_id: brief-2026-12-07-apereo-cas-llm-campaign
revision: 1
activity_at: "2026-12-07T16:56:39Z"
title: LLM-Assisted Campaign Targeting Apereo CAS
slug: 2026-12-apereo-cas-llm-campaign
description: Between October 4 and October 9, 2026, an unknown threat actor utilized human-guided LLM-assisted workflows to conduct three successive compromises of Apereo CAS installations.
date: "2026-12-07T16:56:39Z"
type: threat
types:
  - threat
severities:
  - high
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/
  observed_at: "2026-12-07T16:56:39Z"
  confidence: medium
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
has_poc: true
vendors:
  - Apereo
products:
  - Apereo Central Authentication Service (CAS)
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: The likely initial vector was an unauthenticated Spring Expression Language (SpEL) injection vulnerability in Apereo CAS
references:
  - https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/
iocs:
  - type: ip
    value: 84.75.40.95
  - type: hash_sha256
    value: a69d65015a03d12c92875baf311ff000f7937089aeda55165d17fc1208dacc6b
ioc_counts:
  hash_sha256: 1
  ip: 1
rules:
  - title: Apereo CAS SpEL Injection Reverse Shell
    description: Detects command-line activity associated with reverse shells spawned from Java processes, which may indicate exploitation of the Apereo CAS SpEL injection vulnerability.
    platform: sigma
    severity: high
    data_sources:
      - process_creation
      - linux
rules_count: 1
---

## Overview
Between October 4 and October 9, 2026, CrowdStrike Counter Adversary Operations observed an unknown threat actor operating with human-guided LLM-assisted workflows to compromise Apereo Central Authentication Service (CAS) installations at a U.S. logistics company, a multinational insurance company, and a U.S. insurance company. The activity was characterized by the threat actor's ability to adapt to target environments and tool for specific objectives at machine speed, rendering signature-based detection ineffective.

## Attack Chain
The threat actor utilized an unauthenticated Spring Expression Language (SpEL) injection vulnerability in Apereo CAS as the likely initial entry point. Once access was established, the operator utilized host-resident tools to perform reconnaissance, credential harvesting, and lateral movement. Specific post-exploitation activities included dumping LDAP directories, exfiltrating MFA TOTP seeds, Kerberos keytabs, SAML signing keys, OAuth/JWT materials, and attempting container escape maneuvers. The operator demonstrated iterative learning, with each successive intrusion exhibiting increased technical refinement.

## Impact
Successful exploitation allows for unauthorized access to SSO infrastructure, credential theft, MFA bypass, and potential lateral movement across federated systems. The compromise poses a significant risk to downstream enterprise applications.

## Recommendation
Remediation status is unknown as the source states the vulnerability does not have an assigned CVE. CrowdStrike recommends that users verify the security posture of their Apereo CAS deployments against known SpEL injection vulnerabilities. Defenders should monitor authentication infrastructure for unusual command-line activity and the deployment of reverse-engineering tools by web service accounts.
