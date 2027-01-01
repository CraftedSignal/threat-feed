---
brief_id: brief-2026-07-rejetto-hfs-session-key
event_id: brief-2026-07-rejetto-hfs-session-key
revision: 4
activity_at: "2026-12-01T09:20:51Z"
revision_history:
  - revision: 2
    at: "2026-12-01T09:20:51Z"
    checksum: sha256:ebb5e49245a88db51fcc281904c46fce038370216c55c915de44dbe98942ff23
    summary: exploited:true; KEV CVE-2026-61500
    changed_fields:
      - action_plan
      - affected_products
      - content
      - cpes
      - cves
      - exploitation_evidence
      - lastmod
      - priority_score
      - priority_signals
      - qa_status
      - references
      - source_assessment
      - summary
      - title
      - ttps
      - updates
    source_urls:
      - https://www.cve.org/CVERecord?id=CVE-2026-61500
  - revision: 3
    at: "2026-12-27T00:02:03Z"
    checksum: sha256:6db6a2c3472e37baf9df64fbfa3c376efefe113f30b75823ca0ca7df76ba67ef
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 4
    at: "2027-01-01T15:19:52Z"
    checksum: sha256:94a292bdd921a89c457d50076ca66990580608b965b3468712cb74361b9adf5e
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Rejetto HTTP File Server (HFS) session-cookie key recovery remote code execution (CVE-2026-61500)
slug: 2026-07-rejetto-hfs-session-key
description: Rejetto HFS versions 3.0.0 through 3.2.0 are vulnerable to session-cookie forgery via a weak pseudo-random number generator, allowing unauthenticated remote attackers to gain administrative access and execute arbitrary code.
date: "2026-07-13T18:17:56Z"
lastmod: "2026-12-01T09:20:07Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-12-01T09:20:04Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: almost certain
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:rejetto:hfs:3.0.0:*:*:*:*:*:*:*
  - cpe:2.3:a:rejetto:hfs:3.2.0:*:*:*:*:*:*:*
tags:
  - web-vulnerability
  - rce
  - session-hijacking
vendors:
  - Rejetto
products:
  - HFS (versions 3.0.0 through 3.2.0)
  - HTTP File Server
  - HTTP File Server (HFS)
product_versions:
  - product: HTTP File Server
    range: < 3.2.1
  - product: HTTP File Server (HFS)
    range: 3.0.0 through 3.2.0
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Rejetto HFS ... derives its session-cookie signing key from ... and discloses outputs of the same generator to unauthenticated clients during login. A remote attacker can collect a small number of login responses, reconstruct the generator's state, recover the signing key, and forge a valid administrator session cookie, leading to full administrative access and remote code execution via the server_code configuration feature.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1552
    technique_name: Unsecured Credentials
    subtechnique_id: T1552.002
    subtechnique_name: Credentials in Registry
    evidence: A remote attacker can ... reconstruct the generator's state, recover the signing key, and forge a valid administrator session cookie
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1550
    technique_name: Use Alternate Authentication Material
    subtechnique_id: T1550.004
    subtechnique_name: Web Session Cookie
    evidence: recover the signing key, and forge a valid administrator session cookie, leading to full administrative access
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: leading to full administrative access and remote code execution via the server_code configuration feature.
    confidence_band: high
cves:
  - id: CVE-2026-61500
    cvss: 9.8
    epss: 0.66288
    kev: true
    kev_status: "true"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-61500
  - https://www.securityweek.com/exploitation-hits-rejetto-hfs-vulnerability-discovered-by-ai/
  - https://www.cve.org/CVERecord?id=CVE-2026-61500
  - https://github.com/rejetto/hfs/releases/tag/v3.2.1
  - https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk
action_plan:
  priority: immediate_escalation
  hunt_leads:
    - lead: Identify unusual patterns of multiple, sequential login requests from single IP addresses preceding administrative session activity to detect PRNG-based cookie key recovery.
      technique_id: T1190
      data_needed:
        - Web server access logs
        - HTTP request/response telemetry
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: An unauthenticated remote attacker can collect a small number of login responses, reconstruct the generator's state, recover the signing key, and forge a valid administrator session cookie.
    - lead: Monitor for anomalous administrative configuration changes within the HFS 'server_code' feature following authentication via forged session cookies.
      technique_id: T1059
      data_needed:
        - Application configuration change logs
        - Process execution logs
        - Web server administrative audit logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: A remote attacker can... forge a valid administrator session cookie, leading to full administrative access and remote code execution via the server_code configuration feature.
  mitigation_plan:
    - priority: immediate
      action: Upgrade to Rejetto HFS 3.2.1 or later.
      addresses: CVE-2026-61500
      evidence: https://github.com/rejetto/hfs/releases/tag/v3.2.1
  gaps:
    - No specific Sigma rule defined; detection relies on monitoring for unauthorized administrative session creation or anomalous usage of server_code configuration feature.
updates:
  - at: "2026-10-05T11:42:57Z"
    level: L1
    summary: new product
    sources:
      - securityweek
    source_urls:
      - https://www.securityweek.com/exploitation-hits-rejetto-hfs-vulnerability-discovered-by-ai/
  - at: "2026-12-01T09:20:07Z"
    level: L3
    summary: exploited:true; KEV CVE-2026-61500
    sources:
      - cisa-kev
    source_urls:
      - https://www.cve.org/CVERecord?id=CVE-2026-61500
---

## Overview
Rejetto HFS 3.0.0 through 3.2.0 utilizes the non-cryptographic Math.random() function to generate session-cookie signing keys. An unauthenticated remote attacker can collect login responses to reconstruct the generator state, recover the signing key, and forge valid administrator session cookies. This enables full administrative access and potential remote code execution through the server_code configuration feature.

## Attack Chain
1. Attacker sends multiple login requests to the HFS server.
2. Attacker collects the responses containing leaked generator outputs.
3. Attacker reconstructs the state of the Math.random() generator from these outputs.
4. Attacker recovers the session-cookie signing key using the predicted generator state.
5. Attacker forges an administrative session cookie.
6. Attacker leverages the forged cookie to gain administrative privileges.
7. Attacker uses the server_code configuration feature to execute arbitrary code on the server.

## Impact
Successful exploitation allows unauthenticated remote attackers to obtain full administrative control over the HFS instance and achieve remote code execution on the underlying host.

## Recommendation
Upgrade to Rejetto HFS version 3.2.1 or later immediately, as this version contains the fix for CVE-2026-61500. Organizations must prioritize this update in accordance with CISA BOD 26-04 requirements.
