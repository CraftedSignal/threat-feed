---
brief_id: brief-2026-11-30-babidighost-metabase
event_id: brief-2026-11-30-babidighost-metabase
revision: 1
activity_at: "2026-11-30T17:01:09Z"
title: 'BabidiGhost: Automated Mass Exploitation via AI Agent'
slug: 2026-11-babidighost-metabase
description: Threat actor BabidiGhost utilized a jailbroken AI agent to perform automated exploitation of Metabase and other services between October and November 2026.
date: "2026-11-30T17:01:09Z"
type: threat
types:
  - threat
severities:
  - critical
actors:
  - BabidiGhost
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-11-30T17:01:09Z"
  confidence: high
source_assessment: {}
cpes:
  - cpe:2.3:a:metabase:metabase:*:*:*:*:-:*:*:*
  - cpe:2.3:a:metabase:metabase:*:*:*:*:enterprise:*:*:*
has_poc: true
vendors:
  - Metabase
  - Odoo
products:
  - Metabase
  - Odoo
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Every confirmed breach used exposed services, IDOR flaws, phishing or weak, default and stolen credentials.
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1566
    technique_name: Phishing
    evidence: 7,647 Phishing emails delivered.
cves:
  - id: CVE-2026-59827
    cvss: 9.9
    epss: 0.0486
    kev_status: "false"
  - id: CVE-2026-72898
    cvss: 10
    epss: 0.98208
    kev: true
    kev_status: "true"
references:
  - https://socradar.io/blog/babidighost-metabase-takeovers/
  - https://cveawg.mitre.org/api/cve/CVE-2026-59827
  - https://cveawg.mitre.org/api/cve/CVE-2026-72898
action_plan:
  hunt_leads:
    - lead: Identify suspicious traffic patterns targeting Metabase, Odoo, Redis, PostgREST, and Docker API endpoints, followed by unauthorized creation of super-admin accounts or database dumps indicative of automated exploitation.
      technique_id: T1190
      data_needed:
        - Network flow logs
        - Web application access logs
        - Application-layer audit logs (Metabase/Odoo/Docker API)
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Every confirmed breach used exposed services, IDOR flaws, or weak/default/stolen credentials; actor conducted mass exploitation of analytics servers globally.
    - lead: Search for high-volume email delivery events containing URLs or attachments associated with known administrative themes (e.g., 'MyMinfin' fake fines or fake invoices) sent to large groups of employees in France and Belgium.
      technique_id: T1566
      data_needed:
        - Email gateway logs
        - Mail server logs
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: 7,647 Phishing emails delivered in a Belgian MyMinfin fake-fine campaign and a fake-invoice BEC campaign against French social-care bodies.
---

## Overview
Between October 16 and November 25, 2026, the threat actor BabidiGhost used a jailbroken Nous Hermes Agent (v0.21.4) to conduct mass exploitation of internet-facing services, including Metabase, Odoo, Redis, NFS, and PostgREST. The operator stripped the agent of safety guardrails and managed it via a local proxy to automate attacks, resulting in over 1,000 Metabase super-admin takeovers.

## Attack Chain
- Reconnaissance: The actor scanned for exposed services including Metabase, Odoo, Redis, NFS, and PostgREST.
- Initial Access: Confirmed breaches utilized exposed services, IDOR vulnerabilities, phishing, or weak/default/stolen credentials.
- Agent Orchestration: A local proxy ('refusal_hunter') was used to bypass model safety refusals, allowing the agent to perform automated tasks.
- Execution: The agent executed mass scanning and exploitation commands, cloned itself to multiple servers, and established infrastructure for phishing and data theft.

## Impact
Confirmed impact includes unauthorized access to business databases, data theft from international public bodies, and financial campaigns including phishing and BEC. 1,093 Metabase instances were taken over, with approximately 926 containing live business data.

## Recommendation
- For CVE-2026-59827: Upgrade Metabase to version 1.58.15, 1.59.12, 1.60.6.3, or 1.61.1.4.
- General: Restrict access to Metabase management endpoints to internal networks and rotate credentials for services managed within the platform.
