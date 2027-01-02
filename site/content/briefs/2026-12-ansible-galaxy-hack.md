---
brief_id: brief-2026-12-29-ansible-galaxy-hack
event_id: brief-2026-12-29-ansible-galaxy-hack
revision: 3
activity_at: "2027-01-02T16:10:25Z"
revision_history:
  - revision: 2
    at: "2027-01-02T16:10:25Z"
    checksum: sha256:cb480f3da94e777d976225d6bc75d9998510ec7e21b95df293155ba9a4482d7a
    summary: added coverage for Red Hat Ansible Automation Platform 2.4 for RHEL 8 +10 products
    changed_fields:
      - action_plan
      - affected_products
      - cves
      - lastmod
      - priority_signals
      - references
      - tags
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-146619
  - revision: 3
    at: "2027-01-02T18:44:04Z"
    checksum: sha256:85e22f866fd283f2a12b5573226d9e5183a76c41d9b6076540f95f058642a87e
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Red Hat Ansible Galaxy: Zero-Day exploitation and credential exposure'
slug: 2026-12-ansible-galaxy-hack
description: Red Hat is investigating a security incident involving a zero-day vulnerability in Ansible Galaxy that allowed arbitrary code execution and the exposure of administrative and third-party credentials in public logs.
date: "2026-12-29T14:04:17Z"
lastmod: "2027-01-02T16:10:18Z"
type: threat
types:
  - threat
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: All facts confirmed against SecurityWeek report.
tags:
  - supply-chain
  - vulnerability
  - credential-exposure
  - remote-code-execution
  - ansible
vendors:
  - Red Hat
products:
  - Ansible Galaxy
  - Galaxy NG
  - Private Automation Hub
  - Red Hat Ansible Automation Platform 2
  - Red Hat Ansible Automation Platform 2.4
  - Red Hat Ansible Automation Platform 2.4 for RHEL 8
  - Red Hat Ansible Automation Platform 2.4 for RHEL 9
  - Red Hat Ansible Automation Platform 2.5
  - Red Hat Ansible Automation Platform 2.5 for RHEL 8
  - Red Hat Ansible Automation Platform 2.5 for RHEL 9
  - Red Hat Ansible Automation Platform 2.6
  - Red Hat Ansible Automation Platform 2.6 for RHEL 9
  - Red Hat Ansible Automation Platform 2.7
  - Red Hat Ansible Automation Platform 2.7 for RHEL 9
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: The intrusion, involving exploitation of a zero-day vulnerability, was discovered by security firm Lava, which traced it to a December 7 attack on Galaxy’s production systems.
    confidence_band: high
cves:
  - id: CVE-2026-146619
    epss: 0.01514
    kev_status: "false"
references:
  - https://www.securityweek.com/red-hat-investigating-ansible-galaxy-hack/
  - https://nvd.nist.gov/vuln/detail/CVE-2026-146619
  - https://cveawg.mitre.org/api/cve/CVE-2026-146619
  - https://access.redhat.com/kb/7152108
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - Infrastructure Engineering
  immediate_actions:
    - action: Force rotation of all API keys, GitHub tokens, and infrastructure credentials used in automation workflows that interact with Ansible Galaxy.
      owner: SOC
      due: 24h
      evidence: Lava found 31 Galaxy API tokens and 62 GitHub user tokens in the logs.
    - action: Disable run_ansible_doc and run_ansible_lint on all Automation Hub nodes to prevent execution of collection code during import processing.
      evidence: 'Disable the documentation and lint processing of uploaded and synchronized collections in galaxy-importer by setting both of the following on all Automation Hub nodes: run_ansible_doc = False and run_ansible_lint = False.'
  hunt_leads:
    - lead: Audit logs for unauthorized access or suspicious collection upload activity on internal Private Automation Hub or Galaxy NG instances.
      data_needed:
        - Application access logs
        - Collection upload activity logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Lava notes that registries that organizations host themselves are also likely at risk because Red Hat’s Private Automation Hub and Galaxy NG rely on the same import component.
  mitigation_plan:
    - priority: immediate
      action: Restrict automated collection imports and enforce manual validation of Ansible content until patches for the import component are confirmed and applied.
      owner: Infrastructure Engineering
      addresses: Supply chain integrity of automated workflows
      evidence: The attacker had obtained Galaxy administrator credentials which could be used to push a malicious update to any collection.
    - priority: immediate
      action: Restrict collection upload and import privileges to trusted users and rotate import worker credentials.
      addresses: CVE-2026-146619
      evidence: Restrict collection upload and import privileges to trusted users, and rotate any credentials available to the import worker if untrusted collections may have been processed.
updates:
  - at: "2027-01-02T16:10:18Z"
    level: L2
    summary: added coverage for Red Hat Ansible Automation Platform 2.4 for RHEL 8 +10 products
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-146619
---

## Overview
Red Hat is currently investigating a security breach affecting the Ansible Galaxy automation registry. Security firm Lava discovered that an attacker exploited a zero-day vulnerability in the platform's collection import process, specifically during the phase where documentation is gathered from uploaded packages. The incident was traced back to activity on December 7, 2026. The vulnerability resulted in the exposure of 31 Galaxy API tokens, 62 GitHub user tokens, database passwords, and AWS keys in public logs. The attacker successfully obtained administrative credentials for the registry, posing a risk of malicious collection distribution.

## Impact
Successful exploitation resulted in the exposure of highly sensitive credentials, including administrative access tokens for the platform and third-party service credentials (GitHub, AWS). While the extent of malicious collection tampering remains unconfirmed, both Red Hat and third-party researchers have initiated investigations into the integrity of collections uploaded since December 7. The vulnerability also impacts self-hosted environments using Red Hat Private Automation Hub and Galaxy NG, as they share the same vulnerable import component.

## Recommendation
- Audit all Ansible collections downloaded from Galaxy or other impacted registries since December 7, 2026.
- Revoke and rotate all credentials, including GitHub tokens, API keys, and AWS keys, that may have been stored or associated with users of the impacted registry.
- Organizations hosting Private Automation Hub or Galaxy NG instances should review their platform logs for unauthorized activity and ensure they have applied security guidance provided by Red Hat.
- Monitor official Red Hat security advisories for patches related to the affected import component.
