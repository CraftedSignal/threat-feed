---
brief_id: brief-2026-12-31-cordyscrm-authorization-bypass
event_id: brief-2026-12-31-cordyscrm-authorization-bypass
revision: 1
activity_at: "2026-12-31T18:13:33Z"
title: 'CordysCRM: Multiple missing authorization vulnerabilities in ModuleFieldController (CVE-2026-141983, CVE-2026-108692)'
slug: 2026-12-cordyscrm-authorization-bypass
description: CordysCRM versions up to 1.9.7 contain multiple missing authorization vulnerabilities in ModuleFieldController endpoints, resulting in an incomplete fix for CVE-2026-108692.
date: "2026-12-31T18:13:33Z"
type: advisory
types:
  - advisory
severities:
  - low
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "3"
  rating: B3
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Content verified against oss-security archive and CVE program data.
cpes:
  - cpe:2.3:a:1panel-dev:cordyscrm:*:*:*:*:*:*:*:*
vendors:
  - 1Panel-dev
products:
  - CordysCRM
product_versions:
  - product: CordysCRM
    range: <= 1.9.7
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: Performing a manipulation of the argument dataSourceType/sourceIds results in authorization bypass.
    confidence_band: med
cves:
  - id: CVE-2026-108692
    cvss: 6.5
    epss: 0.00238
    kev_status: "false"
  - id: CVE-2026-141983
    cvss: 4.3
    epss: 0.00483
    kev_status: "false"
references:
  - https://seclists.org/oss-sec/2026/q4/1402
  - https://cveawg.mitre.org/api/cve/CVE-2026-108692
  - https://cveawg.mitre.org/api/cve/CVE-2026-141983
action_plan:
  priority: elevated
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Inventory all CordysCRM instances and assess exposure of ModuleFieldController endpoints.
      owner: IT Operations
      due: 48h
      evidence: Endpoints identified in advisory require permission check enforcement.
  hunt_leads:
    - lead: Monitor web server logs for unauthorized POST requests to /field/source/* or /field/resolve/* endpoints.
      technique_id: T1068
      data_needed:
        - HTTP Request Logs
        - API Access Logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: The advisory details multiple insecure endpoints in the ModuleFieldController.
  mitigation_plan:
    - priority: immediate
      action: Upgrade to 1.9.2 or later to address CVE-2026-108692.
      owner: IT Operations
      addresses: CVE-2026-108692
      evidence: CVE Program release-bound remediation data.
---

## Overview
CordysCRM versions through 1.9.7 contain multiple missing authorization vulnerabilities within the ModuleFieldController component. These issues, tracked as CVE-2026-141983, represent an incomplete remediation for CVE-2026-108692. 

CVE-2026-108692 refers to eight endpoints that lacked permission checks, allowing authenticated users to access leads, contacts, quotations, contracts, and financial records. CVE-2026-141983 identifies three additional areas where permission and data-scope checks are missing, including source product/price resolution and repeat record checks, despite the previous commit intended to secure the controller.

## Impact
Authenticated users lacking module-specific permissions can bypass authorization to access sensitive organization-wide data, including business entity records and price configurations, or perform unauthorized repeat-record checks across 14 business tables.

## Recommendation
- Audit and restrict access to the affected ModuleFieldController API endpoints.
- Enforce `PermissionUtils.hasPermission` and `DataScopeService` checks for all `ModuleFieldController` source and resolution methods.
- Update CordysCRM to version 1.9.2 or later to address the initial subset of vulnerabilities identified in CVE-2026-108692.
