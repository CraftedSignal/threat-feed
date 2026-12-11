---
brief_id: brief-2026-11-30-openshift-vulnerabilities
event_id: brief-2026-11-30-openshift-vulnerabilities
revision: 2
activity_at: "2026-12-01T09:49:17Z"
revision_history:
  - revision: 2
    at: "2026-12-01T09:49:17Z"
    checksum: sha256:4d3800b58876224c2e1c4acaf80025f9a646131dd83b95344776083af35530cc
    summary: severity → critical; added CVE-2026-140094
    changed_fields:
      - action_plan
      - affected_products
      - content
      - cves
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - severity
      - summary
      - tags
      - title
      - ttps
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-140094
title: 'Red Hat OpenShift: Incomplete authorization in openshift-apiserver (CVE-2026-140094)'
slug: 2026-11-openshift-vulnerabilities
description: A privilege escalation vulnerability in the openshift-apiserver component allows authenticated users to impersonate administrative groups during TemplateInstance instantiation, potentially granting cluster-admin privileges.
date: "2026-11-30T18:35:21Z"
lastmod: "2026-12-01T09:47:02Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
qa_status:
  verdict: pass
tags:
  - critical
  - privilege-escalation
  - cloud
  - openshift
vendors:
  - Red Hat
products:
  - OpenShift Enterprise
  - Red Hat OpenShift Container Platform 4
  - Red Hat OpenShift Container Platform 5
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: This flaw allows an attacker to achieve privilege escalation, potentially gaining full administrative control over the cluster.
    confidence_band: high
cves:
  - id: CVE-2026-140094
    cvss: 9.9
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4851
  - https://nvd.nist.gov/vuln/detail/CVE-2026-140094
  - https://cveawg.mitre.org/api/cve/CVE-2026-140094
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Detection Engineering
  immediate_actions:
    - action: Inventory all OpenShift Enterprise instances in the environment.
      owner: IT Operations
      due: 48h
      evidence: Source advisory notifies of multiple vulnerabilities requiring remediation.
  enrichment_needed:
    - item: CVE identifiers and fixed versions
      owner: CTI
      reason: The source identifies the vulnerability presence but does not provide specific CVE IDs or affected version bounds necessary for scoping remediation.
      evidence: Source advisory (WID-SEC-2026-4851)
  hunt_leads:
    - lead: Identify TemplateInstance requests containing unexpected or administrative group memberships in audit logs.
      technique_id: T1068
      data_needed:
        - Kubernetes Audit Logs
        - OpenShift API Server Audit Logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: An authenticated attacker with standard template creation permissions... can exploit this flaw by submitting a TemplateInstance request containing forged administrative groups (e.g., system:cluster-admins).
  mitigation_plan:
    - priority: short_term
      action: Apply official patches as soon as they are made available by Red Hat.
      owner: IT Operations
      addresses: Vulnerabilities in OpenShift Enterprise
      evidence: Standard security patching recommendation for vendor advisories.
updates:
  - at: "2026-12-01T09:47:02Z"
    level: L3
    summary: severity → critical; added CVE-2026-140094
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-140094
---

## Overview
A flaw exists in the openshift-apiserver component of Red Hat OpenShift Container Platform 4 and 5 that enables privilege escalation. The vulnerability arises from incomplete authorization checks within the TemplateInstance instantiation mechanism. Authenticated users with standard permissions, such as the self-provisioner role, can submit a specially crafted TemplateInstance request that includes forged group memberships, such as system:cluster-admins. The openshift-controller-manager trusts these unvalidated group claims, executing actions with elevated rights. This flaw can be leveraged to gain full administrative control over the cluster.

## Impact
Successful exploitation allows an authenticated attacker to gain elevated privileges, potentially achieving full administrative control over the target OpenShift cluster. The vulnerability is rated with a CVSS v3.1 base score of 9.9.

## Recommendation
- Audit existing cluster role bindings and template instantiation permissions to minimize the exposure of the self-provisioner role.
- Monitor logs for unusual TemplateInstance requests, specifically those attempting to specify administrative group memberships.
- Consult the official Red Hat Security Advisory (RHSA) portal for specific package update instructions as they become available for OpenShift Container Platform 4 and 5, as a confirmed fixed release version is currently not explicitly provided in the initial advisory evidence.
