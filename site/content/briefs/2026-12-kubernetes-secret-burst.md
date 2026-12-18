---
brief_id: brief-2026-12-18-kubernetes-secret-burst
event_id: brief-2026-12-18-kubernetes-secret-burst
revision: 1
activity_at: "2026-12-18T21:18:26Z"
title: 'Kubernetes: Credential access via rapid secret retrieval'
slug: 2026-12-kubernetes-secret-burst
description: Detection logic for identifying potential credential harvesting or in-cluster reconnaissance through a high volume of GET requests against Kubernetes Secret objects.
date: "2026-12-18T21:18:26Z"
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
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Detection logic verified against Elastic detection rule source material.
tags:
  - kubernetes
  - credential-access
  - cloud
  - audit-logging
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1552
    technique_name: Unsecured Credentials
    subtechnique_id: T1552.007
    subtechnique_name: Container API
    evidence: This rule detects an unusual volume of Kubernetes API get requests against multiple distinct Secret objects... can indicate credential access or in-cluster reconnaissance.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/kubernetes/credential_access_kubernetes_multiple_secret_retrieval_burst.toml
  - https://attack.mitre.org/techniques/T1552/007/
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Enable and verify Kubernetes audit logging to capture 'get' events for 'secrets' resources.
      owner: SOC
      due: 48h
      evidence: Rule requires access to logs-kubernetes.audit_logs-* events.
  hunt_leads:
    - lead: Identify service accounts or users with unusual patterns of access to secrets across multiple namespaces.
      technique_id: T1552.007
      data_needed:
        - Kubernetes audit logs
        - user.name
        - source.ip
        - kubernetes.audit.objectRef.name
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The detection logic flags users accessing 3 or more unique secrets.
  mitigation_plan:
    - priority: medium_term
      action: Implement RBAC controls to restrict 'get' permissions on Secret resources to only essential service accounts and users.
      owner: Cloud Security
      addresses: T1552.007
      evidence: Limited access to secrets prevents reconnaissance and unauthorized retrieval.
---

## Overview

This brief details detection logic for identifying anomalous Kubernetes API activity indicative of credential harvesting or reconnaissance. The behavior involves a single client (identified by username, source IP, and user agent) performing 'get' operations against three or more unique Kubernetes Secret objects within a short time window. The detection includes both successful and failed (denied/unauthorized) requests, as failures may signal RBAC probing or automated secret discovery efforts.

## Impact

Potential impact includes the unauthorized exposure of sensitive data stored within Kubernetes, such as service account tokens, TLS certificates, registry credentials, and application-specific configuration secrets. Adversaries may leverage these to elevate privileges, persist within the cluster, or move laterally into integrated cloud or service environments.

## Recommendation

- Deploy the provided detection logic within your security monitoring infrastructure (e.g., SIEM or EDR).
- Establish a baseline for normal service account behavior in your environment, particularly for CI/CD tools and controllers, to tune the rule and reduce false positives.
- Investigate flagged activity by pivoting on the associated source IP and username to identify broader malicious patterns, such as unauthorized 'exec' commands or pod creation attempts.
- Audit RBAC configurations and namespace permissions for high-value secrets to ensure principle of least privilege.
