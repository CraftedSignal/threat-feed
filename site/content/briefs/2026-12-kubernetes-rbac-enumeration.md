---
brief_id: brief-2026-12-18-kubernetes-rbac-enumeration
event_id: brief-2026-12-18-kubernetes-rbac-enumeration
revision: 1
activity_at: "2026-12-18T21:18:42Z"
title: 'Kubernetes: Potential RBAC permission enumeration detection'
slug: 2026-12-kubernetes-rbac-enumeration
description: This rule identifies automated permission enumeration in Kubernetes clusters by detecting bursts of API activity from a single identity and source IP that yield a mix of successful and denied outcomes.
date: "2026-12-18T21:18:42Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Detection rule logic verified against provided ES|QL code.
tags:
  - kubernetes
  - discovery
  - rbac
vendors:
  - Kubernetes
products:
  - Kubernetes API
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1613
    technique_name: Container and Resource Discovery
    evidence: This rule detects potential endpoint enumeration attempts by a single user and source IP address.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/kubernetes/discovery_endpoint_permission_enumeration_by_user_and_srcip.toml
  - https://heilancoos.github.io/research/2025/12/16/kubernetes.html#unauthenticated-api-access
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - SOC
  immediate_actions:
    - action: Deploy the 'Kubernetes Potential Endpoint Permission Enumeration Attempt Detected' rule to the SIEM.
      owner: Detection Engineering
      due: 48h
      evidence: Detection rules/integrations/kubernetes/discovery_endpoint_permission_enumeration_by_user_and_srcip.toml
  hunt_leads:
    - lead: Hunt for non-administrative identities or service accounts exhibiting rapid, diverse API access patterns (get/list/watch) that result in mixed authorization responses.
      technique_id: T1613
      data_needed:
        - kubernetes.audit_logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Detects a single Kubernetes identity from one IP issuing a burst of API calls across many resources and URLs with a mix of allowed and denied outcomes.
  mitigation_plan:
    - priority: medium_term
      action: Review and tighten RBAC ClusterRoleBindings to ensure least-privilege access.
      owner: IT Operations
      addresses: RBAC over-privilege
      evidence: Harden by enforcing least-privilege RBAC for humans and service accounts.
---

## Overview

The Elastic detection rule identifies potential automated RBAC permission enumeration attempts within a Kubernetes environment. Attackers use this reconnaissance pattern to map available resources, secrets, and high-value objects prior to escalation or lateral movement. The behavior is characterized by a burst of API calls across various resources and endpoints from a single identity and source IP, resulting in a combination of allowed and forbidden authorization decisions.

## Impact

Successful enumeration allows an attacker to identify accessible high-value objects, including secrets, pods, nodes, and RBAC configurations, providing a blueprint for subsequent privilege escalation or lateral movement within the cluster.

## Recommendation

- Deploy the provided ES|QL detection rule to monitor Kubernetes audit logs for patterns of mixed success and failure authorization decisions from a single source.
- Investigate alerts by reconstructing the API-call sequence for the implicated identity and source IP to determine what resources were successfully accessed.
- Harden RBAC configurations by enforcing the principle of least privilege for human users and service accounts, and segment API access using network controls such as private endpoints or VPN allowlists.
- Implement short-lived tokens with regular rotation and configure alerting for patterns of concentrated, multi-resource API probing.
