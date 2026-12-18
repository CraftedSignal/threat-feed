---
brief_id: brief-2026-12-18-kubernetes-sensitive-role
event_id: brief-2026-12-18-kubernetes-sensitive-role
revision: 1
activity_at: "2026-12-18T21:18:56Z"
title: 'Kubernetes: Creation or Modification of Sensitive Roles'
slug: 2026-12-kubernetes-sensitive-role
description: Unauthorized creation or modification of Kubernetes Roles or ClusterRoles granting excessive permissions may enable privilege escalation and persistence.
date: "2026-12-18T21:18:56Z"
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
tags:
  - Kubernetes
  - Persistence
  - Privilege Escalation
  - RBAC
vendors:
  - Kubernetes
products:
  - Kubernetes
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1098
    technique_name: Account Manipulation
    subtechnique_id: T1098.006
    subtechnique_name: Additional Container Cluster Roles
    evidence: Attackers commonly add a new ClusterRole with * verbs/resources and then use it to bind themselves or a service account to cluster-admin–equivalent access.
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1098
    technique_name: Account Manipulation
    subtechnique_id: T1098.006
    subtechnique_name: Additional Container Cluster Roles
    evidence: Detects the creation or modification of Kubernetes Roles or ClusterRoles that grant high-risk permissions... which may enable privilege escalation.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/kubernetes/persistence_sensitive_role_creation_or_modification.toml
  - https://heilancoos.github.io/research/2025/12/16/kubernetes.html#overly-permissive-role-based-access-control
action_plan:
  priority: elevated
  owners:
    - SOC
    - Cloud Security
  hunt_leads:
    - lead: Identify unauthorized creation or modification of high-risk RBAC roles.
      technique_id: T1098.006
      data_needed:
        - Kubernetes API audit logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: This rule detects allowed create, update, or patch actions on Roles and ClusterRoles that introduce high-risk RBAC permissions.
---

## Overview

This brief covers detection logic for identifying the creation or modification of Kubernetes Roles and ClusterRoles that introduce high-risk permissions. Attackers may exploit these objects to grant wildcard access or use escalation verbs (bind, escalate, impersonate), facilitating privilege escalation and persistence within the cluster.

## Impact

Modification of roles can silently expand privileges, enabling unauthorized access, lateral movement, and persistence. Attackers often add new roles with broad `*` verbs or resources and subsequently bind themselves or compromised service accounts to achieve cluster-admin equivalent access.

## Recommendation

- Audit and inventory existing Role and ClusterRole definitions to ensure they align with the principle of least privilege.
- Enforce RBAC guardrails using admission controllers like OPA Gatekeeper or Kyverno to block wildcard or escalation verbs except for explicitly approved groups.
- Restrict the ability to create or update RBAC objects to a limited set of administrative identities.
- Require all RBAC changes to follow an established GitOps pipeline with mandatory peer review and signed commits.
- Monitor Kubernetes audit logs for `create`, `update`, or `patch` operations on Roles and ClusterRoles that introduce sensitive verbs or access to privileged resources (e.g., secrets, pods/exec, or RBAC objects).
