---
brief_id: brief-2026-12-23-k8s-control-plane-identity-activity
event_id: brief-2026-12-23-k8s-control-plane-identity-activity
revision: 1
activity_at: "2026-12-23T19:22:17Z"
title: Kubernetes Control Plane Identity Activity from New Source IP
slug: 2026-12-k8s-control-plane-identity-activity
description: This detection identifies potential credential replay attacks by flagging Kubernetes API requests from control plane identities that originate from source IP addresses not previously observed in the cluster over the last 7 days.
date: "2026-12-23T19:22:17Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Detection rule definition based on verified Elastic source.
tags:
  - kubernetes
  - threat-detection
  - lateral-movement
  - credential-access
vendors:
  - Kubernetes
products:
  - Kubernetes
mitre_ttps:
  - tactic_id: TA0008
    tactic_name: Lateral Movement
    technique_id: T1550
    technique_name: Use Alternate Authentication Material
    subtechnique_id: T1550.001
    subtechnique_name: Application Access Token
    evidence: A source IP that is new for the whole control plane, not just for one identity, may indicate credential replay from a pod or an external host, even when the attacker copies the component's user agent.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/kubernetes/lateral_movement_kubernetes_control_plane_identity_new_source_ip.toml
  - https://research.jfrog.com/post/garbage-in-tokens-out/
  - https://kubernetes.io/docs/reference/access-authn-authz/rbac/#controller-roles
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - SOC
  immediate_actions:
    - action: Deploy the Elastic ES|QL rule to identify Kubernetes API activity from unexpected IPs.
      owner: Detection Engineering
      due: 48h
      evidence: The rule detects credential replay by monitoring source IP associations for control plane identities.
  hunt_leads:
    - lead: Investigate Kubernetes audit logs for service account activity originating from IP addresses outside of known control plane node subnets.
      technique_id: T1550.001
      data_needed:
        - kubernetes.audit_logs
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: A source IP that is new for the whole control plane may indicate credential replay.
  mitigation_plan:
    - priority: short_term
      action: Audit and rotate service account tokens for Kubernetes control plane components.
      owner: IT Operations
      addresses: T1550.001
      evidence: Rotate the affected credential and restart kube-controller-manager or kube-scheduler so new credentials are issued.
---

## Overview

The Kubernetes API audit log rule detects suspicious activity involving control plane identities, including `kube-controller-manager`, `kube-scheduler`, and various system service accounts. It triggers when these identities perform requests from a source IP address that has not been associated with any control plane activity for the preceding 7 days. This baseline is designed to identify token replay attacks where an attacker exfiltrates service account tokens and attempts to reuse them from unauthorized locations, such as compromised pods or external hosts, even when mimicking the original user agent.

## Impact

Unauthorized use of control plane identities can grant an attacker elevated permissions within the cluster, potentially leading to unauthorized Secret access, workload manipulation, or RBAC modification. This detection complements existing security measures by flagging anomalies in the source of API requests rather than just the identity or user agent.

## Recommendation

- Deploy the detection rule in the cluster environment to monitor for unauthorized control plane identity usage.
- Establish a baseline by ensuring audit logs record leader election lease requests, which helps identify standby node addresses.
- Investigate alerts by correlating the identified source IP with known control plane node addresses and planned infrastructure changes.
- Rotate credentials for any identity confirmed as misused.
- Review successful Secret reads and audit log gaps associated with the anomalous source IP.
