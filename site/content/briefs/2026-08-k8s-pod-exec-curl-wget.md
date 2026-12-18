---
brief_id: brief-2026-08-k8s-pod-exec-curl-wget
event_id: brief-2026-08-k8s-pod-exec-curl-wget
revision: 2
activity_at: "2026-12-18T21:31:11Z"
revision_history:
  - revision: 2
    at: "2026-12-18T21:31:11Z"
    checksum: sha256:a7cad3ef2d3c0b3f2942cbf66fc8ddea00b5502468c3912c3a6c6dc8ba5b1ce6
    summary: added coverage for Kubernetes (API Server)
    changed_fields:
      - action_plan
      - affected_products
      - content
      - exploitation_evidence
      - lastmod
      - summary
      - tags
      - title
      - updates
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/kubernetes/execution_kubernetes_pod_exec_curl_wget_https.toml
title: 'Kubernetes: Detection of malicious pod exec command patterns'
slug: 2026-08-k8s-pod-exec-curl-wget
description: This rule identifies potential adversary use of the Kubernetes pod exec API to run curl or wget commands for fetching HTTPS resources, a technique often used to stage tooling or exfiltrate data.
date: "2026-08-24T15:47:40Z"
lastmod: "2026-12-18T21:25:41Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
qa_status:
  verdict: pass
tags:
  - kubernetes
  - execution
  - c2
  - cloud
  - Command and Control
  - Detection Engineering
vendors:
  - Kubernetes
products:
  - Kubernetes
  - Kubernetes (API Server)
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1609
    technique_name: Container Administration Command
    evidence: Detects pod or attach exec API calls where the decoded request query implies curl or wget fetching an https URL.
    confidence_band: high
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1105
    technique_name: Ingress Tool Transfer
    evidence: Attackers with permission to exec into workloads often run one-liners to stage tooling, pull scripts or binaries, or exfiltrate data over HTTPS.
    confidence_band: high
references:
  - https://attack.mitre.org/techniques/T1609/
  - https://attack.mitre.org/techniques/T1105/
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/kubernetes/execution_kubernetes_pod_exec_curl_wget_https.toml
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - Cloud Security
    - SOC
  immediate_actions:
    - action: Deploy audit log monitoring for kubectl exec activities
      owner: Detection Engineering
      due: 48h
      evidence: Source provides specific logic for filtering exec audit events
    - action: Deploy the ES|QL detection rule in the Elasticsearch environment to identify anomalous pod exec activity.
      owner: Detection Engineering
      due: 72h
      evidence: Rule provides high-signal detection for tool download abuse.
  hunt_leads:
    - lead: Review historical Kubernetes audit logs for pod exec activity involving curl or wget commands against non-health-related domains.
      technique_id: T1105
      data_needed:
        - Kubernetes API server audit logs
      priority: medium
      confidence: high
      disposition: convert_to_detection
      evidence: Rule identifies patterns associated with tool staging.
  mitigation_plan:
    - priority: immediate
      action: Review and restrict RBAC pods/exec permissions
      owner: IT Operations
      addresses: T1609
      evidence: Source notes that tightening RBAC is critical for protection
    - priority: short_term
      action: Audit and restrict RBAC permissions for pods/exec in sensitive namespaces.
      owner: IT Operations
      addresses: T1609
      evidence: Restricting access to pods/exec reduces the attack surface for container command abuse.
updates:
  - at: "2026-12-18T21:25:41Z"
    level: L2
    summary: added coverage for Kubernetes (API Server)
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/kubernetes/execution_kubernetes_pod_exec_curl_wget_https.toml
---

## Overview

The detection rule monitors Kubernetes API server audit logs for pod or attach exec API calls that include curl or wget commands pointing to HTTPS URLs. Attackers with authorized access to the exec API often use these one-liners to stage malicious tooling, download secondary scripts, or exfiltrate data. The logic decodes the audit requestURI, reconstructs the command string, and applies noise filters for common benign cluster health and identity provider endpoints (such as OIDC/JWKS endpoints) to minimize false positives.

## Impact

Unauthorized execution of commands within containers can lead to persistent access, deployment of malicious binaries, and data exfiltration. Adversaries often abuse the `pods/exec` capability if RBAC permissions are overly permissive.

## Recommendation

- Deploy the provided ES|QL detection logic to identify and investigate potential malicious usage of the Kubernetes exec API.
- Audit existing RBAC policies, specifically focusing on roles that grant `pods/exec` permissions, and restrict access to essential principals only.
- Review identified alerts for unauthorized identity usage, such as anomalous usernames or source IPs attempting to exec into sensitive namespaces.
- Establish baseline behavior for authorized runbooks that may use these tools to prevent false alerts.
