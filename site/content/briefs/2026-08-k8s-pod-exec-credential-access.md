---
brief_id: brief-2026-08-k8s-pod-exec-credential-access
event_id: brief-2026-08-k8s-pod-exec-credential-access
revision: 2
activity_at: "2027-01-02T08:06:47Z"
revision_history:
  - revision: 2
    at: "2027-01-02T08:06:47Z"
    checksum: sha256:2e31326c1bdc9863f33f584e0b8b58b4864b0d8182c20328ffe16a447c0ff89d
    summary: 'added detection rule: Kubernetes Pod Exec Sensitive File or Credential Path Access'
    changed_fields:
      - action_plan
      - affected_products
      - content
      - exploitation_evidence
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - rules
      - summary
      - tags
      - title
      - ttps
      - updates
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/kubernetes/credential_access_kubernetes_pod_exec_sensitive_file_access.toml
title: 'Elastic: Kubernetes Pod Exec Sensitive File or Credential Path Access Detection Rule'
slug: 2026-08-k8s-pod-exec-credential-access
description: This Elastic detection rule identifies Kubernetes pod exec sessions that reference sensitive files or credentials such as service account tokens, private keys, cloud configuration stores, and host identity files.
date: "2026-08-24T15:47:12Z"
lastmod: "2027-01-02T08:06:09Z"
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
  likelihood: likely
qa_status:
  verdict: pass
tags:
  - credential-access
  - kubernetes
  - pod-exec
  - cloud
  - threat-detection
  - container-security
  - esql
vendors:
  - Kubernetes
products:
  - Kubernetes
  - Kubernetes Audit Logs
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1552
    technique_name: Unsecured Credentials
    subtechnique_id: T1552.001
    subtechnique_name: Credentials In Files
    evidence: This detection rule identifies suspicious activity within Kubernetes clusters where a pod 'exec' session is used to access sensitive files, credential stores, or configuration paths.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1552
    technique_name: Unsecured Credentials
    subtechnique_id: T1552.007
    subtechnique_name: Container API
    evidence: The intent is to catch interactive or scripted access that often precedes lateral movement, privilege escalation, or credential theft from the node or workload boundary.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1609
    technique_name: Container Administration Command
    evidence: Detects Kubernetes pod exec sessions whose decoded command line references high-value host or in-cluster paths.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/kubernetes/credential_access_kubernetes_pod_exec_sensitive_file_access.toml
  - https://attack.mitre.org/techniques/T1552/001/
  - https://attack.mitre.org/techniques/T1552/007/
rules:
  - title: Kubernetes Pod Exec Sensitive File or Credential Path Access
    description: Detects Kubernetes pod exec sessions whose request URI and command line reference high-value host or in-cluster paths and material types such as mounted service account tokens, kubelet configuration, host identity stores, and private keys.
    platform: sigma
    severity: high
    tactics:
      - credential_access
      - execution
    techniques:
      - T1552
      - T1552.001
      - T1552.007
      - T1609
    data_sources:
      - kubernetes
      - audit
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - SOC
  immediate_actions:
    - action: Deploy ESQL detection rule to SIEM audit log stream
      owner: Detection Engineering
      due: 48h
      evidence: Source provides complete query logic
    - action: Deploy the ES|QL Kubernetes pod exec detection rule into the Elastic SIEM stack version 9.4.0 or later.
      owner: Detection Engineering
      due: 48h
      evidence: min_stack_version = '9.4.0'
  hunt_leads:
    - lead: Hunt for Kubernetes pod exec sessions referencing sensitive file paths or credentials such as service account tokens, private keys, host shadow files, or cloud configuration directories.
      technique_id: T1552
      data_needed:
        - Kubernetes API server audit logs
        - Pod exec request URIs and decoded command lines
      priority: high
      confidence: high
      disposition: convert_to_detection
      evidence: Detects Kubernetes pod exec sessions whose decoded command line references high-value host or in-cluster paths and material types
  mitigation_plan:
    - priority: immediate
      action: Review and restrict RBAC permissions for pod/exec subresource
      owner: Platform Security
      addresses: T1609
      evidence: Source notes that tightening pods exec RBAC is critical for response
    - priority: short_term
      action: Review and tighten pod exec RBAC permissions and admission controls across Kubernetes clusters to prevent unauthorized interactive access.
      owner: IT Operations
      addresses: Kubernetes Pod Exec Sensitive File or Credential Path Access
      evidence: review and tighten pods exec RBAC and admission controls
  gaps:
    - Environment-specific tuning required to baseline administrative diagnostic tools and legitimate container runbooks.
updates:
  - at: "2027-01-02T08:06:09Z"
    level: L1
    summary: 'added detection rule: Kubernetes Pod Exec Sensitive File or Credential Path Access'
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/kubernetes/credential_access_kubernetes_pod_exec_sensitive_file_access.toml
---

## Overview

Elastic published a production-grade ES|QL detection rule designed to identify Kubernetes pod exec sessions whose decoded command lines reference high-value host or in-cluster paths and material types. These include mounted service account or platform tokens, kubelet and control-plane configuration areas, host identity stores, root dot-directories for cloud and kubeconfig material, common private-key and keystore extensions, process environment dumps, and configuration filenames suggestive of embedded secrets. The detection runs on Kubernetes API server audit logs, operating on a 5-minute interval.

## Recommendation

Detection engineering and security operations teams should deploy and monitor the ES|QL query against Kubernetes audit logs to catch interactive or scripted access that often precedes lateral movement, privilege escalation, or credential theft from the node or workload boundary. Triage alerts using the Esql.access_type field to prioritize findings such as AWS IRSA tokens, Azure workload identity tokens, GCP workload identity tokens, Kubernetes service account tokens, other mounted secrets, certificates and keys, Kubernetes configurations, host credentials, and process environment secrets. Baseline stable automation identities and diagnostic workloads to reduce false positives.
