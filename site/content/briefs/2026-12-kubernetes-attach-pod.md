---
brief_id: brief-2026-12-17-kubernetes-attach-pod
event_id: brief-2026-12-17-kubernetes-attach-pod
revision: 1
activity_at: "2026-12-17T15:59:12Z"
title: Kubernetes User Attach to Pod
slug: 2026-12-kubernetes-attach-pod
description: This detection rule identifies allowed requests to attach to a running container in a Kubernetes pod through the pods/attach subresource.
date: "2026-12-17T15:59:12Z"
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
  likelihood: roughly even chance
tags:
  - Kubernetes
  - Execution
  - Cloud
  - Containers
products:
  - Kubernetes
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1609
    technique_name: Container Administration Command
    evidence: Attaching connects the caller to the standard input and output of the container's main process.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/kubernetes/execution_kubernetes_user_attach_to_pod.toml
rules:
  - title: Kubernetes User Attach to Pod
    description: Detects an allowed request to attach to a running container in a Kubernetes pod through the pods/attach subresource, as performed by kubectl attach, kubectl run with -it or --attach, and kubectl debug.
    platform: sigma
    severity: medium
    tactics:
      - execution
    techniques:
      - T1609
    data_sources:
      - kubernetes.audit_logs
rules_count: 1
---

## Overview
This rule detects allowed requests to attach to a running container in a Kubernetes pod through the pods/attach subresource. This activity is performed by kubectl attach, kubectl run with -it or --attach, and kubectl debug. Attaching connects the caller to the standard input and output of the container's main process.

## Attack Chain
Attaching to a pod connects a client to the standard streams of a process already running in a container. If that process is a shell, the caller gains an interactive session, providing access to data, secrets, and network paths available to the container. Unlike exec, the audit log does not record the commands executed during an attach session.

## Impact
An interactive session via attach provides access to data, secrets, and network paths available to the container. The lack of command-level logging within this session creates a visibility gap regarding the activities performed by the caller.

## Recommendation
Administrators should baseline the identities and namespaces that perform attach operations to identify legitimate administrative or CI/CD activity. Exceptions should be added for approved identities and services. If an unauthorized session is identified, remove RBAC permissions for pods/attach for the relevant identity, revoke credentials, and audit for further activity. Ensure the cluster audit policy is configured to log the pods/attach subresource at the Metadata level or higher.
