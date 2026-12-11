---
brief_id: brief-2026-12-11-aws-eks-pod-exec
event_id: brief-2026-12-11-aws-eks-pod-exec
revision: 1
activity_at: "2026-12-11T12:32:57Z"
title: AWS EKS Pod Exec Potential Reverse Shell
slug: 2026-12-aws-eks-pod-exec
description: A detection rule flags Kubernetes exec requests into pods when the URL-decoded command payload matches known reverse-shell or bind-shell invocation patterns.
date: "2026-12-11T12:32:57Z"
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
  likelihood: roughly even chance
tags:
  - 'Domain: Cloud'
  - 'Domain: Containers'
  - 'Platform: AWS'
  - 'Platform: Kubernetes'
  - 'Data Source: AWS'
  - 'Data Source: Amazon Web Services'
  - 'Data Source: Kubernetes API Server Audit Logs'
  - 'Service: AWS EKS'
  - 'Use Case: Threat Detection'
  - 'Tactic: Execution'
  - 'Rule Type: ES|QL'
  - 'Threat: Reverse Shell'
  - 'Resources: Investigation Guide'
  - 'Profile: Beta'
vendors:
  - Amazon
products:
  - Amazon Elastic Kubernetes Service
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: Flags exec into a pod when the URL-decoded command payload resembles reverse-shell or bind-shell one-liners invocation patterns.
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1609
    technique_name: Container Administration Command
    evidence: The rule inspects Kubernetes audit exec requestURI values, URL-decodes them, parses the command query fragment, and matches high-signal shell and socket idioms.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/execution_kubernetes_pod_exec_potential_reverse_shell_aws_eks.toml
  - https://attack.mitre.org/techniques/T1609/
  - https://attack.mitre.org/techniques/T1059/
action_plan:
  hunt_leads:
    - lead: Identify suspicious command execution patterns within Kubernetes exec requests by URL-decoding and parsing the requestURI for shell and socket idioms associated with reverse or bind shells.
      technique_id: T1059
      data_needed:
        - aws.eks.audit.requestURI
        - aws.eks.audit.objectRef.subresource
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Flags exec into a pod when the URL-decoded command payload resembles reverse-shell or bind-shell one-liners invocation patterns.
    - lead: Monitor Kubernetes API server audit logs for pod exec subresource requests containing command fragments matching common post-exploitation interactive access and command-and-control behavior.
      technique_id: T1609
      data_needed:
        - aws.eks.audit.objectRef.subresource
        - aws.eks.audit.objectRef.name
        - aws.eks.audit.objectRef.namespace
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The rule inspects Kubernetes audit exec requestURI values, URL-decodes them, parses the command query fragment, and matches high-signal shell and socket idioms.
---

## Overview
The Elastic security detection rule monitors AWS EKS control-plane audit logs for Kubernetes 'exec' requests. The rule decodes URL-encoded requestURI values to identify shell and socket idioms, such as /dev/tcp, netcat, and socat usage, while excluding known local service health check patterns. This rule relies on EKS control-plane audit logs being enabled and collected via the AWS integration.

## Attack Chain
The rule identifies post-exploitation interactive access and command-and-control behavior occurring via the Kubernetes API server 'exec' subresource. It detects when attackers use command line arguments to establish unauthorized reverse or bind shell sessions within a container.

## Impact
Successful exploitation of container exec with these patterns allows an attacker to obtain a callback shell from within a container, facilitating unauthorized interactive access.

## Recommendation
Ensure the 'audit' control-plane log type is enabled on the EKS cluster and that logs are ingested through the AWS integration with the `aws.eks_audit` data stream. If malicious activity is flagged, terminate the exec session, isolate the workload or node, rotate credentials accessible from the pod, and revoke 'pods/exec' permissions for the affected principal.
