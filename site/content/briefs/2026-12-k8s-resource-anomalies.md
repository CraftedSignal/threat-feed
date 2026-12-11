---
brief_id: brief-2026-12-01-k8s-resource-anomalies
event_id: brief-2026-12-01-k8s-resource-anomalies
revision: 1
activity_at: "2026-12-01T09:22:53Z"
title: 'Kubernetes: Process resource utilization anomaly detection'
slug: 2026-12-k8s-resource-anomalies
description: This detection analytic identifies anomalous resource utilization ratios for processes running on Kubernetes nodes, which may indicate compromised workloads or unauthorized process execution.
date: "2026-12-01T09:22:53Z"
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
qa_status:
  verdict: pass
  validation_status: Detection logic requires internal lookup table population to be functional.
tags:
  - cloud
  - kubernetes
  - anomaly-detection
products:
  - Kubernetes
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1204
    technique_name: User Execution
    evidence: Significant deviations from these baselines may indicate compromised processes, malicious activity, or misconfigurations.
    confidence_band: med
references:
  - https://github.com/splunk/security_content/blob/main/detections/cloud/kubernetes_process_with_resource_ratio_anomalies.yml
  - https://github.com/signalfx/splunk-otel-collector-chart
action_plan:
  priority: enrich_before_decision
  owners:
    - Detection Engineering
  hunt_leads:
    - lead: Identify processes with high resource usage variance compared to historical baselines
      technique_id: T1204
      data_needed:
        - Process CPU utilization
        - Process memory usage
        - Process disk I/O operations
        - Process thread counts
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: Significant deviations from these baselines may indicate compromised processes, malicious activity, or misconfigurations.
---

## Overview

This analytic detects anomalous changes in resource utilization ratios for processes running on a Kubernetes node using metrics collected via an OpenTelemetry collector. It compares current process metrics (such as CPU, memory, disk operations, and thread counts) against established baselines stored in a lookup table. Deviations exceeding four standard deviations from the mean across a 10-second span are flagged, potentially signaling compromised processes, malicious activity, or configuration errors. If confirmed, this behavior could suggest that an attacker is manipulating workloads to perform unauthorized tasks, leading to data exfiltration or service disruption.

## Recommendation

* Deploy the OpenTelemetry Collector (OTEL) with the hostmetrics and process receivers enabled across your Kubernetes clusters.
* Install and configure the Splunk Infrastructure Monitoring (SIM) add-on to ingest process metrics.
* Populate the required lookup table `k8s_process_resource_ratio_baseline` with your environment's average and standard deviation baselines.
* Review and tune the identified process anomalies, prioritizing hosts or containers that exhibit high, sustained variance from baseline resource ratios.
