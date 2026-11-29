---
brief_id: brief-2026-11-29-cloud-security-group-anomalies
event_id: brief-2026-11-29-cloud-security-group-anomalies
revision: 1
activity_at: "2026-11-29T02:43:49Z"
title: Cloud Security Group Modifications by User Anomalies
slug: 2026-11-cloud-security-group-anomalies
description: An analytic identifies anomalous security group modifications in cloud environments using 3-sigma statistical analysis to detect potential unauthorized configuration changes.
date: "2026-11-29T02:43:49Z"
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
  validation_status: Detection logic defined in source; environment validation required.
tags:
  - cloud
  - anomaly-detection
  - network-security
vendors:
  - Amazon
products:
  - AWS CloudTrail
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1578
    technique_name: Modify Cloud Compute Infrastructure
    subtechnique_id: T1578.005
    subtechnique_name: Modify Cloud Compute Configurations
    evidence: This activity is significant as it may indicate a compromised account or insider threat. If confirmed malicious, attackers could alter security group configurations, potentially exposing sensitive resources or disrupting services.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/cloud/cloud_security_groups_modifications_by_user.yml
  - https://attack.mitre.org/techniques/T1578/005/
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - SOC
  immediate_actions:
    - action: Implement anomaly detection for cloud security group modifications in SIEM.
      owner: Detection Engineering
      due: 48h
      evidence: The analytic leverages cloud infrastructure logs and calculates the standard deviation for each user, using the 3-sigma rule to detect anomalies.
  hunt_leads:
    - lead: Identify users with abnormally high frequency of security group modifications, deletions, or creations within 30-minute intervals.
      technique_id: T1578.005
      data_needed:
        - AWS CloudTrail logs
        - Azure Audit logs
        - GCP Pubsub Message logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: It leverages cloud infrastructure logs and calculates the standard deviation for each user, using the 3-sigma rule to detect anomalies.
---

## Overview
This detection identifies unusual modifications, creations, or deletions of security groups within cloud environments. By monitoring activities in 30-minute intervals and applying the 3-sigma rule to user behavior, it detects deviations from established baselines. This activity may signal account compromise or insider threats attempting to disrupt services or expose sensitive resources. The methodology is aligned with MITRE ATT&CK technique T1578.005.

## Impact
Confirmed malicious activity could result in unauthorized modification of network security configurations, potentially exposing sensitive resources or causing service disruptions.

## Recommendation
- Deploy the provided statistical analytic to cloud infrastructure logs (e.g., AWS CloudTrail).
- Calibrate the detection by adjusting the time span and outlier thresholds to match environment-specific baseline activity.
- Investigate users identified as outliers for potential unauthorized account activity or configuration drift.
