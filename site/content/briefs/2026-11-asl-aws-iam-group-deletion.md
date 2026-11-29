---
brief_id: brief-2026-11-29-asl-aws-iam-group-deletion
event_id: brief-2026-11-29-asl-aws-iam-group-deletion
revision: 1
activity_at: "2026-11-29T02:42:49Z"
title: 'AWS IAM: Successful group deletion detection'
slug: 2026-11-asl-aws-iam-group-deletion
description: This analytic detects the successful deletion of an IAM group within AWS using Amazon Security Lake logs, identifying activity that may serve as a precursor to unauthorized access or privilege escalation.
date: "2026-11-29T02:42:49Z"
lastmod: "2026-11-29T02:43:17Z"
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
  validation_status: Detection logic sourced from verified Splunk ES Content; environment-specific tuning required as noted in source.
tags:
  - cloud
  - aws
  - iam
  - access
  - privilege-escalation
vendors:
  - Amazon
products:
  - AWS IAM
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1069.003
    technique_name: Cloud Groups
    evidence: This action, while not inherently malicious, can serve as a precursor to more sinister activities, such as unauthorized access or privilege escalation attempts.
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1098
    technique_name: Account Manipulation
    evidence: The analytic is part of the 'AWS IAM Privilege Escalation' story and references MITRE T1098.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/cloud/asl_aws_iam_successful_group_deletion.yml
  - https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/delete-group.html
  - https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteGroup.html
  - https://github.com/splunk/security_content/blob/main/detections/cloud/aws_iam_failure_group_deletion.yml
action_plan:
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy the 'AWS IAM Failure Group Deletion' analytic to your SIEM and baseline typical failure rates in your AWS environment.
      owner: Detection Engineering
      due: 48h
      evidence: Source documentation requires the Splunk AWS Add-on and CloudTrail logs.
  hunt_leads:
    - lead: Identify successful IAM DeleteGroup events and aggregate by user, source IP, and user agent to baseline administrative group management activity and isolate anomalous group deletions.
      technique_id: T1069.003
      data_needed:
        - ASL AWS CloudTrail
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: This action, while not inherently malicious, can serve as a precursor to more sinister activities, such as unauthorized access or privilege escalation attempts.
    - lead: Analyze successful IAM Group deletion events specifically occurring alongside other identity modification operations to identify potential account manipulation or privilege escalation workflows.
      technique_id: T1098
      data_needed:
        - ASL AWS CloudTrail
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: The analytic is part of the 'AWS IAM Privilege Escalation' story and references MITRE T1098.
    - lead: Investigate recurring DeleteGroup failures originating from non-authorized source IPs or unexpected user accounts.
      technique_id: T1098
      data_needed:
        - AWS CloudTrail (DeleteGroup eventName)
        - errorCode field
        - src (IP Address)
        - user_name
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The search monitors for specific failure codes which may indicate unauthorized configuration tampering attempts.
  mitigation_plan:
    - priority: short_term
      action: Enforce principle of least privilege for IAM group deletion permissions; audit IAM policies to ensure only authorized service principals or administrative users can invoke DeleteGroup.
      owner: Cloud Security Team
      addresses: Unauthorized IAM modification
      evidence: Source documentation explicitly highlights that not every user should have the ability to delete groups.
updates:
  - at: "2026-11-29T02:43:17Z"
    level: L1
    summary: added coverage for AWS IAM
    sources:
      - splunk-escu
    source_urls:
      - https://github.com/splunk/security_content/blob/main/detections/cloud/aws_iam_failure_group_deletion.yml
---

## Overview
The provided analytic monitors AWS CloudTrail IAM events via Amazon Security Lake to identify successful `DeleteGroup` operations. While not inherently malicious, group deletion can serve as a preparatory step for unauthorized access or privilege escalation.

## Attack Chain
Successful deletion of IAM groups may be a component of broader efforts to manipulate access controls, disrupt administrative operations, or escalate privileges within an AWS environment.

## Impact
This activity can result in unauthorized access to sensitive resources or the disruption of AWS environment operations.

## Recommendation
Install the Data Lake Federated Analytics App and ingest relevant logs into Splunk. Tune the detection based on source addresses such as corporate offices or VPN terminations and restrict permissions to delete groups to ensure adherence to the principle of least privilege.
