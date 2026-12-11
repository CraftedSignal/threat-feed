---
brief_id: brief-2026-11-28-aws-iam-delete-policy
event_id: brief-2026-11-28-aws-iam-delete-policy
revision: 2
activity_at: "2026-11-29T02:44:10Z"
revision_history:
  - revision: 2
    at: "2026-11-29T02:44:10Z"
    checksum: sha256:65a2aaf8497367d430ab1fce9f7b1fbcdfbe068285ab810691098e4c96cb9628
    summary: 'added detection rule: AWS IAM Successful Group Deletion'
    changed_fields:
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - rules
      - tags
      - ttps
      - updates
    source_urls:
      - https://github.com/splunk/security_content/blob/main/detections/cloud/aws_iam_successful_group_deletion.yml
title: AWS IAM Delete Policy Monitoring
slug: 2026-11-aws-iam-delete-policy
description: This analytic detects the deletion of an IAM policy in AWS using CloudTrail logs.
date: "2026-11-28T20:47:45Z"
lastmod: "2026-11-29T02:43:26Z"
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
tags:
  - cloud
  - aws
  - iam
  - access-control
vendors:
  - Amazon
products:
  - AWS Identity and Access Management
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1098
    technique_name: Account Manipulation
    evidence: If confirmed malicious, an attacker could remove critical security policies, potentially leading to privilege escalation.
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1069.003
    technique_name: Cloud Groups
    evidence: This activity is significant as it could indicate potential changes in user permissions or access controls, which may be a precursor to further unauthorized actions.
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1098
    technique_name: Account Manipulation
    evidence: If confirmed malicious, an attacker could disrupt access management, potentially leading to privilege escalation or unauthorized access to sensitive resources.
references:
  - https://github.com/splunk/security_content/blob/main/detections/cloud/aws_iam_delete_policy.yml
  - https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeletePolicy.html
  - https://docs.aws.amazon.com/cli/latest/reference/iam/delete-policy.html
  - https://github.com/splunk/security_content/blob/main/detections/cloud/asl_aws_iam_delete_policy.yml
  - https://github.com/splunk/security_content/blob/main/detections/cloud/aws_iam_successful_group_deletion.yml
  - https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/delete-group.html
  - https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteGroup.html
rules:
  - title: AWS IAM Successful Group Deletion
    description: The analytic identifies the successful deletion of an IAM group in AWS. It leverages CloudTrail logs to detect DeleteGroup events with a success status.
    platform: sigma
    severity: medium
    techniques:
      - T1069.003
      - T1098
    data_sources:
      - cloud
      - aws
rules_count: 1
action_plan:
  hunt_leads:
    - lead: Identify instances of IAM policy deletion where the user agent is not associated with AWS internal services to isolate potentially unauthorized configuration changes.
      technique_id: T1098
      data_needed:
        - AWS CloudTrail DeletePolicy events
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Unauthorized policy deletions can disrupt access controls and weaken security postures. If confirmed malicious, an attacker could remove critical security policies, potentially leading to privilege escalation.
updates:
  - at: "2026-11-29T02:43:26Z"
    level: L1
    summary: 'added detection rule: AWS IAM Successful Group Deletion'
    sources:
      - splunk-escu
    source_urls:
      - https://github.com/splunk/security_content/blob/main/detections/cloud/aws_iam_successful_group_deletion.yml
---

## Overview

The following analytic detects the deletion of an IAM policy in AWS by leveraging AWS CloudTrail logs to identify 'DeletePolicy' events, excluding those from AWS internal services. Monitoring this behavior ensures that only authorized changes are made to IAM policies.

## Attack Chain

Unauthorized policy deletions can disrupt access controls and weaken security postures. If confirmed malicious, an attacker could remove critical security policies, potentially leading to privilege escalation, unauthorized access, or data exfiltration.

## Impact

Unauthorized policy deletion can lead to the removal of critical security policies, privilege escalation, unauthorized access, or data exfiltration.

## Recommendation

This detection requires tuning to provide high fidelity. It should be tuned based on source addresses (corporate offices, VPN terminations) or by groups of users, as not every user with AWS access should have permission to delete policies. Implementation requires the Splunk AWS Add-on and Splunk App for AWS to process AWS CloudTrail logs.
