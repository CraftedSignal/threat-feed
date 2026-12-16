---
brief_id: brief-2026-12-16-aws-ssm-brute-force
event_id: brief-2026-12-16-aws-ssm-brute-force
revision: 1
activity_at: "2026-12-16T00:46:07Z"
title: AWS Systems Manager Parameter Store brute-force enumeration detection
slug: 2026-12-aws-ssm-brute-force
description: This detection identifies attackers using valid compromised credentials to brute-force enumerate AWS Systems Manager (SSM) Parameter Store for secrets and configuration data.
date: "2026-12-16T00:46:07Z"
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
  validation_status: Detection logic verified against Elastic source mapping.
tags:
  - credential-access
  - discovery
  - aws
  - cloud
vendors:
  - Amazon
products:
  - AWS CloudTrail
  - AWS Systems Manager Parameter Store
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1555
    technique_name: Credentials from Password Stores
    subtechnique_id: T1555.006
    subtechnique_name: Cloud Secrets Management Stores
    evidence: Adversaries who obtain AWS access keys often use wordlist-driven scripts to probe Parameter Store for secrets, API keys, and configuration, trying common names such as /prod, /llm, /openai, or the victim organization's own naming.
    confidence_band: high
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1580
    technique_name: Cloud Infrastructure Discovery
    evidence: A high ratio of AccessDenied or ParameterNotFound responses across many unique targets, often across several regions, indicates enumeration.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/credential_access_aws_ssm_parameter_store_brute_force.toml
  - https://docs.aws.amazon.com/systems-manager/latest/userguide/systems-manager-parameter-store.html
  - https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParametersByPath.html
  - https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Implement the detection logic in your SIEM to monitor CloudTrail logs for SSM read failures matching the specified thresholds.
      owner: Detection Engineering
      due: 48h
      evidence: 'Detection rule thresholds: 10 failures, 10 distinct failed targets, 0.5 failure ratio.'
  hunt_leads:
    - lead: Investigate CloudTrail logs for high volumes of GetParameter, GetParameters, or GetParametersByPath failures (AccessDenied/ParameterNotFound) from single source IPs.
      technique_id: T1555.006
      data_needed:
        - AWS CloudTrail Management Events
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The rule alerts at 10 or more failures, 10 or more distinct failed targets, and a failure ratio of at least 0.5.
  mitigation_plan:
    - priority: short_term
      action: Apply the principle of least privilege to IAM policies, restricting SSM access to specific parameter paths required by individual workloads.
      owner: IT Operations
      addresses: T1555.006
      evidence: Restrict Parameter Store reads to the paths each workload uses.
---

## Overview

Adversaries who obtain AWS access keys often perform wordlist-driven enumeration of the AWS Systems Manager (SSM) Parameter Store to discover API keys, sensitive configuration data, and secrets. This activity is characterized by a high volume of failed `GetParameter`, `GetParameters`, or `GetParametersByPath` requests originating from a single identity and source IP. The detection logic triggers on 10 or more failures, at least 10 distinct failed targets, and a failure ratio of at least 0.5 within a 10-minute window. This behavior occurs even if the compromised credential lacks the necessary permissions to successfully read the parameters, indicating the key is valid and actively being used for reconnaissance.

## Impact

If successful, this activity can lead to the unauthorized retrieval of sensitive environment secrets, API keys, and infrastructure configurations, which may facilitate further compromise within the AWS environment.

## Recommendation

- Deploy the provided detection logic to identify unauthorized enumeration attempts in CloudTrail logs.
- If an alert triggers, immediately review the associated principal ARN, access key ID, and source IP to determine if the activity is legitimate automation or malicious probing.
- Revoke compromised access keys or role sessions if unauthorized enumeration is confirmed.
- Rotate any secrets or configuration values that were successfully accessed during the enumeration period.
- Restrict IAM policies to ensure workloads only have `ssm:GetParameter*` access to the specific paths they require.
