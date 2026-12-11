---
brief_id: brief-2026-09-sagemaker-lifecycle-persistence
event_id: brief-2026-09-sagemaker-lifecycle-persistence
revision: 2
activity_at: "2026-12-11T12:35:38Z"
revision_history:
  - revision: 2
    at: "2026-12-11T12:35:38Z"
    checksum: sha256:8b690f5cc229cabef4783ee761e1a5f2ff9d72282f656cd2aa1427709ecb5700
    summary: added coverage for SageMaker
    changed_fields:
      - action_plan
      - content
      - exploitation_evidence
      - lastmod
      - summary
      - tags
      - title
      - ttps
      - updates
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/persistence_sagemaker_lifecycle_config_suspicious_script_content.toml
title: Amazon SageMaker Notebook Lifecycle Configuration Suspicious Script Content
slug: 2026-09-sagemaker-lifecycle-persistence
description: This rule monitors for high-signal malicious patterns within decoded base64 scripts in Amazon SageMaker notebook lifecycle configurations, which execute with root privileges.
date: "2026-09-18T19:41:19Z"
lastmod: "2026-12-11T12:33:23Z"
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
  - cloud
  - aws
  - persistence
  - execution
  - SageMaker
vendors:
  - Amazon
products:
  - SageMaker
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1546
    technique_name: Event Triggered Execution
    evidence: A SageMaker notebook lifecycle configuration is a shell script that runs as root on the notebook instance at create or start.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.004
    subtechnique_name: Unix Shell
    evidence: This rule base64-decodes the OnStart/OnCreate script from the request and flags high-signal indicators... including reverse shells.
    confidence_band: high
references:
  - https://docs.aws.amazon.com/sagemaker/latest/dg/notebook-lifecycle-config.html
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/persistence_sagemaker_lifecycle_config_suspicious_script_content.toml
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy ES query to detect suspicious content in SageMaker lifecycle configurations
      owner: Detection Engineering
      due: 48h
      evidence: Source detection rule definition
  hunt_leads:
    - lead: Identify SageMaker notebook lifecycle configuration updates or creations that include encoded scripts containing suspicious patterns indicative of persistence, such as unauthorized crontab entries or SSH authorized_keys modifications.
      technique_id: T1546
      data_needed:
        - aws.cloudtrail.event_name
        - aws.cloudtrail.request_parameters
        - aws.cloudtrail.user_identity.arn
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: A lifecycle configuration runs as root on the notebook instance, so a script with these patterns is a strong indicator of an attempt to backdoor the notebook, steal the execution role's credentials, or establish persistent code execution.
  mitigation_plan:
    - priority: immediate
      action: Restrict IAM permissions for sagemaker:CreateNotebookInstanceLifecycleConfig and sagemaker:UpdateNotebookInstanceLifecycleConfig
      owner: IT Operations
      addresses: Persistence and Execution TTPs
      evidence: Source response and remediation guide
updates:
  - at: "2026-12-11T12:33:23Z"
    level: L1
    summary: added coverage for SageMaker
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/persistence_sagemaker_lifecycle_config_suspicious_script_content.toml
---

## Overview
Amazon SageMaker notebook lifecycle configurations are shell scripts that execute as root during instance creation or startup. This detection logic decodes the base64-encoded content of OnStart and OnCreate scripts to identify high-signal indicators of malicious activity, including reverse shells, access to EC2 instance metadata (IMDS) for credential theft, download-and-execute commands, and persistence mechanisms.

## Attack Chain
An attacker with permissions to modify lifecycle configurations can inject malicious shell commands. Because these scripts execute with root-level privileges on the notebook instance, successful execution leads to full system control, potential credential theft from the notebook's execution role, and established persistence.

## Impact
Successful exploitation allows attackers to gain root-level code execution on a SageMaker notebook instance, enabling credential theft, persistent code execution, and unauthorized resource utilization.

## Recommendation
- Ingest AWS CloudTrail logs via the Elastic AWS integration.
- Investigate flagged lifecycle configurations by reviewing the 'Esql_priv.aws_cloudtrail_lifecycle_script' field in the alert.
- Review the identity responsible for the change via 'aws.cloudtrail.user_identity.arn' and correlate with recent activity, including notebook creations or presigned URL generations.
- Review all actions performed by the affected notebook's execution role since the suspicious configuration change.
- Remove compromised lifecycle configurations, stop affected notebook instances, and rotate credentials for the notebook's execution role.
- Restrict 'sagemaker:CreateNotebookInstanceLifecycleConfig' and 'sagemaker:UpdateNotebookInstanceLifecycleConfig' permissions to trusted administrators.
