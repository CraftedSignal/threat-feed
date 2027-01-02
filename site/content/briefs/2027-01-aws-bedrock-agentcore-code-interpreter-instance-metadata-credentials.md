---
brief_id: brief-2027-01-02-aws-bedrock-agentcore-code-interpreter-instance-metadata-credentials
event_id: brief-2027-01-02-aws-bedrock-agentcore-code-interpreter-instance-metadata-credentials
revision: 1
activity_at: "2027-01-02T08:18:09Z"
title: 'Amazon Bedrock AgentCore: Code Interpreter Instance Metadata Credential Access Detection'
slug: 2027-01-aws-bedrock-agentcore-code-interpreter-instance-metadata-credentials
description: An Elastic detection rule identifies code or shell commands submitted to an Amazon Bedrock AgentCore Code Interpreter that attempt to retrieve IAM execution-role credentials from the microVM metadata service or return temporary AWS credentials in the output.
date: "2027-01-02T08:18:09Z"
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
  validation_status: Checked against Elastic rule specification and metadata.
tags:
  - 'Domain: Cloud'
  - 'Data Source: AWS'
  - 'Platform: AWS'
  - 'Domain: GenAI'
  - Credential Access
vendors:
  - Amazon
products:
  - Bedrock AgentCore Code Interpreter
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1552
    technique_name: Unsecured Credentials
    subtechnique_id: T1552.005
    subtechnique_name: Cloud Instance Metadata API
    evidence: Identifies code or shell commands submitted to an Amazon Bedrock AgentCore Code Interpreter that attempt to retrieve IAM execution-role credentials from the microVM metadata service (MMDS)...
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws_bedrock_agentcore/credential_access_bedrock_agentcore_code_interpreter_instance_metadata_credentials.toml
  - https://www.beyondtrust.com/blog/entry/aws-agentcore-privilege-escalation
rules:
  - title: AWS Bedrock AgentCore Code Interpreter Accesses Instance Metadata Credentials
    description: Detects code or shell commands submitted to an Amazon Bedrock AgentCore Code Interpreter that attempt to retrieve IAM execution-role credentials from the microVM metadata service (MMDS), or a response that contains AWS temporary credentials.
    platform: sigma
    severity: high
    tactics:
      - credential_access
    techniques:
      - T1552
      - T1552.005
    data_sources:
      - aws
      - bedrock
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
    - IT Operations
  immediate_actions:
    - action: Deploy version 1.5.0 or later of the Amazon Bedrock AgentCore integration to capture code interpreter application logs.
      owner: Detection Engineering
      due: 24h
      evidence: Requires version 1.5.0 or later of the Amazon Bedrock AgentCore integration and Code Interpreter APPLICATION_LOGS delivery.
  enrichment_needed:
    - item: CloudTrail data events for Code Interpreter resources
      owner: SOC
      reason: Needed for precise caller attribution and identification of downstream API calls made using stolen role credentials.
      evidence: CloudTrail data events for AWS::BedrockAgentCore::CodeInterpreterCustom are recommended for caller attribution.
  hunt_leads:
    - lead: Hunt for command lines or request payloads referencing metadata service endpoints or token headers within Code Interpreter invocation logs.
      technique_id: T1552.005
      data_needed:
        - aws.bedrock_agentcore.code_interpreter.request_payload.code
        - process.command_line
        - aws.bedrock_agentcore.code_interpreter.response_payload.stdout
        - aws.bedrock_agentcore.code_interpreter.response_payload.stderr
      priority: high
      confidence: high
      disposition: convert_to_detection
      evidence: Identifies code or shell commands submitted to an Amazon Bedrock AgentCore Code Interpreter that attempt to retrieve IAM execution-role credentials from the microVM metadata service (MMDS).
  mitigation_plan:
    - priority: immediate
      action: Stop affected Code Interpreter sessions and revoke active sessions for the attached execution role.
      owner: IT Operations
      addresses: Bedrock AgentCore Code Interpreter
      evidence: Stop the affected session and revoke active sessions for the attached execution role.
    - priority: short_term
      action: Remove the execution role when the Code Interpreter does not need AWS API access, or restrict permissions to the minimum required.
      owner: IT Operations
      addresses: Bedrock AgentCore Code Interpreter
      evidence: Remove the execution role when the Code Interpreter does not need AWS API access. Otherwise restrict it to the minimum required permissions.
---

## Overview

Elastic has released a detection rule designed to identify code or shell commands submitted to an Amazon Bedrock AgentCore Code Interpreter that attempt to retrieve IAM execution-role credentials from the microVM metadata service (MMDS) or return AWS temporary credentials in stdout or stderr. An attacker with permission to invoke a Code Interpreter possessing an execution role can retrieve the role credentials and reuse them outside AgentCore, potentially elevating their privileges to match the attached role.

## Attack Chain

- An actor invokes an Amazon Bedrock AgentCore Code Interpreter session.
- The actor submits code or shell commands targeting the microVM metadata service IP addresses or token/credential paths.
- The code queries the local MMDS endpoint (`169.254.169.254` or `fd00:ec2::254`) or checks for IAM role metadata and security credentials.
- The Code Interpreter captures response output containing temporary AWS credentials (`AccessKeyId`, `SecretAccessKey`, and session tokens).
- The actor extracts the returned temporary credentials to perform follow-on API calls and actions using the attached IAM execution role.

## Impact

An attacker who successfully retrieves execution-role credentials from the microVM metadata service can reuse them externally, leading to unauthorized resource access, privilege escalation within the AWS environment, and potential compromise of services managed by the compromised role.

## Recommendation

- Deploy version 1.5.0 or later of the Amazon Bedrock AgentCore integration and enable `code_interpreter_application_logs` data stream collection.
- Enable CloudTrail data events for Code Interpreter custom resources to ensure caller attribution and monitor for subsequent API activity.
- Review `process.command_line`, `aws.bedrock_agentcore.code_interpreter.request_payload.code`, stdout, and stderr to determine how credentials were requested and whether sandbox execution returned them.
- Stop affected sessions and revoke active sessions for the attached execution role immediately if credential theft is confirmed.
