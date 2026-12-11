---
brief_id: brief-2026-12-08-aws-lambda-libreoffice-rce
event_id: brief-2026-12-08-aws-lambda-libreoffice-rce
revision: 1
activity_at: "2026-12-08T05:50:22Z"
title: '@shelf/aws-lambda-libreoffice: OS command injection'
slug: 2026-12-aws-lambda-libreoffice-rce
description: The npm package @shelf/aws-lambda-libreoffice versions 8.0.5 and earlier are vulnerable to OS command injection due to unsafe execution of external processes.
date: "2026-12-08T05:50:22Z"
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
vendors:
  - shelf
products:
  - '@shelf/aws-lambda-libreoffice'
product_versions:
  - product: '@shelf/aws-lambda-libreoffice'
    range: <= 8.0.5
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: The exported convertTo(filename, format) passes both arguments into a shell command string executed via child_process.exec without escaping, so an application that lets untrusted input reach either argument allows arbitrary command execution.
    confidence_band: high
references:
  - https://seclists.org/oss-sec/2026/q4/1027
action_plan:
  priority: elevated
  owners:
    - SOC
    - Application Security
  immediate_actions:
    - action: Inventory all services using @shelf/aws-lambda-libreoffice and implement input validation on parameters passed to convertTo
      owner: Application Security
      due: 48h
      evidence: The exported convertTo(filename, format) passes both arguments into a shell command string executed via child_process.exec without escaping.
  hunt_leads:
    - lead: Search AWS CloudWatch or application logs for Lambda function inputs or execution failures related to the convertTo function that contain shell metacharacters (e.g., ;, &, |, $()).
      technique_id: T1059
      data_needed:
        - Application logs
        - AWS Lambda execution logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The package fails to sanitize or escape arguments passed to the shell command, allowing an attacker who can influence these inputs to execute arbitrary commands.
  mitigation_plan:
    - priority: immediate
      action: Ensure all inputs passed to convertTo are strictly validated against an allowlist before processing.
      owner: Application Security
      addresses: '@shelf/aws-lambda-libreoffice (<= 8.0.5)'
      evidence: OS command injection vulnerability (CWE-78) in the npm package @shelf/aws-lambda-libreoffice.
---

## Overview

The npm package @shelf/aws-lambda-libreoffice, in versions up to and including 8.0.5, contains an OS command injection vulnerability (CWE-78). The exported convertTo(filename, format) function insecurely passes user-provided input directly to the shell via child_process.exec without adequate sanitization or escaping. This allows an attacker who controls the filename or format arguments to execute arbitrary commands within the AWS Lambda environment. As of 2026-12-08, no fixed version has been released.

## Impact

Successful exploitation allows for arbitrary code execution within the context of the AWS Lambda function. Depending on the function's permissions, this could lead to unauthorized access to cloud resources, exfiltration of sensitive data, or manipulation of the application's runtime environment.

## Recommendation

1. Inventory all internal applications and projects that utilize the @shelf/aws-lambda-libreoffice package.
2. Implement strict input validation and sanitization for any data passed to the convertTo function as a temporary mitigation until a patch is released.
3. Monitor the package repository for the release of version 8.0.6 or higher and update immediately upon availability.
4. Apply the principle of least privilege to the IAM roles assigned to AWS Lambda functions using this package to limit the potential impact of a successful command injection.
