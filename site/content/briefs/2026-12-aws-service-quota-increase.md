---
brief_id: brief-2026-12-17-aws-service-quota-increase
event_id: brief-2026-12-17-aws-service-quota-increase
revision: 1
activity_at: "2026-12-17T01:28:43Z"
title: AWS Service Quota Increase Requested by Rare Identity
slug: 2026-12-aws-service-quota-increase
description: This rule detects the first time an AWS identity requests a service quota increase via the AWS Service Quotas API within a 7-day history window.
date: "2026-12-17T01:28:43Z"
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
vendors:
  - Amazon
products:
  - AWS
affected_os:
  - Cloud
mitre_ttps:
  - tactic_id: TA0042
    tactic_name: Resource Development
    technique_id: T1583
    technique_name: Acquire Infrastructure
    evidence: An adversary who obtains AWS credentials may request quota increases as infrastructure preparation for large-scale cryptomining, DDoS amplification, phishing campaigns, or data exfiltration operations that require compute or network resources beyond the account's current limits.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/resource_development_service_quota_increase_by_rare_identity.toml
  - https://docs.aws.amazon.com/servicequotas/2019-06-24/apireference/API_RequestServiceQuotaIncrease.html
  - https://www.rapid7.com/blog/post/dr-threat-actors-aws-workmail-phishing-campaigns/
rules:
  - title: AWS Service Quota Increase Requested by Rare Identity
    description: Detects the first time an AWS identity requests a service quota increase via the AWS Service Quotas API within a 7-day history window.
    platform: sigma
    severity: medium
    tactics:
      - resource_development
    techniques:
      - T1583
    data_sources:
      - cloudtrail
      - aws
rules_count: 1
---

## Overview
This detection identifies the first time an AWS identity requests a service quota increase via the AWS Service Quotas API within a 7-day window. Service quota increases are submitted to AWS Support and, when approved, raise limits on resources such as EC2 instances, Lambda concurrency, and VPC resources. Adversaries who obtain AWS credentials may request these increases as infrastructure preparation for activities such as cryptomining, DDoS amplification, phishing campaigns, or data exfiltration.

## Attack Chain
- Resource Development: The adversary uses the compromised identity to request a service quota increase via the `RequestServiceQuotaIncrease` API to scale operations beyond default account limits.

## Impact
Successful quota increases enable attackers to bypass default limits, facilitating large-scale abuse of cloud services.

## Recommendation
- Monitor AWS CloudTrail logs for `RequestServiceQuotaIncrease` events.
- Validate requests against documented infrastructure projects or capacity planning efforts.
- Apply an SCP to restrict `servicequotas:RequestServiceQuotaIncrease` to approved roles.
- If an unauthorized request is identified, revoke sessions for the requesting identity and submit a cancellation request to AWS Support.
