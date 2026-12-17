---
brief_id: brief-2026-12-17-aws-saml-provider-update
event_id: brief-2026-12-17-aws-saml-provider-update
revision: 1
activity_at: "2026-12-17T01:28:39Z"
title: 'AWS IAM: SAML provider update detection'
slug: 2026-12-aws-saml-provider-update
description: Administrative modification of AWS IAM SAML provider metadata or certificates may be used to manipulate trust relationships, escalate privileges, or establish persistent access.
date: "2026-12-17T01:28:39Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: roughly even chance
qa_status:
  verdict: pass
tags:
  - cloud
  - aws
  - iam
  - privilege-escalation
  - identity-management
vendors:
  - Amazon
products:
  - AWS IAM
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1484
    technique_name: Domain or Tenant Policy Modification
    subtechnique_id: T1484.002
    subtechnique_name: Trust Modification
    evidence: Adversaries with administrative access may modify a SAML provider's metadata or certificate to redirect authentication flows, enable unauthorized federation, or escalate privileges through identity trust manipulation.
    confidence_band: high
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1484
    technique_name: Domain or Tenant Policy Modification
    subtechnique_id: T1484.002
    subtechnique_name: Trust Modification
    evidence: Because SAML providers underpin single sign-on (SSO) access for users and applications, unauthorized modifications may allow persistent or covert access even after credentials are revoked.
    confidence_band: high
references:
  - https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateSAMLProvider.html
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/privilege_escalation_iam_saml_provider_updated.toml
rules:
  - title: Detect AWS IAM SAML Provider Updates
    description: Detects successful UpdateSAMLProvider API calls in AWS CloudTrail logs to identify potential unauthorized modifications to SAML trust relationships.
    platform: sigma
    severity: medium
    tactics:
      - privilege_escalation
    techniques:
      - T1484.002
    data_sources:
      - cloud
      - aws.cloudtrail
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Cloud Security Team
  immediate_actions:
    - action: Audit current IAM SAML provider configurations using aws iam get-saml-provider to verify integrity.
      owner: Cloud Security Team
      due: 48h
      evidence: Retrieve the current SAML provider configuration using the AWS CLI and compare it with the previous known-good state.
  hunt_leads:
    - lead: Investigate unusual AssumeRoleWithSAML or GetFederationToken activity occurring immediately after an UpdateSAMLProvider event.
      technique_id: T1484.002
      data_needed:
        - CloudTrail Management Events
        - AssumeRoleWithSAML API logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Search for follow-up logins (AssumeRoleWithSAML) or STS tokens issued shortly after the update - this could indicate immediate exploitation of the new configuration.
  mitigation_plan:
    - priority: short_term
      action: Restrict iam:UpdateSAMLProvider permissions to a limited set of administrative roles using IAM policies.
      owner: Identity and Access Management
      addresses: Privilege Escalation
      evidence: Limit permissions to modify SAML providers to a dedicated identity management role.
---

## Overview

Adversaries with administrative access may modify AWS IAM SAML provider configurations to redirect authentication flows or gain persistent, unauthorized access. By updating the SAML metadata document or signing certificate, an attacker can manipulate federated identity trust relationships, potentially bypassing credential revocation. Monitoring the UpdateSAMLProvider API is essential to identify unauthorized changes to federated trust.

## Impact

Unauthorized modifications can enable persistent or covert access to AWS resources, facilitate identity trust manipulation, or allow an attacker to redirect authentication traffic through a compromised identity provider.

## Recommendation

- Deploy the provided detection logic to monitor all successful UpdateSAMLProvider API events.
- Establish a baseline of authorized administrative activity and CI/CD pipeline behaviors for SAML configuration changes.
- Restrict the iam:UpdateSAMLProvider permission to a dedicated, highly privileged identity management role.
- Perform regular audits of SAML metadata documents and certificates to detect unauthorized modifications.
