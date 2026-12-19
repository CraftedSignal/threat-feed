---
brief_id: brief-2026-12-17-aws-saml-provider-update
event_id: brief-2026-12-17-aws-saml-provider-update
revision: 2
activity_at: "2026-12-19T09:41:43Z"
revision_history:
  - revision: 2
    at: "2026-12-19T09:41:43Z"
    checksum: sha256:bd0bb42c0ee6e3d0669b2f4b12ffafb802fb169518fec9f96a16ba9cb241cc6a
    summary: added coverage for AWS IAM +1 products
    changed_fields:
      - action_plan
      - affected_products
      - lastmod
      - references
      - tags
      - ttps
      - updates
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/persistence_identitycenter_permission_set_session_creates_persistent_iam_credential.toml
title: 'AWS IAM: SAML provider update detection'
slug: 2026-12-aws-saml-provider-update
description: Administrative modification of AWS IAM SAML provider metadata or certificates may be used to manipulate trust relationships, escalate privileges, or establish persistent access.
date: "2026-12-17T01:28:39Z"
lastmod: "2026-12-19T09:36:20Z"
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
  - Persistence
vendors:
  - Amazon
products:
  - AWS IAM
  - AWS IAM Identity Center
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
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1098
    technique_name: Account Manipulation
    subtechnique_id: T1098.001
    subtechnique_name: Additional Cloud Credentials
    evidence: 'Detects an IAM Identity Center permission-set session creating a durable IAM credential: an access key, a console login profile, or a service-specific credential.'
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1136
    technique_name: Create Account
    subtechnique_id: T1136.003
    subtechnique_name: Cloud Account
    evidence: A session that mints one has converted temporary federated access into standalone persistence outside the identity system that granted it.
    confidence_band: high
references:
  - https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateSAMLProvider.html
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/privilege_escalation_iam_saml_provider_updated.toml
  - https://docs.aws.amazon.com/singlesignon/latest/userguide/permissionsetsconcept.html
  - https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html
  - https://securitylabs.datadoghq.com/articles/tales-from-the-cloud-trenches-the-attacker-doth-persist-too-much/
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/persistence_identitycenter_permission_set_session_creates_persistent_iam_credential.toml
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
    - Cloud Security
  immediate_actions:
    - action: Audit current IAM SAML provider configurations using aws iam get-saml-provider to verify integrity.
      owner: Cloud Security Team
      due: 48h
      evidence: Retrieve the current SAML provider configuration using the AWS CLI and compare it with the previous known-good state.
    - action: Deploy monitoring for IAM credential creation events originating from AWS Identity Center sessions.
      owner: Detection Engineering
      due: 48h
      evidence: Detection rule documentation for AWS Identity Center Session Created Long-Lived IAM Credential.
    - action: Review existing long-lived access keys and login profiles to identify non-compliant service accounts.
      owner: Cloud Security
      due: 7d
      evidence: Remediation guidance in the source rule documentation.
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
    - lead: Identify users with both programmatic access keys and console login profiles created within the same timeframe, indicating high-privilege persistence.
      technique_id: T1098.001
      data_needed:
        - AWS CloudTrail events (CreateAccessKey, CreateLoginProfile)
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Both appearing on one user is a strong signal of deliberate persistence rather than a single administrative task.
  mitigation_plan:
    - priority: short_term
      action: Restrict iam:UpdateSAMLProvider permissions to a limited set of administrative roles using IAM policies.
      owner: Identity and Access Management
      addresses: Privilege Escalation
      evidence: Limit permissions to modify SAML providers to a dedicated identity management role.
updates:
  - at: "2026-12-19T09:36:20Z"
    level: L1
    summary: added coverage for AWS IAM +1 products
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/persistence_identitycenter_permission_set_session_creates_persistent_iam_credential.toml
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
