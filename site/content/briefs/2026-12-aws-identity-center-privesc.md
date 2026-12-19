---
brief_id: brief-2026-12-15-aws-identity-center-privesc
event_id: brief-2026-12-15-aws-identity-center-privesc
revision: 1
activity_at: "2026-12-15T17:33:37Z"
title: 'AWS IAM Identity Center: Privilege escalation via permission boundary removal'
slug: 2026-12-aws-identity-center-privesc
description: An attacker with an AWS IAM Identity Center session can remove a permissions boundary from a permission set and subsequently create an IAM user to achieve elevated access outside the Identity Center model.
date: "2026-12-15T17:33:37Z"
lastmod: "2026-12-19T09:41:07Z"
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
  validation_status: Detection logic sourced from official Elastic detection repository
tags:
  - cloud
  - aws
  - privilege-escalation
  - identity-audit
vendors:
  - Amazon Web Services
products:
  - AWS IAM Identity Center
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1098
    technique_name: Account Manipulation
    subtechnique_id: T1098.003
    subtechnique_name: Additional Cloud Roles
    evidence: Detects an IAM Identity Center permission-set session removing the permissions boundary from a permission set and then creating an IAM user within 30 minutes, with the native session, reserved role, onBehalfOf user and identity-store attribution agreeing across both actions.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/privilege_escalation_identitycenter_own_boundary_removed_and_provisioned.toml
  - https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_DeletePermissionsBoundaryFromPermissionSet.html
  - https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_ProvisionPermissionSet.html
  - https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_PutApplicationAuthenticationMethod.html
  - https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_CreateTokenWithIAM.html
  - https://awsteele.com/blog/2026/07/01/apps-can-now-impersonate-human-access-to-aws-via-iam-identity-center.html
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/privilege_escalation_identitycenter_token_minting_granted_to_unbounded_principal.toml
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
    - Cloud Security
  immediate_actions:
    - action: Deploy ES|QL query from elastic/detection-rules (ID 39641975-8ba6-5704-be14-128f1fd6890d) to monitor CloudTrail logs
      owner: Detection Engineering
      due: 48h
      evidence: Official Elastic detection rule for Identity Center privilege escalation
    - action: Inventory all IAM Identity Center applications and audit IAM authentication methods for unbounded principals (* or cross-account ARNs).
      owner: Cloud Security
      due: 48h
      evidence: The actor policy attached to an application's IAM authentication method names which IAM principals may call sso-oauth:CreateTokenWithIAM.
    - action: Remediate by restricting actor policy principals to specific, trusted role ARNs within the same account.
      owner: IT Operations
      due: 72h
      evidence: Remediate by rewriting the actor policy to name only the specific same-account role ARNs that require token issuance.
  hunt_leads:
    - lead: Identify DeletePermissionsBoundaryFromPermissionSet events performed by sso.amazonaws.com sessions followed by CreateUser events within 30 minutes.
      technique_id: T1098.003
      data_needed:
        - AWS CloudTrail event name
        - aws.cloudtrail.user_identity.arn
        - aws.cloudtrail.user_identity.session_context.session_issuer.arn
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Detection logic documented in Elastic detection rule repository
    - lead: Identify suspicious token minting activity by pivoting from application ARN to sso-oauth:CreateTokenWithIAM CloudTrail events.
      technique_id: T1098.003
      data_needed:
        - AWS CloudTrail Management Events
        - 'event.provider: sso.amazonaws.com'
        - 'event.action: CreateTokenWithIAM'
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Pivot on the reported application ARN to sso-oauth.amazonaws.com CreateTokenWithIAM events, then to GetRoleCredentials and the resulting role sessions.
  mitigation_plan:
    - priority: immediate
      action: Strictly scope actor policies to required principals only.
      owner: Cloud Security
      addresses: AWS IAM Identity Center IAM authentication actor policies
      evidence: Remediate by rewriting the actor policy to name only the specific same-account role ARNs.
updates:
  - at: "2026-12-19T09:41:07Z"
    level: L1
    summary: added coverage for AWS IAM Identity Center
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/privilege_escalation_identitycenter_token_minting_granted_to_unbounded_principal.toml
---

## Overview

AWS IAM Identity Center sessions can be abused to perform privilege escalation by removing a permissions boundary from a permission set and immediately creating a new IAM user. A permissions boundary typically restricts the maximum permissions that can be granted to an IAM principal. By removing this boundary, an attacker can create an IAM user with privileges that exceed the original constraints. This activity is considered a self-escalation pattern when performed by the same session within a 30-minute window.

## Investigation

Detection relies on correlating two distinct CloudTrail events: `DeletePermissionsBoundaryFromPermissionSet` and `CreateUser`. The events must demonstrate shared identity attribution, including matching session ARN, reserved-role issuer, on-behalf-of user, and identity-store ARNs. Investigations should confirm whether the actor had authorized changes and verify if the newly created IAM user was assigned additional policies, login profiles, or access keys.

## Recommendation

- Deploy the provided ES|QL detection logic to monitor for this specific sequence of CloudTrail events.
- Verify the actor's authority for any `DeletePermissionsBoundaryFromPermissionSet` events followed by `CreateUser` within a 30-minute window.
- Ensure your AWS integration version is 7.4.0 or later to capture the required identity attribution fields (on-behalf-of user and identity-store information).
- Review and document the use of permissions boundaries across all high-privilege permission sets in the environment.
