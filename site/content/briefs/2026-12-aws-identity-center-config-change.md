---
brief_id: brief-2026-12-15-aws-identity-center-config-change
event_id: brief-2026-12-15-aws-identity-center-config-change
revision: 3
activity_at: "2026-12-22T10:36:21Z"
revision_history:
  - revision: 2
    at: "2026-12-21T10:23:18Z"
    checksum: sha256:cbe155d1d65d093949d41437782b297501c8ee9b25395ee01d7d6db44dc06554
    summary: added coverage for AWS IAM Identity Center
    changed_fields:
      - action_plan
      - lastmod
      - references
      - tags
      - ttps
      - updates
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/privilege_escalation_identitycenter_own_customer_policy_admin_version.toml
  - revision: 3
    at: "2026-12-22T10:36:21Z"
    checksum: sha256:6ec238a925ccba01681912bb91d1276e1d24f4af34d2ed1263f194ba1045908a
    summary: added coverage for AWS IAM Identity Center
    changed_fields:
      - action_plan
      - lastmod
      - references
      - tags
      - updates
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/privilege_escalation_identitycenter_revoked_user_bypasses_assignment_for_credentials.toml
title: AWS Identity Center Identity Source Changed
slug: 2026-12-aws-identity-center-config-change
description: This rule detects configuration changes to the external identity provider trust of an AWS IAM Identity Center directory, which could facilitate unauthorized authentication.
date: "2026-12-15T17:32:39Z"
lastmod: "2026-12-22T10:35:53Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Detection logic confirmed against AWS API reference.
tags:
  - 'Domain: Cloud'
  - 'Platform: AWS'
  - 'Data Source: AWS'
  - 'Data Source: Amazon Web Services'
  - 'Data Source: AWS CloudTrail'
  - 'Service: AWS IAM Identity Center'
  - 'Tactic: Persistence'
  - 'Tactic: Defense Evasion'
  - 'Rule Type: Custom Query (KQL)'
  - 'Use Case: Identity and Access Audit'
  - 'Use Case: Threat Detection'
  - cloud
  - aws
  - privilege-escalation
  - defense-evasion
  - Privilege Escalation
  - AWS IAM Identity Center
  - Threat Detection
  - IAM Identity Center
  - Defense Evasion
  - identity-center
vendors:
  - Amazon
products:
  - AWS IAM Identity Center
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1556
    technique_name: Modify Authentication Process
    subtechnique_id: T1556.007
    subtechnique_name: Hybrid Identity
    evidence: When an external identity provider is the identity source, Identity Center accepts any assertion that provider signs, and the signing certificate is the entirety of that trust.
    confidence_band: high
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1484
    technique_name: Domain or Tenant Policy Modification
    subtechnique_id: T1484.002
    subtechnique_name: Trust Modification
    evidence: Importing an attacker-held certificate therefore allows authentication as any user in the directory, with no change to any Identity Store user, group, permission set or assignment.
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1098
    technique_name: Account Manipulation
    subtechnique_id: T1098.001
    subtechnique_name: Additional Cloud Credentials
    evidence: Creating an additional tenant or token therefore establishes a durable identity-management channel outside the Identity Center entitlement model and is the precondition for SCIM-driven privileged group changes and attribute rebinding.
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1098
    technique_name: Account Manipulation
    evidence: An actor can manipulate session tags which permission-set policies consume, satisfying conditions without altering policy documents.
    confidence_band: high
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1484
    technique_name: Domain or Tenant Policy Modification
    evidence: Repointing an existing attribute at a different identity-source path changes the tag value for all sessions without altering a single policy document.
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1098
    technique_name: Account Manipulation
    subtechnique_id: T1098.001
    subtechnique_name: Additional Cloud Credentials
    evidence: Detects an IAM Identity Center user enabling the sso:account:access scope on an application for their own token subject.
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1098
    technique_name: Account Manipulation
    subtechnique_id: T1098.003
    subtechnique_name: Additional Cloud Roles
    evidence: Detects an inline policy containing an explicit Deny statement being removed from an IAM Identity Center permission set by a principal other than the one that set it.
    confidence_band: high
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1562
    technique_name: Impair Defenses
    evidence: The requirement is what separates removing a guardrail from removing an ordinary Allow policy, which is not an escalation.
    confidence_band: high
references:
  - https://docs.aws.amazon.com/service-authorization/latest/reference/list_sso-directory.html
  - https://docs.aws.amazon.com/singlesignon/latest/userguide/manage-your-identity-source-idp.html
  - https://docs.aws.amazon.com/singlesignon/latest/userguide/logging-using-cloudtrail.html
  - https://aws.amazon.com/blogs/security/unauthorized-tactic-spotlight-initial-access-through-a-third-party-identity-provider/
  - https://www.elastic.co/docs/reference/integrations/aws/cloudtrail
  - https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/persistence_identitycenter_identity_source_changed.toml
  - https://docs.aws.amazon.com/singlesignon/latest/userguide/scim-logging-using-cloudtrail.html
  - https://docs.aws.amazon.com/singlesignon/latest/userguide/provision-automatically.html
  - https://docs.aws.amazon.com/singlesignon/latest/userguide/rotate-token.html
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/persistence_identitycenter_scim_provisioning_token_created.toml
  - https://docs.aws.amazon.com/singlesignon/latest/userguide/attributesforaccesscontrol.html
  - https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_UpdateInstanceAccessControlAttributeConfiguration.html
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/privilege_escalation_identitycenter_access_control_attribute_mapping_changed.toml
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/privilege_escalation_identitycenter_account_access_scope_self_granted_and_used.toml
  - https://awsteele.com/blog/2026/07/01/apps-can-now-impersonate-human-access-to-aws-via-iam-identity-center.html
  - https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_PutApplicationAccessScope.html
  - https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_DeleteInlinePolicyFromPermissionSet.html
  - https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_ProvisionPermissionSet.html
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/privilege_escalation_identitycenter_deny_policy_removed_by_another_principal.toml
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/privilege_escalation_identitycenter_own_customer_policy_admin_version.toml
  - https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreatePolicyVersion.html
  - https://docs.aws.amazon.com/IAM/latest/APIReference/API_SetDefaultPolicyVersion.html
  - https://www.cloudquery.io/blog/aws-priv-esc-identity-center
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/privilege_escalation_identitycenter_identity_binding_attribute_changed.toml
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/privilege_escalation_identitycenter_own_inline_admin_policy_provisioned.toml
  - https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_PutInlinePolicyToPermissionSet.html
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/privilege_escalation_identitycenter_revoked_user_bypasses_assignment_for_credentials.toml
  - https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_PutApplicationAssignmentConfiguration.html
  - https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_CreateTokenWithIAM.html
rules:
  - title: AWS Identity Center Identity Source Changed
    description: 'Detects a change to the external identity provider trust of an IAM Identity Center directory: importing or deleting an identity provider signing certificate, or creating, updating, enabling or disabling the external identity provider configuration itself.'
    platform: sigma
    severity: high
    tactics:
      - defense-evasion
      - persistence
    techniques:
      - T1484
      - T1484.002
      - T1556
      - T1556.007
    data_sources:
      - webserver
  - title: AWS Identity Center SCIM Provisioning Token Created
    description: Detects successful creation of an IAM Identity Center SCIM provisioning tenant or bearer token via CloudTrail logs.
    platform: sigma
    severity: medium
    tactics:
      - persistence
    techniques:
      - T1098.001
    data_sources:
      - webserver
      - aws.cloudtrail
  - title: Detect AWS Identity Center ABAC Attribute Mapping Changes
    description: Detects the creation, modification, or deletion of IAM Identity Center access-control attribute configurations, which can be leveraged to manipulate ABAC policy outcomes.
    platform: sigma
    severity: medium
    tactics:
      - privilege_escalation
    techniques:
      - T1098
      - T1484
    data_sources:
      - webserver
      - aws.cloudtrail
rules_count: 3
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy detection rule for Identity Center attribute configuration changes.
      owner: Detection Engineering
      due: 48h
      evidence: The rule provides visibility into rare and security-sensitive configuration changes.
    - action: Review CloudTrail logs for past 30 days for unauthorized ABAC modifications.
      owner: SOC
      due: 24h
      evidence: Configuration changes to ABAC are rare and warrant retrospective audit.
    - action: Deploy the ES|QL detection rule 6777528e-5de4-5719-81ae-5c0dafa31d80 to identify instances of self-granted access.
      owner: Detection Engineering
      due: 48h
    - action: Review existing application access scope assignments to identify any unintended 'sso:account:access' privileges.
      owner: SOC
      due: 72h
    - action: Implement the ES|QL detection query in the production environment to identify unauthorized guardrail removal.
      owner: Detection Engineering
      due: 48h
      evidence: The provided ES|QL query in the source content.
    - action: Enable and tune the Elastic detection rule a55b5dfa-5e31-5bb0-839a-cc781869a2f1 to identify unauthorized policy modifications by SSO roles.
      owner: Detection Engineering
    - action: Deploy the ES|QL detection rule for IAM Identity Center privilege escalation to monitor for self-granted admin policies.
      owner: Detection Engineering
      due: 48h
      evidence: Source content provides the full ES|QL rule logic.
    - action: Review CloudTrail logs for PutInlinePolicyToPermissionSet followed by CreateUser from the same identity session.
      owner: SOC
      due: 24h
      evidence: Source investigation guide highlights this as the primary investigation step.
    - action: Implement the ES|QL detection rule in the SIEM to identify potential revocation bypasses.
      owner: Detection Engineering
      due: 48h
      evidence: Rule ID 303b9036-68fd-5e42-8fdb-4108a39de607
  hunt_leads:
    - lead: Investigate sessions following configuration changes for signs of privilege escalation.
      technique_id: T1098
      data_needed:
        - AssumeRoleWithSAML
        - GetRoleCredentials
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: 'Review sessions established after the change: pivot to AssumeRoleWithSAML and GetRoleCredentials for the window following the change and inspect what those sessions reached.'
    - lead: Investigate 'PutApplicationAccessScope' events followed by 'GetRoleCredentials' using identical Identity Center credential IDs where the actor and subject are the same.
      technique_id: T1098.001
      data_needed:
        - AWS CloudTrail logs containing Identity Center API calls.
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Scope enablement by a separate administrator during ordinary application onboarding does not match, because the rule requires the subject that receives the token to be the same identity that enabled the scope.
    - lead: Identify principals frequently modifying inline policies in Identity Center and correlate with unauthorized account access.
      technique_id: T1098.003
      data_needed:
        - 'AWS CloudTrail events: PutInlinePolicyToPermissionSet, DeleteInlinePolicyFromPermissionSet, ProvisionPermissionSet'
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The rule detects removal of an inline Deny only.
    - lead: Search CloudTrail logs for SetDefaultPolicyVersion or CreatePolicyVersion events initiated by roles containing 'AWSReservedSSO' in their ARN.
      technique_id: T1098.003
      data_needed:
        - AWS CloudTrail Management Events
      priority: high
      confidence: high
      disposition: hunt_now
    - lead: Review CloudTrail logs for GetRoleCredentials events occurring shortly after a DeleteApplicationAssignment event for the same user.
      technique_id: T1098
      data_needed:
        - AWS CloudTrail management events
        - identitystore:UserId
        - identitycenter:CredentialId
      priority: medium
      confidence: high
      disposition: convert_to_detection
      evidence: Rule description documenting the correlation between revocation, token issuance, and credential retrieval.
  mitigation_plan:
    - priority: immediate
      action: Restrict sso:UpdateInstanceAccessControlAttributeConfiguration to authorized administrators.
      owner: IT Operations
      addresses: Unauthorized ABAC modification
      evidence: Restrict sso:UpdateInstanceAccessControlAttributeConfiguration to a change-managed identity.
    - priority: immediate
      action: Audit and restrict IAM permissions to prevent unauthorized users from modifying ApplicationAccessScopes.
      owner: IT Operations
      addresses: AWS IAM Identity Center
    - priority: short_term
      action: Restrict permissions for PutInlinePolicyToPermissionSet in production environments to ensure only authorized service principals can modify permission sets.
      owner: IT Operations
      addresses: AWS IAM Identity Center
      evidence: The threat relies on the capability to modify inline policies on permission sets.
updates:
  - at: "2026-12-20T15:08:50Z"
    level: L1
    summary: added coverage for AWS IAM Identity Center
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/privilege_escalation_identitycenter_account_access_scope_self_granted_and_used.toml
  - at: "2026-12-21T10:11:17Z"
    level: L1
    summary: added coverage for AWS IAM Identity Center
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/privilege_escalation_identitycenter_deny_policy_removed_by_another_principal.toml
  - at: "2026-12-21T10:22:42Z"
    level: L1
    summary: added coverage for AWS IAM Identity Center
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/privilege_escalation_identitycenter_own_customer_policy_admin_version.toml
  - at: "2026-12-22T10:35:52Z"
    level: L1
    summary: added coverage for AWS IAM Identity Center
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/privilege_escalation_identitycenter_own_inline_admin_policy_provisioned.toml
  - at: "2026-12-22T10:35:53Z"
    level: L1
    summary: added coverage for AWS IAM Identity Center
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/privilege_escalation_identitycenter_revoked_user_bypasses_assignment_for_credentials.toml
---

## Overview
Detects a change to the external identity provider trust of an IAM Identity Center directory: importing or deleting an identity provider signing certificate, or creating, updating, enabling, or disabling the external identity provider configuration itself. When an external identity provider is the identity source, Identity Center accepts any assertion that provider signs, and the signing certificate is the entirety of that trust.

## Attack Chain
An attacker who imports an attacker-held certificate can authenticate as any user in the directory without touching a single Identity Store object and without satisfying the multi-factor requirements the real provider enforces. Disabling the external provider is a complementary move, falling authentication back to the Identity Center directory.

## Impact
Importing an attacker-held certificate allows authentication as any user in the directory, with no change to any Identity Store user, group, permission set, or assignment.

## Recommendation
- Verify all ImportExternalIdPCertificate and configuration update events against approved change management records.
- If an unauthorized change is detected, remove the unrecognized certificate, re-import the legitimate one, and revoke active Identity Center sessions.
- Note that role credentials already issued from a forged session remain valid until they expire and must be revoked separately.
