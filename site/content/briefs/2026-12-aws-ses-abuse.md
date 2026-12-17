---
brief_id: brief-2026-12-17-aws-ses-abuse
event_id: brief-2026-12-17-aws-ses-abuse
revision: 1
activity_at: "2026-12-17T01:28:47Z"
title: 'Amazon SES: Unauthorized account-level email sending enabled'
slug: 2026-12-aws-ses-abuse
description: Threat actors with compromised AWS credentials may re-enable Amazon SES account-level email sending to restore paused sending capabilities for use in malicious phishing infrastructure.
date: "2026-12-17T01:28:47Z"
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
  likelihood: likely
tags:
  - cloud
  - aws
  - ses
  - resource-development
vendors:
  - Amazon
products:
  - Simple Email Service
mitre_ttps:
  - tactic_id: TA0042
    tactic_name: Resource Development
    technique_id: T1608
    technique_name: Stage Capabilities
    evidence: An attacker who compromises an AWS account may re-enable sending to restore a paused capability as part of phishing infrastructure setup, allowing bulk email under the victim organization's trusted sending domain.
    confidence_band: high
references:
  - https://docs.aws.amazon.com/ses/latest/APIReference/API_UpdateAccountSendingEnabled.html
  - https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_PutAccountSendingAttributes.html
  - https://permiso.io/blog/s/aws-ses-pionage-detecting-ses-abuse/
  - https://www.rapid7.com/blog/post/dr-threat-actors-aws-workmail-phishing-campaigns/
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/resource_development_ses_account_sending_enabled.toml
action_plan:
  priority: elevated
  owners:
    - SOC
    - Cloud Security
  immediate_actions:
    - action: Implement monitoring for ses:UpdateAccountSendingEnabled and ses:PutAccountSendingAttributes in AWS CloudTrail for the management-plane.
      owner: Detection Engineering
      due: 48h
      evidence: Rule defined in the source provides query logic for these specific APIs.
  hunt_leads:
    - lead: Identify identities that recently re-enabled SES sending and audit their recent activity for privilege escalation or unauthorized identity verification.
      technique_id: T1608
      data_needed:
        - aws.cloudtrail.user_identity.arn
        - event.action
        - request_parameters
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: 'Query CloudTrail for co-occurring events from the same identity: IAM privilege escalation, SES identity creation, or SES template manipulation.'
---

## Overview

Threat actors who compromise an AWS account may attempt to restore or enable email sending capabilities within Amazon Simple Email Service (SES). By invoking the v1 API UpdateAccountSendingEnabled or the v2 API PutAccountSendingAttributes with the sending enabled parameter set to true, an attacker can bypass administrative or automated pauses previously placed on the account. Neither API can circumvent restrictions imposed directly by AWS, but both allow attackers to utilize the victim organization's trusted sending domain for unauthorized bulk email operations.

## Impact

Unauthorized enabling of SES account-level sending facilitates the creation of infrastructure for phishing campaigns, leveraging the organization's reputation to deliver malicious emails from trusted, legitimate domains.

## Recommendation

- Monitor CloudTrail logs for calls to ses:UpdateAccountSendingEnabled and ses:PutAccountSendingAttributes where the request parameters indicate enablement.
- Investigate the identity associated with these API calls to determine if they are authorized personnel or associated with anomalous service accounts.
- Establish a change management review process for SES configuration changes, as these operations are rare in normal business environments.
- If unauthorized activity is detected, immediately disable SES sending for the account and revoke the credentials of the compromised identity.
