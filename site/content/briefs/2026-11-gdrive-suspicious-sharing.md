---
brief_id: brief-2026-11-29-gdrive-suspicious-sharing
event_id: brief-2026-11-29-gdrive-suspicious-sharing
revision: 1
activity_at: "2026-11-29T02:45:58Z"
title: 'Google Drive: Suspicious file sharing activity detection'
slug: 2026-11-gdrive-suspicious-sharing
description: This analytic identifies potential data exfiltration or account compromise by monitoring Google Drive logs for internal users sharing documents with more than 50 external recipients.
date: "2026-11-29T02:45:58Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "3"
  rating: B3
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Detection logic requires environment-specific domain configuration as noted in the documentation.
vendors:
  - Google
products:
  - Google Drive
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1566
    technique_name: Phishing
    evidence: This analytic identifies suspicious file-sharing activity on Google Drive, where internal users share documents with more than 50 external recipients.
    confidence_band: med
references:
  - https://github.com/splunk/security_content/blob/main/detections/cloud/gdrive_suspicious_file_sharing.yml
  - https://www.splunk.com/en_us/blog/security/investigating-gsuite-phishing-attacks-with-splunk.html
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  hunt_leads:
    - lead: Monitor GSuite Drive change_user_access logs for high-volume external file sharing
      technique_id: T1566
      data_needed:
        - GSuite Drive activity logs
        - Source IP address
        - Target user email addresses
        - Document metadata
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: The following analytic identifies suspicious file-sharing activity on Google Drive, where internal users share documents with more than 50 external recipients.
---

## Overview

This hunting analytic, published by Splunk, monitors GSuite Drive activity to identify anomalous file-sharing patterns. It specifically flags instances where an internal user account shares documents with more than 50 distinct external email addresses, which may indicate data exfiltration or unauthorized access to sensitive information following an account compromise.

## Attack Chain

- T1566: Phishing

## Impact

If confirmed, this activity could lead to unauthorized access to sensitive information, data leaks, and potential compliance violations.

## Recommendation

1. Implement GSuite Drive activity logging to ensure the necessary data is ingested into your SIEM.
2. Configure the analytic by updating the `yourdomain.com` placeholder in the query to match your organization's environment.
3. Investigate alerts by reviewing the source IP address, document titles, and the specific list of external recipients to differentiate between legitimate mass-sharing workflows and malicious activity.
