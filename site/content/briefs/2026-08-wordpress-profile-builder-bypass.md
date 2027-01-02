---
brief_id: brief-2026-08-15-wordpress-profile-builder-bypass
event_id: brief-2026-08-15-wordpress-profile-builder-bypass
revision: 3
activity_at: "2027-01-02T07:34:32Z"
revision_history:
  - revision: 2
    at: "2027-01-02T07:34:32Z"
    checksum: sha256:8f8ed56b9ca393576204641d5a3c088127c6f20315adcde760b5b8686f3ba00e
    summary: added coverage for User Profile Builder (<= 3.16.4)
    changed_fields:
      - action_plan
      - affected_products
      - affected_vendors
      - content
      - cpes
      - cves
      - exploitation_evidence
      - has_poc
      - lastmod
      - poc_references
      - priority_score
      - priority_signals
      - references
      - summary
      - tags
      - title
      - ttps
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=66B1B4DE-6A42-5D46-B543-E1494868181F&utm_source=rss&utm_medium=rss
  - revision: 3
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:1a33b6877ee6df08338b8f723a9fd140ce2f3c4a2ce1601c2d36823660148722
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'User Profile Builder Plugin: Authentication bypass via type confusion (CVE-2026-15826)'
slug: 2026-08-wordpress-profile-builder-bypass
description: A public exploit has been published for CVE-2026-15826, an authentication bypass vulnerability in the User Profile Builder WordPress plugin affecting versions up to and including 3.16.4.
date: "2026-08-15T08:17:01Z"
lastmod: "2027-01-02T07:34:02Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:cozmoslabs:user_profile_builder:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=66B1B4DE-6A42-5D46-B543-E1494868181F&utm_source=rss&utm_medium=rss
tags:
  - cve
  - wordpress
  - authentication-bypass
  - plugin
  - exploit
vendors:
  - cozmoslabs
  - WordPress
products:
  - User Profile Builder
product_versions:
  - product: User Profile Builder
    range: <= 3.16.4
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1550.002
    technique_name: Pass the Hash
    subtechnique_id: T1550.002
    subtechnique_name: Pass the Hash
    evidence: This makes it possible for unauthenticated attackers to log in as the site's Administrator account (user ID 1), resulting in full administrative takeover of the site.
    confidence_band: high
cves:
  - id: CVE-2026-15826
    cvss: 9.8
    epss: 0.03911
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-15826
  - https://sploitus.com/exploit?id=66B1B4DE-6A42-5D46-B543-E1494868181F&utm_source=rss&utm_medium=rss
  - https://cveawg.mitre.org/api/cve/CVE-2026-15826
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
    - CTI
  immediate_actions:
    - action: Update User Profile Builder plugin to versions > 3.16.4
      owner: IT Operations
      due: 24h
      evidence: Plugin version 3.16.4 and below are confirmed vulnerable
    - action: Inventory all WordPress installations using User Profile Builder to identify instances running version 3.16.4 or earlier.
      owner: IT Operations
      due: 24h
      evidence: CVE-2026-15826 affects User Profile Builder versions up to and including 3.16.4.
  enrichment_needed:
    - item: CVE-2026-15826 fixed version release
      owner: CTI
      reason: The upstream CNA record does not yet specify the exact patched version number.
      evidence: 'CVE-2026-15826 coverage: unknown: usable remediation is not present in retained CNA evidence.'
  hunt_leads:
    - lead: Hunt for registration requests containing usernames between 61 and 70 characters in length targeting WordPress registration endpoints.
      technique_id: T1190
      data_needed:
        - Web server access logs
        - WordPress application audit logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: When a registration is submitted with a 61-70 character username, WordPress core rejects it with a WP_Error object, triggering the type confusion condition in User Profile Builder.
  mitigation_plan:
    - priority: immediate
      action: Disable user registration features in the plugin until patched
      owner: IT Operations
      addresses: CVE-2026-15826
      evidence: Exploit requires submitting a registration request
    - priority: immediate
      action: Temporarily disable registration functionality in the User Profile Builder plugin until an official vendor patch is available.
      owner: IT Operations
      addresses: CVE-2026-15826
      evidence: Unauthenticated attackers can exploit CVE-2026-15826 to achieve administrative takeover.
  gaps:
    - Lack of upstream vendor remediation version string in current CVE feed.
updates:
  - at: "2027-01-02T07:34:02Z"
    level: L2
    summary: added coverage for User Profile Builder (<= 3.16.4)
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=66B1B4DE-6A42-5D46-B543-E1494868181F&utm_source=rss&utm_medium=rss
---

## Overview

The User Profile Builder plugin for WordPress is vulnerable to Authentication Bypass via Type Confusion in versions up to, and including, 3.16.4. The vulnerability exists because the wppb_log_in_user() function calls absint() on the return value of wp_insert_user() before performing an is_wp_error() check. When a registration is submitted with a 61 to 70 character username, WordPress core rejects it with a WP_Error object, but absint() coerces that object to the integer 1 before the error check can short-circuit execution. This causes the plugin to bind and return a transient-backed autologin nonce tied to user ID 1, enabling unauthenticated attackers to log in as the site Administrator and achieve full administrative takeover. A public exploit or proof of concept has been published on Sploitus, elevating risk for unpatched systems.

## Impact

Successful exploitation results in full administrative takeover of the WordPress site by unauthenticated attackers.

## Recommendation

Inventory all WordPress instances running the User Profile Builder plugin to determine if versions 3.16.4 or earlier are deployed. Monitor web server logs and application logs for registration requests utilizing unusual username lengths between 61 and 70 characters. Prepare to apply vendor updates as soon as a patch addressing CVE-2026-15826 is released, as specific remediation version bounds are currently unstated in retained CVE metadata.
