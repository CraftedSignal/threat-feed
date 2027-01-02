---
brief_id: brief-2026-09-26-cve-2026-85984
event_id: brief-2026-09-26-cve-2026-85984
revision: 3
activity_at: "2027-01-02T03:08:45Z"
revision_history:
  - revision: 2
    at: "2027-01-02T03:08:45Z"
    checksum: sha256:dcbd4213cb455cb3d57d1d7af96b197c81a5d60dcf4d256017d15a168c1dd2ed
    summary: 'added detection rule: Detects CVE-2026-85984 miniOrange OTP Login Authentication Bypass'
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
      - rules
      - summary
      - tags
      - title
      - ttps
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-MURREZ-CVE-2026-85984&utm_source=rss&utm_medium=rss
  - revision: 3
    at: "2027-01-02T04:33:27Z"
    checksum: sha256:bf4fc801555d6776eedfe86cc12f4eb7390627a08e4a5f656d32a12c95a42245
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'miniOrange OTP Login, Verification and SMS Notifications: Authentication Bypass (CVE-2026-85984)'
slug: 2026-09-miniorange-bypass
description: The miniOrange OTP Login, Verification and SMS Notifications plugin for WordPress versions 5.5.5 and earlier is vulnerable to an unauthenticated authentication bypass via the mo_wp_login_intent parameter, allowing attackers to hijack administrator accounts when specific plugin options are enabled.
date: "2026-09-26T19:00:02Z"
lastmod: "2027-01-02T03:07:33Z"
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
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Verified against NVD metadata
cpes:
  - cpe:2.3:a:cyberlord92:miniorange_otp_login\,_verification_and_sms_notifications:*:*:*:*:*:wordpress:*:*
  - cpe:2.3:a:miniorange:otp_login_verification_and_sms_notifications:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-MURREZ-CVE-2026-85984&utm_source=rss&utm_medium=rss
tags:
  - wordpress
  - authentication-bypass
  - cve-2026-85984
  - plugin
  - cve
  - rce
vendors:
  - cyberlord92
  - miniOrange
products:
  - miniOrange OTP Login, Verification and SMS Notifications
  - OTP Login, Verification and SMS Notifications
product_versions:
  - product: miniOrange OTP Login, Verification and SMS Notifications
    range: <= 5.5.5
  - product: OTP Login, Verification and SMS Notifications
    range: <= 5.5.5
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1550.001
    technique_name: Application Access Token
    subtechnique_id: T1550.001
    subtechnique_name: Application Access Token
    evidence: This makes it possible for unauthenticated attackers to log in as any existing administrator account by supplying only a known username and an empty password alongside mo_wp_login_intent=otp, with no password or OTP verification required.
    confidence_band: high
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: The miniOrange OTP Login, Verification and SMS Notifications plugin for WordPress is vulnerable to Authentication Bypass via the mo_wp_login_intent parameter in all versions up to, and including, 5.5.5.
    confidence_band: high
cves:
  - id: CVE-2026-85984
    cvss: 9.8
    epss: 0.01076
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-85984
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-MURREZ-CVE-2026-85984&utm_source=rss&utm_medium=rss
  - https://cveawg.mitre.org/api/cve/CVE-2026-85984
  - https://pocbit.org/pocs/cve-2026-85984
rules:
  - title: Detects CVE-2026-85984 miniOrange OTP Login Authentication Bypass
    description: Detects exploitation attempts against CVE-2026-85984 in the miniOrange OTP Verification WordPress plugin, where unauthenticated users send a request to wp-login.php with the mo_wp_login_intent=otp parameter to bypass authentication.
    platform: sigma
    severity: critical
    tactics:
      - initial_access
    techniques:
      - T1078
    data_sources:
      - webserver
rules_count: 1
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
    - Detection Engineering
  immediate_actions:
    - action: Patch miniOrange OTP plugin to version 5.5.6 or later
      owner: IT Operations
      due: 24h
      evidence: Plugin vulnerable in versions <= 5.5.5
    - action: Monitor web logs for 'mo_wp_login_intent=otp' strings
      owner: SOC
      due: immediate
      evidence: Exploit requires submitting this specific parameter
    - action: Upgrade miniOrange OTP Login, Verification and SMS Notifications plugin to version 5.5.6 or later on all WordPress instances.
      owner: IT Operations
      due: 24h
      evidence: 'Fix: 5.5.6+ (Wordfence CNA, finder Supakiad S. / m3ez).'
  hunt_leads:
    - lead: Hunt for HTTP requests to wp-login.php containing the parameter mo_wp_login_intent=otp combined with an empty password value.
      technique_id: T1190
      data_needed:
        - Web server access logs
        - HTTP POST parameter logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: 'Attack: wp-login.php with log=<admin_user>, pwd= (empty), mo_wp_login_intent=otp.'
  mitigation_plan:
    - priority: immediate
      action: Disable 'Admin OTP Bypass' setting in plugin configuration
      owner: IT Operations
      addresses: CVE-2026-85984
      evidence: Exploitation is conditional on a site administrator having enabled Admin OTP Bypass
    - priority: immediate
      action: Upgrade miniOrange OTP Login, Verification and SMS Notifications to version 5.5.6 or later.
      owner: IT Operations
      addresses: CVE-2026-85984
      evidence: 'Fix: 5.5.6+'
updates:
  - at: "2027-01-02T03:07:33Z"
    level: L2
    summary: 'added detection rule: Detects CVE-2026-85984 miniOrange OTP Login Authentication Bypass'
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-MURREZ-CVE-2026-85984&utm_source=rss&utm_medium=rss
---

## Overview

The miniOrange OTP Login, Verification and SMS Notifications plugin for WordPress is vulnerable to an unauthenticated authentication bypass identified as CVE-2026-85984, affecting all versions up to and including 5.5.5. The flaw resides in the skip_pass_fallback-enabled configuration branch of the mo_by_pass_login() function, which fails to enforce a password-intent guard. When the unauthenticated and unverified POST parameter mo_wp_login_intent is submitted with the value otp alongside an empty password, the plugin treats administrator role membership alone as sufficient authentication. This causes mo_get_user() to skip wp_authenticate_username_password() and resolve a WordPress user purely through a username lookup.

Exploitation is strictly conditional upon a site administrator having simultaneously enabled four specific plugin options: WP Login OTP, Login with Only OTP, Allow Users to Login with Username and Password, and Admin OTP Bypass. A public exploit tool has been published on Sploitus and GitHub, raising the risk for unpatched instances.

## Attack Chain

- The unauthenticated attacker identifies a vulnerable WordPress target running miniOrange OTP Login, Verification and SMS Notifications <= 5.5.5 where the required admin bypass and OTP settings are concurrently enabled.
- The attacker sends an HTTP POST request to wp-login.php supplying a known administrator username in the log parameter, an empty string in the pwd parameter, and the parameter mo_wp_login_intent=otp.
- The plugin's mo_by_pass_login() function enters the skip_pass_fallback configuration branch.
- The function treats administrator role membership as sufficient authentication and skips wp_authenticate_username_password() validation.
- The mo_get_user() function resolves the target WordPress administrator user purely via a username lookup.
- The attacker obtains an active administrator session and full site compromise without providing any password or completing OTP verification.

## Impact

Unauthenticated attackers can achieve full administrative session hijacking on vulnerable WordPress installations, leading to complete site compromise.

## Recommendation

- Upgrade the miniOrange OTP Login, Verification and SMS Notifications plugin to version 5.5.6 or later immediately.
- Inspect web server access logs and application logs for suspicious POST requests to wp-login.php containing the parameter mo_wp_login_intent=otp alongside empty password fields.
- Audit plugin configuration settings to ensure that insecure combinations of OTP login and admin bypass options are disabled if upgrading is delayed.
