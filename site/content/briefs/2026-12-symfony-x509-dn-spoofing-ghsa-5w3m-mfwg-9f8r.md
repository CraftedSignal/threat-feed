---
brief_id: brief-2026-12-01-symfony-x509-dn-spoofing-ghsa-5w3m-mfwg-9f8r
event_id: brief-2026-12-01-symfony-x509-dn-spoofing-ghsa-5w3m-mfwg-9f8r
revision: 1
activity_at: "2026-12-01T23:29:56Z"
title: 'Symfony: X509Authenticator and X509AuthenticationListener Distinguished Name spoofing (CVE-2026-118513)'
slug: 2026-12-symfony-x509-dn-spoofing-ghsa-5w3m-mfwg-9f8r
description: Symfony's X509Authenticator and X509AuthenticationListener components contain a vulnerability where improperly parsed Distinguished Names in client certificates allow attackers to spoof user identifiers.
date: "2026-12-01T23:29:56Z"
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
vendors:
  - Symfony
products:
  - symfony/security-http
  - symfony/symfony
product_versions:
  - product: symfony/security-http
    range: < 5.4.56
  - product: symfony/security-http
    range: '>= 6.0.0, < 6.4.50'
  - product: symfony/security-http
    range: '>= 7.0.0, < 7.4.23'
  - product: symfony/security-http
    range: '>= 8.0.0, < 8.1.11'
  - product: symfony/symfony
    range: < 5.4.56
  - product: symfony/symfony
    range: '>= 6.0.0, < 6.4.50'
  - product: symfony/symfony
    range: '>= 7.0.0, < 7.4.23'
  - product: symfony/symfony
    range: '>= 8.0.0, < 8.1.11'
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1552.001
    technique_name: Credentials In Files
    evidence: An attacker holding a certificate from the application's trusted CA who can influence the CN authenticates as an arbitrary user of the application, including a privileged one.
    confidence_band: high
cves:
  - id: CVE-2026-118513
    epss: 0.0027
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-5w3m-mfwg-9f8r
  - https://cveawg.mitre.org/api/cve/CVE-2026-118513
  - https://github.com/symfony/symfony/commit/0f5e26b664d17cb235ca6b6d15bf4e7ac83d25cb
  - https://github.com/symfony/symfony/commit/e885d7549a234530ce1d59121d4ac3ee35b1caea
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify successful authentications where the extracted user identifier (e.g., emailAddress) appears within a CN value field of an X.509 certificate, often characterized by the presence of unescaped or erroneously interpreted delimiters like commas (',') or slashes ('/') used to bypass RDN boundaries.
      technique_id: T1552.001
      data_needed:
        - web_server_access_logs
        - application_authentication_logs
        - tls_certificate_subject_dn_fields
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: An attacker holding a certificate from the application's trusted CA who can influence the CN authenticates as an arbitrary user of the application, including a privileged one, because the authenticator incorrectly parses escaped RFC 2253 commas or bare slashes as RDN boundaries.
  mitigation_plan:
    - priority: immediate
      action: Upgrade symfony/security-http and symfony/symfony to the identified patched versions for each respective branch.
      evidence: Fixed in versions 5.4.56, 6.4.50, 7.4.23, and 8.1.11.
    - priority: short_term
      action: Transition from legacy DN formats to RFC 2253 formatted strings or use explicit per-attribute user keys in web server configuration.
      evidence: Deployments using Apache's LegacyDNStringFormat or nginx's $ssl_client_s_dn_legacy should switch to the RFC 2253 output.
---

## Overview

Symfony's X509Authenticator and X509AuthenticationListener components incorrectly handle Distinguished Name (DN) parsing when extracting user identifiers from client certificates provided in $_SERVER['SSL_CLIENT_S_DN']. Vulnerable logic fails to account for escape characters and separator interpretation (commas and slashes) within the DN string. This allows an attacker possessing a certificate from a trusted CA to inject attributes into a DN value, such as a Common Name (CN), to spoof another user's identity, including privileged accounts.

Applications using per-attribute user keys (e.g., Apache's SSL_CLIENT_S_DN_Email) are not affected, nor are deployments where the CA validates subject contents rather than accepting requester-supplied values. This issue affects versions of symfony/security-http and symfony/symfony across multiple release branches.

## Impact

An attacker can authenticate as an arbitrary user of the application, including a privileged user, by manipulating certificate DN formatting. This bypasses authentication controls when the server configuration relies on unanchored or incorrectly parsed DN strings.

## Recommendation

- Update symfony/security-http and symfony/symfony to the fixed versions listed below:
 - For the 5.4.x branch: Upgrade to 5.4.56 or later.
 - For the 6.0.x-6.4.x branch: Upgrade to 6.4.50 or later.
 - For the 7.0.x-7.4.x branch: Upgrade to 7.4.23 or later.
 - For the 8.0.x-8.1.x branch: Upgrade to 8.1.11 or later.
- If using legacy DN formats such as Apache's LegacyDNStringFormat or nginx's $ssl_client_s_dn_legacy, migrate to RFC 2253 compliant formats ($ssl_client_s_dn) or configure per-attribute user keys (e.g., SSL_CLIENT_S_DN_Email) to bypass reliance on DN string parsing.
