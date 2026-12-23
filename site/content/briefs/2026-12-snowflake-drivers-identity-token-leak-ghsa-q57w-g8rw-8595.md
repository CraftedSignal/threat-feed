---
brief_id: brief-2026-12-23-snowflake-drivers-identity-token-leak-ghsa-q57w-g8rw-8595
event_id: brief-2026-12-23-snowflake-drivers-identity-token-leak-ghsa-q57w-g8rw-8595
revision: 1
activity_at: "2026-12-23T00:18:25Z"
title: 'Snowflake drivers: Workload identity token leakage (CVE-2026-86600)'
slug: 2026-12-snowflake-drivers-identity-token-leak-ghsa-q57w-g8rw-8595
description: Multiple Snowflake database drivers fail to validate the target host during WORKLOAD_IDENTITY authentication, allowing an attacker to intercept sensitive cloud identity tokens.
date: "2026-12-23T00:18:25Z"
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
  - Snowflake
products:
  - Snowflake Connector for .NET (4.7.0 - 6.0.9)
  - Snowflake Connector for Python (3.14.1 - 4.7.2)
  - Snowflake Go Driver (1.15.0 - 1.19.1, 2.0.0 - 2.1.9)
  - Snowflake JDBC Driver (3.24.0 - 4.3.3)
  - Snowflake JDBC Driver (FIPS) (3.24.0 - 4.3.3)
  - Snowflake JDBC Driver (Thin) (3.24.0 - 4.3.3)
  - Snowflake Libsnowflakeclient (2.2.0 - 2.9.9)
  - Snowflake Node.js Driver (2.1.1 - 3.2.9)
  - Snowflake ODBC Driver (3.9.0 - 3.19.9)
  - Snowflake PHP PDO Driver (3.6.0 - 4.1.9)
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1552
    technique_name: Unsecured Credentials
    subtechnique_id: T1552.001
    subtechnique_name: Credentials In Files
    evidence: An attacker who can modify the connection configuration can cause the driver to mint a fresh attestation and send it to a host they control.
    confidence_band: high
cves:
  - id: CVE-2026-86600
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-q57w-g8rw-8595
  - https://cveawg.mitre.org/api/cve/CVE-2026-86600
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify applications utilizing the affected Snowflake drivers and inspect connection configuration sources for anomalies or unauthorized modifications to host endpoints.
      data_needed:
        - Application connection string configuration files
        - Environment variable audit logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: An attacker who can modify the connection configuration can cause the driver to mint a fresh attestation and send it to a host they control.
  mitigation_plan:
    - priority: immediate
      action: Upgrade affected Snowflake driver packages to the identified fixed versions across all infrastructure.
      owner: Application Engineering / Security Engineering
---

## Overview
Multiple Snowflake drivers exhibit a vulnerability in the WORKLOAD_IDENTITY authentication mechanism, which generates and attaches a cloud identity token to login requests without validating that the target host is a legitimate Snowflake endpoint. This flaw allows an attacker who can modify the connection configuration to redirect these requests to an attacker-controlled host. The intercepted tokens can be replayed to authenticate to Snowflake or, for Azure environments, used to obtain access tokens for non-Snowflake resources scoped to the managed identity's permissions.

## Impact
Exploitation can lead to unauthorized access to Snowflake accounts or, in Azure environments, unauthorized access to arbitrary Azure resources, depending on the scope of the managed identity and the duration of the token's lifetime.

## Recommendation
- Upgrade to the following versions to restrict the authentication process to recognized Snowflake hosts:
 - Snowflake Connector for .NET: Upgrade to 6.1.0 or later.
 - Snowflake Connector for Python: Upgrade to 4.7.3 or later.
 - Snowflake Go Driver: Upgrade to 2.2.0 or later.
 - Snowflake JDBC Driver (standard, FIPS, and Thin): Upgrade to 4.3.4 or later.
 - Snowflake Libsnowflakeclient: Upgrade to 2.10.0 or later.
 - Snowflake Node.js Driver: Upgrade to 3.3.0 or later.
 - Snowflake ODBC Driver: Upgrade to 3.20.0 or later.
 - Snowflake PHP PDO Driver: Upgrade to 4.2.0 or later.
- Review application connection configurations for unauthorized modifications to the connection host parameters.
