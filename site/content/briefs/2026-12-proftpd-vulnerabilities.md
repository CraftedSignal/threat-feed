---
brief_id: brief-2026-12-07-proftpd-vulnerabilities
event_id: brief-2026-12-07-proftpd-vulnerabilities
revision: 2
activity_at: "2026-12-10T12:38:11Z"
revision_history:
  - revision: 2
    at: "2026-12-10T12:38:11Z"
    checksum: sha256:cfa1f85a8379229b94704458d19c845c456e3e85e6b2a1c43bdef067179e76bb
    summary: added coverage for ProFTPD
    changed_fields:
      - lastmod
      - references
      - ttps
      - updates
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2025-0295
title: 'ProFTPD: Multiple vulnerabilities'
slug: 2026-12-proftpd-vulnerabilities
description: ProFTPD contains multiple vulnerabilities that can be exploited by a remote authenticated attacker to bypass security measures, manipulate or disclose data, or trigger a denial-of-service condition.
date: "2026-12-07T12:42:52Z"
lastmod: "2026-12-10T12:36:30Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "2"
  rating: A2
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: No specific CVEs provided in the source; limited to general vendor advisory.
vendors:
  - ProFTPD
products:
  - ProFTPD
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: Ein authentisierter Angreifer kann eine Schwachstelle in ProFTPD ausnutzen, um einen Denial of Service zu verursachen.
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5029
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2025-0295
action_plan:
  priority: elevated
  immediate_actions:
    - action: Inventory all ProFTPD installations
      owner: Asset Management Team
      evidence: Source identifies ProFTPD as the affected product.
  hunt_leads:
    - lead: Monitor ProFTPD logs for unusual authentication patterns or error codes that may indicate exploitation attempts, particularly those preceding unexpected service termination or unauthorized file access
      data_needed:
        - proftpd_log
        - syslog
      priority: medium
      confidence: low
      disposition: hunt_now
      evidence: Source documents remote authenticated access as a prerequisite for impact.
  mitigation_plan:
    - priority: short_term
      action: Restrict network access to ProFTPD instances
      owner: Network Security Team
      addresses: ProFTPD service security
      evidence: Exploitation requires remote authenticated access.
updates:
  - at: "2026-12-10T12:36:30Z"
    level: L1
    summary: added coverage for ProFTPD
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2025-0295
---

## Overview
ProFTPD is affected by multiple vulnerabilities. A remote, authenticated attacker can leverage these flaws to bypass security controls, perform data manipulation or disclosure, or induce a denial-of-service (DoS) condition. The BSI advisory notes these findings but does not provide specific CVE IDs or fixed version information at this time.

## Recommendation
- Inventory all instances of ProFTPD within the environment.
- Monitor the ProFTPD project's official security bulletins for specific CVE identifiers and patch releases.
- Restrict access to ProFTPD services to trusted network segments to mitigate the risk from remote, unauthenticated, or unauthorized actors.
