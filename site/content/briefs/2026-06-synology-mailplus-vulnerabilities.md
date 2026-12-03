---
brief_id: brief-2026-06-synology-mailplus-vulnerabilities
event_id: brief-2026-06-synology-mailplus-vulnerabilities
revision: 1
activity_at: "2026-06-30T14:45:19Z"
title: Multiple Vulnerabilities in Synology MailPlus Server
slug: 2026-06-synology-mailplus-vulnerabilities
description: Multiple vulnerabilities in Synology MailPlus Server, including CVE-2025-15660, CVE-2026-13135, and CVE-2026-13136, allow a remote attacker to cause a denial of service, compromise data confidentiality, and compromise data integrity on affected versions running on DSM 7.2.1, 7.2.2, and 7.3.
date: "2026-06-30T14:45:19Z"
lastmod: "2026-12-03T03:25:27Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
cpes:
  - cpe:2.3:a:synology:mailplus_server:*:*:*:*:*:*:*:*
tags:
  - vulnerability
  - mail-server
  - synology
  - denial-of-service
  - data-confidentiality
  - data-integrity
  - server
vendors:
  - Synology
products:
  - Synology MailPlus Server (versions prior to 4.0.1-21663)
  - Synology MailPlus Server (versions prior to 4.0.1-31663)
affected_os:
  - DSM 7.2.1
  - DSM 7.2.2
  - DSM 7.3
cve_verification:
  CVE-2025-15660:
    status: verified
    source: nvd
    checked_at: 2026-12-03T03:25:27.012814729Z
  CVE-2026-13135:
    status: verified
    source: nvd
    checked_at: 2026-12-03T03:25:27.277839014Z
  CVE-2026-13136:
    status: verified
    source: nvd
    checked_at: 2026-12-03T03:25:27.50648678Z
cves:
  - id: CVE-2025-15660
    cvss: 9.6
    kev_status: "false"
  - id: CVE-2026-13135
    cvss: 5.3
    kev_status: "false"
  - id: CVE-2026-13136
    cvss: 10
    kev_status: "false"
references:
  - https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0819/
  - https://www.synology.com/en-global/security/advisory/Synology_SA_26_11
  - https://www.cve.org/CVERecord?id=CVE-2025-15660
  - https://www.cve.org/CVERecord?id=CVE-2026-13135
  - https://www.cve.org/CVERecord?id=CVE-2026-13136
  - https://nvd.nist.gov/vuln/detail/CVE-2025-15660
updates:
  - at: "2026-12-03T03:25:27Z"
    level: L2
    summary: added CVE-2025-15660 +2
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2025-15660
---

## Overview

CERT-FR has issued an advisory detailing multiple vulnerabilities discovered in Synology MailPlus Server. These security flaws, identified as CVE-2025-15660, CVE-2026-13135, and CVE-2026-13136, impact versions of MailPlus Server running on DSM 7.2.1, 7.2.2, and 7.3 prior to specific patch levels. Exploitation of these vulnerabilities by a remote attacker could lead to severe consequences, including denial of service, unauthorized access to sensitive data, and unauthorized modification of data. The advisory, published on June 30, 2026, references a Synology security bulletin from June 26, 2026, which provides details on the necessary patches.

## Attack Chain

The provided intelligence describes multiple vulnerabilities and their potential impacts (denial of service, data confidentiality, data integrity) but does not detail specific exploitation steps or an observed attack chain. The source indicates these are remote vulnerabilities that an attacker can leverage, but specifics regarding the method of exploitation (e.g., specific protocols, crafted requests, or compromised components) are not outlined. Therefore, a concrete step-by-step attack chain cannot be constructed from the available information.

## Impact

Successful exploitation of these vulnerabilities in Synology MailPlus Server could lead to significant damage for affected organizations. Attackers could render the MailPlus Server inaccessible or non-functional, causing a complete denial of service for email communications. Furthermore, the vulnerabilities pose a risk to the confidentiality of stored and transmitted email data, potentially allowing unauthorized access and exfiltration of sensitive information. Data integrity is also at risk, meaning attackers could tamper with or corrupt critical email data. These impacts can lead to operational disruption, reputational damage, and regulatory penalties.

## Recommendation

*   Patch CVE-2025-15660, CVE-2026-13135, and CVE-2026-13136 immediately by updating Synology MailPlus Server to version 4.0.1-21663 (for DSM 7.2.1 and 7.2.2) or 4.0.1-31663 (for DSM 7.3) as per the Synology bulletin linked in references.
