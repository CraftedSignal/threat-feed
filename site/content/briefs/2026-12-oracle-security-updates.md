---
brief_id: brief-2026-12-oracle-security-updates
event_id: brief-2026-12-oracle-security-updates
revision: 2
activity_at: "2026-12-01T15:39:38Z"
revision_history:
  - revision: 2
    at: "2026-12-01T15:39:38Z"
    checksum: sha256:cede30b20ba9a4ae3e9a08d01c891650cf42c8bf5420b019506ea5ad193c4870
    summary: added CVE-2026-91521 +4
    changed_fields:
      - content
      - cves
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-91521
      - https://nvd.nist.gov/vuln/detail/CVE-2026-91550
      - https://nvd.nist.gov/vuln/detail/CVE-2026-91573
      - https://nvd.nist.gov/vuln/detail/CVE-2026-91623
      - https://nvd.nist.gov/vuln/detail/CVE-2026-91625
title: Oracle Security Updates - December 2026
slug: 2026-12-oracle-security-updates
description: Roundup of Oracle security advisories published in December 2026.
date: "2026-12-01T15:36:25Z"
lastmod: "2026-12-01T15:36:42Z"
type: threat
types:
  - threat
severities:
  - high
exploitation_evidence:
  status: unknown
cpes:
  - cpe:2.3:a:oracle:agile_engineering_data_management:6.2.1.0:*:*:*:*:*:*:*
  - cpe:2.3:a:oracle:agile_product_lifecycle_management:9.3.6:*:*:*:*:*:*:*
  - cpe:2.3:a:oracle:agile_product_lifecycle_management_for_process:6.2.4:*:*:*:*:*:*:*
tags:
  - roundup
vendors:
  - Oracle
cve_verification:
  CVE-2026-91512:
    status: verified
    source: cve_program
    checked_at: 2026-12-01T15:36:33.850721265Z
  CVE-2026-91520:
    status: verified
    source: cve_program
    checked_at: 2026-12-01T15:36:35.2855598Z
  CVE-2026-91521:
    status: verified
    source: cve_program
    checked_at: 2026-12-01T15:36:36.681963534Z
  CVE-2026-91550:
    status: verified
    source: nvd
    checked_at: 2026-12-01T15:36:38.081021368Z
  CVE-2026-91573:
    status: verified
    source: cve_program
    checked_at: 2026-12-01T15:36:39.489291283Z
  CVE-2026-91623:
    status: verified
    source: cve_program
    checked_at: 2026-12-01T15:36:41.052919614Z
  CVE-2026-91625:
    status: verified
    source: cve_program
    checked_at: 2026-12-01T15:36:42.434592139Z
  CVE-2026-101602:
    status: verified
    source: nvd
    checked_at: 2026-12-01T15:36:27.445222405Z
  CVE-2026-101719:
    status: verified
    source: nvd
    checked_at: 2026-12-01T15:36:27.67137942Z
  CVE-2026-101739:
    status: verified
    source: nvd
    checked_at: 2026-12-01T15:36:29.264728551Z
  CVE-2026-101744:
    status: verified
    source: nvd
    checked_at: 2026-12-01T15:36:30.715679024Z
  CVE-2026-101746:
    status: verified
    source: nvd
    checked_at: 2026-12-01T15:36:32.204946006Z
cves:
  - id: CVE-2026-101602
    product: Agile Product Lifecycle Management for Process (6.2.4)
    cvss: 8
    epss: 0.00348
    kev_status: "false"
  - id: CVE-2026-101719
    product: Agile PLM (9.3.6)
    cvss: 7.5
    epss: 0.00348
    kev_status: "false"
  - id: CVE-2026-101739
    product: Agile Engineering Data Management (6.2.1.0)
    cvss: 7
    epss: 0.00129
    kev_status: "false"
  - id: CVE-2026-101744
    product: Agile Engineering Data Management (6.2.1.0)
    cvss: 8.4
    epss: 0.003
    kev_status: "false"
  - id: CVE-2026-101746
    product: Agile Engineering Data Management (6.2.1)
    cvss: 7.3
    epss: 0.00234
    kev_status: "false"
  - id: CVE-2026-91512
    product: Agile Product Lifecycle Management for Process (6.2.4)
    kev_status: "false"
  - id: CVE-2026-91520
    product: Agile Product Lifecycle Management for Process (6.2.4)
    kev_status: "false"
  - id: CVE-2026-91521
    product: Agile Product Lifecycle Management for Process (6.2.4)
    kev_status: "false"
  - id: CVE-2026-91550
    product: Agile Product Lifecycle Management for Process (6.2.4)
    cvss: 8.8
    epss: 0.00315
    kev_status: "false"
  - id: CVE-2026-91573
    product: Agile Product Lifecycle Management for Process (6.2.4)
    kev_status: "false"
  - id: CVE-2026-91623
    product: Agile Product Lifecycle Management for Process (6.2.4)
    kev_status: "false"
  - id: CVE-2026-91625
    product: Agile Product Lifecycle Management for Process (6.2.4)
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-91625
updates:
  - at: "2026-12-01T15:36:36Z"
    level: L2
    summary: added CVE-2026-91521 +4
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-91521
      - https://nvd.nist.gov/vuln/detail/CVE-2026-91550
      - https://nvd.nist.gov/vuln/detail/CVE-2026-91573
      - https://nvd.nist.gov/vuln/detail/CVE-2026-91623
      - https://nvd.nist.gov/vuln/detail/CVE-2026-91625
---

## Overview

This roundup covers 12 Oracle security vulnerabilities. CVSS base scores range from 7.0 to 8.8. None are reported as actively exploited at the time of release. The issues affect Agile Engineering Data Management, Agile PLM, Agile Product Lifecycle Management for Process.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-101602](#cve-2026-101602) | Agile Product Lifecycle Management for Process (6.2.4) | High | 8.0 | 0.35% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-101602) (authoritative) |
| [CVE-2026-101719](#cve-2026-101719) | Agile PLM (9.3.6) | High | 7.5 | 0.35% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-101719) (authoritative) |
| [CVE-2026-101739](#cve-2026-101739) | Agile Engineering Data Management (6.2.1.0) | High | 7.0 | 0.13% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-101739) (authoritative) |
| [CVE-2026-101744](#cve-2026-101744) | Agile Engineering Data Management (6.2.1.0) | High | 8.4 | 0.30% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-101744) (authoritative) |
| [CVE-2026-101746](#cve-2026-101746) | Agile Engineering Data Management (6.2.1) | High | 7.3 | 0.23% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-101746) (authoritative) |
| [CVE-2026-91512](#cve-2026-91512) | Agile Product Lifecycle Management for Process (6.2.4) |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-91512) (authoritative) |
| [CVE-2026-91520](#cve-2026-91520) | Agile Product Lifecycle Management for Process (6.2.4) |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-91520) (authoritative) |
| [CVE-2026-91521](#cve-2026-91521) | Agile Product Lifecycle Management for Process (6.2.4) |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-91521) (authoritative) |
| [CVE-2026-91550](#cve-2026-91550) | Agile Product Lifecycle Management for Process (6.2.4) | High | 8.8 | 0.32% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-91550) (authoritative) |
| [CVE-2026-91573](#cve-2026-91573) | Agile Product Lifecycle Management for Process (6.2.4) |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-91573) (authoritative) |
| [CVE-2026-91623](#cve-2026-91623) | Agile Product Lifecycle Management for Process (6.2.4) |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-91623) (authoritative) |
| [CVE-2026-91625](#cve-2026-91625) | Agile Product Lifecycle Management for Process (6.2.4) |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-91625) (authoritative) |


## By product

- **Agile Engineering Data Management**: [CVE-2026-101739](#cve-2026-101739), [CVE-2026-101744](#cve-2026-101744), [CVE-2026-101746](#cve-2026-101746)
- **Agile Product Lifecycle Management for Process**: [CVE-2026-101602](#cve-2026-101602), [CVE-2026-91512](#cve-2026-91512), [CVE-2026-91520](#cve-2026-91520), [CVE-2026-91521](#cve-2026-91521), [CVE-2026-91550](#cve-2026-91550), [CVE-2026-91573](#cve-2026-91573), [CVE-2026-91623](#cve-2026-91623), [CVE-2026-91625](#cve-2026-91625)

## Recommendation

Review affected products and apply Oracle's December 2026 security updates.

## CVE-2026-101602

Oracle Agile Product Lifecycle Management for Process, specifically the Product Quality Management component in version 6.2.4, contains a vulnerability reachable via HTTP. A low-privileged attacker with network access can leverage this flaw to gain full control over the application, though successful exploitation requires human interaction from another user.

Affected products:
- Agile Product Lifecycle Management for Process (6.2.4)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-101602

## CVE-2026-101719

Oracle Agile PLM version 9.3.6 contains a vulnerability in the Application Server component that can be exploited by an unauthenticated remote attacker via HTTP. Successful exploitation requires user interaction and could lead to a full takeover of the application. The vulnerability is rated with a CVSS base score of 7.5.

Affected products:
- Agile PLM (9.3.6)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-101719

## CVE-2026-101739

A vulnerability in the Engineering Communication Interface component of Oracle Agile Engineering Data Management version 6.2.1.0 allows a low-privileged, authenticated attacker with local access to the infrastructure to compromise the application. Successful exploitation results in full takeover of the system.

Affected products:
- Agile Engineering Data Management (6.2.1.0)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-101739

## CVE-2026-101744

Oracle Agile Engineering Data Management version 6.2.1.0 contains a vulnerability in the Engineering Communication Interface that allows a low-privileged network attacker to compromise the application via HTTP. The vulnerability has a high CVSS score of 8.4 and supports scope change, potentially impacting related products. Successful exploitation grants attackers unauthorized access to modify, delete, or exfiltrate critical data, and allows for partial denial-of-service conditions.

Affected products:
- Agile Engineering Data Management (6.2.1.0)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-101744

## CVE-2026-101746

CVE-2026-101746 is a vulnerability in the Oracle Agile Engineering Data Management installation component (version 6.2.1). The vulnerability is exploitable by an unauthenticated attacker with access to the local physical communication segment. A successful exploit requires human interaction and allows the attacker to gain unauthorized access to or modify critical data within the application.

Affected products:
- Agile Engineering Data Management (6.2.1)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-101746

## CVE-2026-91512

CVE-2026-91512 is a high-severity vulnerability in the Product Quality Management component of Oracle Agile Product Lifecycle Management for Process version 6.2.4. A high-privileged attacker with network access can leverage this vulnerability via HTTP to achieve full system takeover, resulting in complete loss of confidentiality, integrity, and availability.

Affected products:
- Agile Product Lifecycle Management for Process (6.2.4)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-91512

## CVE-2026-91520

Oracle Agile Product Lifecycle Management for Process version 6.2.4 contains a vulnerability in the Product Quality Management component that allows a low-privileged attacker with network access to achieve a full system compromise via HTTP. The vulnerability is rated with a CVSS 3.1 score of 8.8, indicating significant impact on confidentiality, integrity, and availability.

Affected products:
- Agile Product Lifecycle Management for Process (6.2.4)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-91520

## CVE-2026-91521

CVE-2026-91521 is a high-severity vulnerability in the Product Quality Management component of Oracle Agile Product Lifecycle Management for Process version 6.2.4. A low-privileged attacker with network access can exploit this via HTTP to achieve full system compromise (takeover) of the affected application. The vulnerability impacts confidentiality, integrity, and availability.

Affected products:
- Agile Product Lifecycle Management for Process (6.2.4)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-91521

## CVE-2026-91550

Oracle Agile Product Lifecycle Management for Process version 6.2.4 contains a vulnerability in the Product Quality Management component. An attacker with low privileges can leverage network access via HTTP to fully compromise the application, resulting in impacts to confidentiality, integrity, and availability.

Affected products:
- Agile Product Lifecycle Management for Process (6.2.4)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-91550

## CVE-2026-91573

CVE-2026-91573 is an unauthenticated, network-exploitable vulnerability in the Product Quality Management component of Oracle Agile Product Lifecycle Management for Process version 6.2.4. An attacker can leverage HTTP requests to gain unauthorized access to, or modify, critical data within the application. The vulnerability carries a CVSS base score of 8.2 and impacts both confidentiality and integrity.

Affected products:
- Agile Product Lifecycle Management for Process (6.2.4)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-91573

## CVE-2026-91623

CVE-2026-91623 is a vulnerability in the Product Quality Management component of Oracle Agile Product Lifecycle Management for Process version 6.2.4. An unauthenticated remote attacker can leverage this issue via HTTP to gain unauthorized access to, modify, or delete critical data within the application. The vulnerability is characterized by a high impact on confidentiality and integrity, though it is considered difficult to exploit.

Affected products:
- Agile Product Lifecycle Management for Process (6.2.4)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-91623

## CVE-2026-91625

CVE-2026-91625 is an unauthenticated, network-exploitable vulnerability in the Product Quality Management component of Oracle Agile Product Lifecycle Management for Process version 6.2.4. The flaw allows remote attackers to access, read, or modify sensitive data within the application without authentication. The vulnerability impacts confidentiality and integrity, with a CVSS 3.1 base score of 8.2.

Affected products:
- Agile Product Lifecycle Management for Process (6.2.4)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-91625
