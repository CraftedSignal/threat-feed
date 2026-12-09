---
brief_id: brief-2026-12-09-elastic-cloud-kubernetes
event_id: brief-2026-12-09-elastic-cloud-kubernetes
revision: 1
activity_at: "2026-12-09T02:58:25Z"
title: Multiple Vulnerabilities in Elastic Cloud on Kubernetes
slug: 2026-12-elastic-cloud-kubernetes
description: Multiple vulnerabilities in Elastic Cloud on Kubernetes allow for unauthorized information disclosure and security policy bypass.
date: "2026-12-09T02:58:25Z"
type: advisory
types:
  - advisory
severities:
  - low
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:elastic:elastic_cloud_on_kubernetes:2.0.0:*:*:*:*:*:*:*
  - cpe:2.3:a:elastic:elastic_cloud_on_kubernetes:2.6.0:*:*:*:*:*:*:*
  - cpe:2.3:a:elastic:elastic_cloud_on_kubernetes:3.5.0:*:*:*:*:*:*:*
vendors:
  - Elastic
products:
  - Elastic Cloud on Kubernetes
cves:
  - id: CVE-2026-138810
    cvss: 4.9
    epss: 0.0065
    kev_status: "false"
  - id: CVE-2026-72635
    cvss: 6.5
    epss: 0.00577
    kev_status: "false"
  - id: CVE-2026-82297
    cvss: 5.3
    epss: 0.00417
    kev_status: "false"
references:
  - https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1686/
  - https://cveawg.mitre.org/api/cve/CVE-2026-138810
  - https://cveawg.mitre.org/api/cve/CVE-2026-72635
  - https://cveawg.mitre.org/api/cve/CVE-2026-82297
---

### Overview
Multiple vulnerabilities have been discovered in Elastic Cloud on Kubernetes (ECK) affecting different version ranges.

### Vulnerability Details
* **CVE-2026-138810:** Affecting versions 2.6.0 through 3.5.0, a user with namespace-scoped permissions can bypass source-integrity validation for policy configurations. By submitting a specially crafted payload, an attacker can remove a per-key restriction, causing the product to copy unselected, active credentials from a central cross-namespace source into a tenant-readable resource, leading to unauthorized access to protected data.
* **CVE-2026-72635:** Affecting versions 2.6.0 through 3.5.0, Logstash API basic authentication credentials resolved during operator reconciliation may be written to Kubernetes objects that lack proper access controls, allowing a principal with read permissions on the object to recover the credential.
* **CVE-2026-82297:** Affecting versions 2.0.0 through 3.5.0, an authorization flaw exists that can lead to information disclosure.

### Impact
Successful exploitation may lead to unauthorized information disclosure and security policy bypass.

### Recommendation
Upgrade Elastic Cloud on Kubernetes to version 3.6.0 to remediate these vulnerabilities. There are no workarounds available for CVE-2026-72635 or CVE-2026-82297.
