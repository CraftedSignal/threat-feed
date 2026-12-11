---
brief_id: brief-2026-12-10-geoserver-deserialization-ghsa-9wf2-fcgq-vxhq
event_id: brief-2026-12-10-geoserver-deserialization-ghsa-9wf2-fcgq-vxhq
revision: 1
activity_at: "2026-12-10T00:39:47Z"
title: 'GeoServer: Deserialization in JDBC user and role services (CVE-2026-129242)'
slug: 2026-12-geoserver-deserialization-ghsa-9wf2-fcgq-vxhq
description: The GeoServer JDBC user and role services are vulnerable to insecure deserialization via the ResultSet.getObject() method, allowing an administrator to achieve remote code execution.
date: "2026-12-10T00:39:47Z"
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
cpes:
  - cpe:2.3:a:geoserver:geoserver:*:*:*:*:*:*:*:*
vendors:
  - GeoServer
products:
  - GeoServer
product_versions:
  - product: GeoServer
    range: <= 2.27.6
  - product: GeoServer
    range: '>= 2.28.0, <= 2.28.5'
  - product: GeoServer
    range: '>= 3.0.0, <= 3.0.1'
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1203
    technique_name: Exploitation for Client Execution
    evidence: An administrator could configure a service backed by an uploaded HSQLDB database whose OTHER property values contained serialized Java objects, causing the HSQLDB driver to deserialize them through an unrestricted ObjectInputStream when users or roles were loaded.
cves:
  - id: CVE-2026-129242
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-9wf2-fcgq-vxhq
  - https://cveawg.mitre.org/api/cve/CVE-2026-129242
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify administrative configuration changes involving the creation or modification of JDBC user group or role services that reference HSQLDB database files within the GeoServer data directory.
      technique_id: T1203
      data_needed:
        - REST API access logs
        - GeoServer configuration files
        - JDBC service configuration properties
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: An administrator could configure a service backed by an uploaded HSQLDB database whose OTHER property values contained serialized Java objects, causing the HSQLDB driver to deserialize them through an unrestricted ObjectInputStream when users or roles were loaded.
  mitigation_plan:
    - priority: immediate
      action: Upgrade GeoServer to 3.0.2, 2.28.6, or 2.27.7
      evidence: This issue is fixed in versions 2.27.7, 2.28.6, and 3.0.2.
  gaps:
    - No specific detection rules provided for administrative REST API exploitation.
---

## Overview
GeoServer is vulnerable to insecure deserialization in the JDBCUserGroupService and JDBCRoleService components (CVE-2026-129242). The service reads user and role property values using the JDBC ResultSet.getObject() method. If an administrator configures a service backed by an HSQLDB database containing serialized Java objects in an OTHER column, the HSQLDB driver deserializes these objects using an unrestricted ObjectInputStream. This enables an attacker with administrative privileges to execute arbitrary code with the privileges of the GeoServer process.

## Impact
An attacker with administrative access, or who compromises an active administrator session, can execute arbitrary code with the operating system privileges of the GeoServer process.

## Recommendation
- Upgrade GeoServer to version 3.0.2, 2.28.6, or 2.27.7 to resolve the issue.
- Restrict access to the GeoServer administrative interface and specifically the /rest/resource and /rest/security REST API endpoints to trusted networks and authorized users only.
