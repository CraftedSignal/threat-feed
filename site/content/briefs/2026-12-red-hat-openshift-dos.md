---
brief_id: brief-2026-12-28-red-hat-openshift-dos
event_id: brief-2026-12-28-red-hat-openshift-dos
revision: 1
activity_at: "2026-12-28T14:31:23Z"
title: 'Red Hat OpenShift: Denial of Service vulnerability'
slug: 2026-12-red-hat-openshift-dos
description: A vulnerability in Red Hat OpenShift Workload Availability allows a remote, authenticated attacker to trigger a Denial of Service condition.
date: "2026-12-28T14:31:23Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: roughly even chance
qa_status:
  verdict: pass
vendors:
  - Red Hat
products:
  - OpenShift
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5456
action_plan:
  priority: elevated
  immediate_actions:
    - action: Review the Red Hat official security portal for patches and version release notes regarding this Workload Availability issue.
      owner: Infrastructure Security Team
  hunt_leads:
    - lead: Monitor Kubernetes/OpenShift audit logs for authenticated users performing resource-intensive requests or repeated API calls that trigger service restarts or resource exhaustion.
      data_needed:
        - Kubernetes API server audit logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: A remote, authenticated attacker can exploit this vulnerability to trigger a denial of service.
---

## Overview

A vulnerability exists in Red Hat OpenShift Workload Availability that can be exploited by a remote, authenticated attacker to cause a Denial of Service (DoS) condition. The BSI advisory notes that this vulnerability impacts workload availability.

## Recommendation

- Identify and inventory all Red Hat OpenShift deployments in the environment.
- Review the official BSI security advisory for upcoming patch availability and vendor remediation guidance.
- Monitor authenticated user activity for anomalous patterns that might indicate attempts to disrupt service availability.
