---
brief_id: brief-2026-12-09-django-cms-admin-takeover-ghsa-vwcw-r26r-22cc
event_id: brief-2026-12-09-django-cms-admin-takeover-ghsa-vwcw-r26r-22cc
revision: 1
activity_at: "2026-12-09T02:57:53Z"
title: 'django-cms: Delegated administrator privilege escalation'
slug: 2026-12-django-cms-admin-takeover-ghsa-vwcw-r26r-22cc
description: A privilege escalation vulnerability in django-cms allows delegated administrators to take over superuser accounts if those accounts are registered as PageUser records.
date: "2026-12-09T02:57:53Z"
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
has_poc: true
vendors:
  - Django CMS
products:
  - django-cms
product_versions:
  - product: django-cms
    range: '>= 3.0, < 5.0.10'
  - product: django-cms
    range: '>= 5.1.0, < 5.1.1'
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: Delegated django CMS administrators can take over superuser accounts
references:
  - https://github.com/advisories/GHSA-vwcw-r26r-22cc
action_plan:
  priority: elevated
  immediate_actions:
    - action: Audit for vulnerable PageUser records
      owner: Administrator
      evidence: Source suggests querying PageUser.objects.filter(is_superuser=True) to identify exposed accounts
    - action: Upgrade django-cms to 5.0.10 or 5.1.1
      owner: System Administrator
      evidence: Source lists these versions as containing the necessary patches
  hunt_leads:
    - lead: Monitor administrative password change requests for superuser accounts by non-superuser staff members
      technique_id: T1068
      data_needed:
        - Web server access logs
        - Application audit logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The proof of concept shows the attacker accessing /admin/cms/pageuser/<victim_pk>/password/
---

## Overview

When the CMS permission system is enabled (`CMS_PERMISSION = True`), django-cms fails to exclude superusers from the set of subordinate users manageable by delegated administrators. A staff user with `cms.change_pageuser` permissions and `GlobalPagePermission(can_change_permissions=True)` can access the password change endpoint for superuser accounts that are registered as `PageUser` records, effectively escalating their privileges to full site administration. Note that superusers created via standard Django `createsuperuser` commands are not registered as `PageUser` records and are therefore not vulnerable to this escalation path.

## Impact

Successful exploitation results in full account takeover of the target superuser. This grants the attacker complete administrative control over the Django environment, including access to all models, CMS content, and user/permission management settings. This impact is limited to environments where `CMS_PERMISSION` is enabled and superusers are explicitly registered as `PageUser` objects.

## Recommendation

1. Upgrade `django-cms` to version 5.0.10 or 5.1.1 or later to apply the necessary permission restrictions.
2. If immediate patching is not possible, audit the `PageUser` table to identify and remove any superuser records:
 - `from cms.models import PageUser; PageUser.objects.filter(is_superuser=True)`
3. Restrict `cms.change_pageuser` and `GlobalPagePermission(can_change_permissions=True)` from non-superuser staff accounts.
4. Deploy the fixes in `cms/utils/permissions.py` and `cms/admin/useradmin.py` provided by the upstream maintainers.
