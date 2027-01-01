---
brief_id: brief-2026-11-microsoft-security-updates
event_id: brief-2026-11-microsoft-security-updates
revision: 9
activity_at: "2026-12-03T18:49:46Z"
revision_history:
  - revision: 2
    at: "2026-11-11T09:46:57Z"
    checksum: sha256:0b19bee6b185c9dbfaa52b420a0e458c1dd96c4fb3a5f0b56d25ba90f2534870
    summary: added CVE-2026-118707
    changed_fields:
      - claim_state
      - content
      - cpes
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-84010
  - revision: 3
    at: "2026-11-14T13:56:38Z"
    checksum: sha256:ed79062aa784cd9965e21264662b4ea9016cc47f0275c1ed68c8fd7bffceda9a
    summary: 'merged coverage from Microsoft Windows Graphics Kernel: Heap-based buffer overflow (CVE-2026-95922)'
    changed_fields:
      - content
      - cves
      - exploitation_evidence
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - source_assessment
      - summary
      - title
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-95922
  - revision: 4
    at: "2026-11-20T02:26:24Z"
    checksum: sha256:162b08aa73d3da5d1502f4e6f53ef256f9831fc6b2a8a0bbff5f4d3beb3b003d
    summary: OS 32-bit systems; OS x64-based systems
    changed_fields:
      - affected_os
      - affected_products
      - claim_state
      - content
      - cpes
      - cves
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - summary
      - tags
      - title
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-111306
  - revision: 5
    at: "2026-12-03T18:43:59Z"
    checksum: sha256:c8a619fa4bbd65b227384e04899d99438e20dd3112fdb07b4cbc62bf395b523c
    summary: OS 32-bit systems; OS x64-based systems
    changed_fields:
      - affected_os
      - affected_products
      - content
      - cpes
      - cve_verification
      - cves
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - source_assessment
      - summary
      - tags
      - title
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-111306
  - revision: 6
    at: "2026-12-03T18:49:46Z"
    checksum: sha256:09d01a2fc56e83ad21614c831d580a0318f1ed1bf4eecad6fcaa0b73aedb0134
    summary: OS 32-bit systems; OS x64-based systems
    changed_fields:
      - content
      - lastmod
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-111306
  - revision: 7
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:1be731fedd2eebde208d8ad48a5652aef63130c4e61c8f1518a89084c05e1cc6
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 8
    at: "2026-12-27T00:02:03Z"
    checksum: sha256:81f6c66c5be017c87ea49da64855349e4097d7e874b057a120c9af110ab91dcd
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 9
    at: "2027-01-01T13:02:42Z"
    checksum: sha256:67c4cd9b41faf65b9cdfc392fa02545eaa033fde5514c23aa4be01062c09665b
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Microsoft Security Updates - November 2026
slug: 2026-11-microsoft-security-updates
description: Historical index of CVE records grouped under Microsoft security updates for November 2026. Consult each record and the vendor for current applicability.
date: "2026-11-02T21:54:23Z"
lastmod: "2026-12-03T18:48:40Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
tags:
  - roundup
  - Microsoft
vendors:
  - Microsoft
cve_verification:
  CVE-2026-62903:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:09.690036237Z
  CVE-2026-66801:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:09.875532823Z
  CVE-2026-66813:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:10.060835159Z
  CVE-2026-67372:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:10.246023365Z
  CVE-2026-67374:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:10.431113321Z
  CVE-2026-67375:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:10.616198857Z
  CVE-2026-67382:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:10.802214403Z
  CVE-2026-67387:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:10.987008599Z
  CVE-2026-67391:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:11.173504115Z
  CVE-2026-67632:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:11.359658831Z
  CVE-2026-67637:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:11.545100758Z
  CVE-2026-67646:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:11.729758224Z
  CVE-2026-68783:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:11.91454687Z
  CVE-2026-69327:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:12.099992966Z
  CVE-2026-69565:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:12.285454582Z
  CVE-2026-69901:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:12.471120478Z
  CVE-2026-70003:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:12.655523225Z
  CVE-2026-70094:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:12.841334961Z
  CVE-2026-70120:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:13.026113617Z
  CVE-2026-70182:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:03:13.178190173Z
  CVE-2026-70231:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:13.447156588Z
  CVE-2026-70240:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:13.632123554Z
  CVE-2026-72998:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:13.81605664Z
  CVE-2026-80094:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:14.000558796Z
  CVE-2026-80095:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:14.186192492Z
  CVE-2026-81384:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:14.372053528Z
  CVE-2026-83563:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:14.556084324Z
  CVE-2026-83684:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:14.741423111Z
  CVE-2026-83894:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:14.925199577Z
  CVE-2026-84010:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:15.109876583Z
  CVE-2026-85801:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:15.295589699Z
  CVE-2026-85838:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:15.481052845Z
  CVE-2026-85839:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:15.666016262Z
  CVE-2026-85844:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:15.850804098Z
  CVE-2026-85862:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:16.034844454Z
  CVE-2026-85907:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:16.21970037Z
  CVE-2026-85923:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:16.402968237Z
  CVE-2026-85929:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:16.586829982Z
  CVE-2026-85942:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:16.771086009Z
  CVE-2026-88111:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:16.954869135Z
  CVE-2026-88176:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:17.138881661Z
  CVE-2026-88187:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:17.323109947Z
  CVE-2026-88211:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:17.507413013Z
  CVE-2026-88212:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:17.692821599Z
  CVE-2026-88213:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:17.878174785Z
  CVE-2026-88215:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:18.063619912Z
  CVE-2026-88216:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:18.249071918Z
  CVE-2026-88217:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:18.436324024Z
  CVE-2026-88218:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:18.62077483Z
  CVE-2026-88220:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:18.808729167Z
  CVE-2026-88221:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:18.992864462Z
  CVE-2026-88222:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:03:19.12431679Z
  CVE-2026-88224:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:19.394649954Z
  CVE-2026-88227:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:19.58002689Z
  CVE-2026-88228:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:19.764972766Z
  CVE-2026-88229:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:19.950772492Z
  CVE-2026-88230:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:20.134282469Z
  CVE-2026-88231:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:20.319448565Z
  CVE-2026-88232:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:20.503399002Z
  CVE-2026-88233:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:20.688225727Z
  CVE-2026-88234:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:20.872639124Z
  CVE-2026-88235:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:21.05826789Z
  CVE-2026-88236:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:21.242012226Z
  CVE-2026-88237:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:21.425171382Z
  CVE-2026-88238:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:21.610783319Z
  CVE-2026-88239:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:21.794718565Z
  CVE-2026-88240:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:21.979375071Z
  CVE-2026-88241:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:22.164723857Z
  CVE-2026-88242:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:22.348563773Z
  CVE-2026-88243:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:22.534860539Z
  CVE-2026-88244:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:22.720906675Z
  CVE-2026-88245:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:22.904949141Z
  CVE-2026-88247:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:23.089123647Z
  CVE-2026-88249:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:23.273284933Z
  CVE-2026-94507:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:23.458398569Z
  CVE-2026-94511:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:23.642995425Z
  CVE-2026-94513:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:23.838266321Z
  CVE-2026-94514:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:24.023220317Z
  CVE-2026-94515:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:24.207500543Z
  CVE-2026-94517:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:24.392764929Z
  CVE-2026-94519:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:24.579531485Z
  CVE-2026-94522:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:24.765432471Z
  CVE-2026-94525:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:24.951026767Z
  CVE-2026-94527:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:03:25.149009903Z
  CVE-2026-94529:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:25.417272437Z
  CVE-2026-94531:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:25.601240893Z
  CVE-2026-95871:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:25.78568242Z
  CVE-2026-95872:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:25.972489605Z
  CVE-2026-95874:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:26.156637872Z
  CVE-2026-95876:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:26.347151028Z
  CVE-2026-95877:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:26.531794273Z
  CVE-2026-95879:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:26.718447109Z
  CVE-2026-95881:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:26.903812305Z
  CVE-2026-95882:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:27.089744081Z
  CVE-2026-95884:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:27.274263608Z
  CVE-2026-95885:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:27.459544464Z
  CVE-2026-95888:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:27.64411261Z
  CVE-2026-95889:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:27.829908296Z
  CVE-2026-95891:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:28.014830342Z
  CVE-2026-95893:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:28.200976988Z
  CVE-2026-95894:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:28.386808064Z
  CVE-2026-95895:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:28.57131555Z
  CVE-2026-95896:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:28.755411016Z
  CVE-2026-95898:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:28.941073872Z
  CVE-2026-95901:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:29.125645708Z
  CVE-2026-95902:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:29.313200594Z
  CVE-2026-95905:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:29.49878442Z
  CVE-2026-95906:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:29.685335556Z
  CVE-2026-95908:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:29.870063282Z
  CVE-2026-95909:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:30.056627158Z
  CVE-2026-95910:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:30.243670494Z
  CVE-2026-95913:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:30.43015835Z
  CVE-2026-95920:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:30.614910076Z
  CVE-2026-95922:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:30.802351512Z
  CVE-2026-95923:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:30.987636809Z
  CVE-2026-95932:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:03:31.126220595Z
  CVE-2026-95933:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:31.39593788Z
  CVE-2026-95934:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:31.580002356Z
  CVE-2026-95935:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:31.764905682Z
  CVE-2026-95938:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:31.950376688Z
  CVE-2026-95942:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:32.135833804Z
  CVE-2026-95944:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:32.32177905Z
  CVE-2026-95946:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:32.507008236Z
  CVE-2026-95947:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:32.691177082Z
  CVE-2026-95948:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:32.875992078Z
  CVE-2026-95950:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:33.061260755Z
  CVE-2026-95951:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:33.247684481Z
  CVE-2026-95953:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:33.433071287Z
  CVE-2026-95956:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:33.618836683Z
  CVE-2026-95960:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:33.80488259Z
  CVE-2026-95961:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:33.989585346Z
  CVE-2026-95962:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:34.176197581Z
  CVE-2026-95963:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:34.362008847Z
  CVE-2026-95964:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:34.546280793Z
  CVE-2026-95965:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:34.731074239Z
  CVE-2026-95966:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:34.916921316Z
  CVE-2026-95968:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:35.104723742Z
  CVE-2026-95971:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:35.289860808Z
  CVE-2026-95973:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:35.475938064Z
  CVE-2026-95974:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:35.66047481Z
  CVE-2026-95975:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:35.846089746Z
  CVE-2026-95976:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:36.031420222Z
  CVE-2026-95977:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:36.215366298Z
  CVE-2026-95979:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:36.399339675Z
  CVE-2026-95983:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:36.5836096Z
  CVE-2026-95987:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:36.769945917Z
  CVE-2026-95988:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:36.956215503Z
  CVE-2026-95989:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:03:37.08908588Z
  CVE-2026-95991:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:37.359048345Z
  CVE-2026-95996:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:37.545230911Z
  CVE-2026-95997:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:37.735554727Z
  CVE-2026-95998:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:38.001405231Z
  CVE-2026-95999:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:38.187783517Z
  CVE-2026-96001:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:38.373114603Z
  CVE-2026-96002:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:38.559864579Z
  CVE-2026-96004:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:38.744452875Z
  CVE-2026-96005:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:38.928697031Z
  CVE-2026-96007:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:39.113706867Z
  CVE-2026-96008:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:39.297981783Z
  CVE-2026-96010:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:39.482366879Z
  CVE-2026-96016:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:39.666786585Z
  CVE-2026-96017:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:39.851184511Z
  CVE-2026-96018:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:40.036673098Z
  CVE-2026-96019:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:40.222369503Z
  CVE-2026-96020:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:40.420455059Z
  CVE-2026-96022:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:40.605313995Z
  CVE-2026-96023:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:40.792034871Z
  CVE-2026-96026:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:40.977050698Z
  CVE-2026-96027:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:41.162430983Z
  CVE-2026-96028:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:41.34843059Z
  CVE-2026-96029:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:41.533130576Z
  CVE-2026-96031:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:41.717619072Z
  CVE-2026-96035:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:41.901536028Z
  CVE-2026-96036:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:42.087267964Z
  CVE-2026-96037:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:42.271419431Z
  CVE-2026-96038:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:42.455798737Z
  CVE-2026-96041:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:42.640302613Z
  CVE-2026-96042:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:42.825191319Z
  CVE-2026-96043:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:43.011001635Z
  CVE-2026-96046:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:03:43.174110902Z
  CVE-2026-96047:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:43.443892676Z
  CVE-2026-96048:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:43.630365542Z
  CVE-2026-96051:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:43.814442608Z
  CVE-2026-96052:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:43.999536844Z
  CVE-2026-96053:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:44.18534283Z
  CVE-2026-96054:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:44.371773446Z
  CVE-2026-96055:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:44.557291412Z
  CVE-2026-96056:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:44.742249819Z
  CVE-2026-96057:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:44.926739774Z
  CVE-2026-96058:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:45.114012121Z
  CVE-2026-96059:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:45.298556476Z
  CVE-2026-96060:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:45.483154193Z
  CVE-2026-96061:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:45.667057689Z
  CVE-2026-96062:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:45.850819965Z
  CVE-2026-96064:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:46.035907421Z
  CVE-2026-96066:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:46.219565217Z
  CVE-2026-96067:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:46.404453573Z
  CVE-2026-96072:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:46.589804009Z
  CVE-2026-96073:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:46.774544716Z
  CVE-2026-96074:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:46.959691692Z
  CVE-2026-96075:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:47.145586288Z
  CVE-2026-96076:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:47.332914374Z
  CVE-2026-96077:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:47.51787337Z
  CVE-2026-96078:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:47.702320256Z
  CVE-2026-96081:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:47.887420642Z
  CVE-2026-96082:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:48.073294288Z
  CVE-2026-96084:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:48.337371823Z
  CVE-2026-96085:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:48.522276989Z
  CVE-2026-96086:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:48.705392456Z
  CVE-2026-96088:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:48.890972002Z
  CVE-2026-96092:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:49.076362178Z
  CVE-2026-96093:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:03:49.206694495Z
  CVE-2026-96097:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:49.47551082Z
  CVE-2026-96101:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:49.660159366Z
  CVE-2026-96102:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:49.844855672Z
  CVE-2026-96103:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:50.030771888Z
  CVE-2026-96107:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:50.216151165Z
  CVE-2026-96110:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:50.40135323Z
  CVE-2026-96112:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:50.586322026Z
  CVE-2026-96115:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:50.770385452Z
  CVE-2026-96117:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:50.955707518Z
  CVE-2026-96122:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:51.141657135Z
  CVE-2026-96124:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:51.328733001Z
  CVE-2026-96126:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:51.512126647Z
  CVE-2026-96127:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:51.696747283Z
  CVE-2026-96129:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:51.88062798Z
  CVE-2026-96133:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:52.064504116Z
  CVE-2026-96134:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:52.248586692Z
  CVE-2026-96137:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:52.434127598Z
  CVE-2026-96139:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:52.619347424Z
  CVE-2026-96144:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:52.80387331Z
  CVE-2026-96150:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:52.990972976Z
  CVE-2026-96152:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:53.175968492Z
  CVE-2026-96153:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:53.361491748Z
  CVE-2026-96155:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:53.548198004Z
  CVE-2026-96156:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:53.73192144Z
  CVE-2026-96157:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:53.916935686Z
  CVE-2026-96158:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:54.102087872Z
  CVE-2026-96160:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:54.287442868Z
  CVE-2026-96162:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:54.472808274Z
  CVE-2026-96164:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:54.65719802Z
  CVE-2026-96168:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:54.844881767Z
  CVE-2026-96171:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:55.030019383Z
  CVE-2026-96172:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:03:55.208890169Z
  CVE-2026-96174:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:55.477301014Z
  CVE-2026-96175:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:55.6615777Z
  CVE-2026-96176:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:55.847056816Z
  CVE-2026-96177:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:56.035035252Z
  CVE-2026-96179:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:56.219984818Z
  CVE-2026-96184:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:56.405021734Z
  CVE-2026-96845:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:56.590893051Z
  CVE-2026-96965:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:56.778513996Z
  CVE-2026-96969:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:56.963266692Z
  CVE-2026-96970:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:57.147405329Z
  CVE-2026-96971:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:57.332814225Z
  CVE-2026-96972:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:57.515933692Z
  CVE-2026-96973:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:57.700106998Z
  CVE-2026-96974:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:57.886028404Z
  CVE-2026-96975:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:58.06987534Z
  CVE-2026-96976:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:58.254193866Z
  CVE-2026-96978:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:58.438948942Z
  CVE-2026-96979:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:58.625332878Z
  CVE-2026-96980:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:58.810483014Z
  CVE-2026-96981:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:58.99697636Z
  CVE-2026-96982:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:59.183447857Z
  CVE-2026-96983:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:59.368238053Z
  CVE-2026-96984:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:59.552091339Z
  CVE-2026-96985:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:59.736728445Z
  CVE-2026-96986:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:59.920899562Z
  CVE-2026-96987:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:04:00.104820448Z
  CVE-2026-96988:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:04:00.288516414Z
  CVE-2026-96989:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:04:00.47229151Z
  CVE-2026-96992:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:04:00.656793566Z
  CVE-2026-96993:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:04:00.841611982Z
  CVE-2026-96994:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:04:01.027061508Z
  CVE-2026-97000:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:04:01.180341955Z
  CVE-2026-97002:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:04:01.450858059Z
  CVE-2026-97006:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:04:01.638473706Z
  CVE-2026-97013:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:04:01.822818482Z
  CVE-2026-97015:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:04:02.008217147Z
  CVE-2026-100204:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:00:25.139728091Z
  CVE-2026-100223:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:00:27.22059164Z
  CVE-2026-102200:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:27.496013594Z
  CVE-2026-102219:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:27.681556021Z
  CVE-2026-102224:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:27.866899787Z
  CVE-2026-102230:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:28.051127213Z
  CVE-2026-102236:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:28.23670501Z
  CVE-2026-102868:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:28.420905546Z
  CVE-2026-103571:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:28.607037382Z
  CVE-2026-105017:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:28.792806678Z
  CVE-2026-105018:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:28.977533175Z
  CVE-2026-105020:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:29.163668931Z
  CVE-2026-105021:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:29.352499747Z
  CVE-2026-105022:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:29.537810344Z
  CVE-2026-105023:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:29.72215374Z
  CVE-2026-105024:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:29.907817766Z
  CVE-2026-105025:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:30.095790802Z
  CVE-2026-105026:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:30.281331228Z
  CVE-2026-105028:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:30.467129685Z
  CVE-2026-105490:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:30.652055701Z
  CVE-2026-105491:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:30.838051517Z
  CVE-2026-105492:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:31.023298363Z
  CVE-2026-105493:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:00:33.038221193Z
  CVE-2026-105494:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:33.310140087Z
  CVE-2026-105495:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:33.494964354Z
  CVE-2026-105496:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:33.6794957Z
  CVE-2026-105497:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:33.864432356Z
  CVE-2026-105498:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:34.049978822Z
  CVE-2026-105499:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:34.234010009Z
  CVE-2026-105501:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:34.417917435Z
  CVE-2026-105503:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:34.603560591Z
  CVE-2026-105504:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:34.789426698Z
  CVE-2026-105505:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:34.974857854Z
  CVE-2026-105506:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:35.15920114Z
  CVE-2026-105507:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:35.343455187Z
  CVE-2026-105509:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:35.527818103Z
  CVE-2026-105510:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:35.711701909Z
  CVE-2026-105511:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:35.897872676Z
  CVE-2026-105512:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:36.084689662Z
  CVE-2026-105513:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:36.269893078Z
  CVE-2026-105515:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:36.455068124Z
  CVE-2026-105518:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:36.638522351Z
  CVE-2026-105520:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:36.824865387Z
  CVE-2026-105522:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:37.008969773Z
  CVE-2026-105524:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:00:37.974756774Z
  CVE-2026-105525:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:38.243761478Z
  CVE-2026-105526:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:38.429427775Z
  CVE-2026-105527:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:38.614613851Z
  CVE-2026-105528:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:38.799207907Z
  CVE-2026-105529:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:38.984756843Z
  CVE-2026-105530:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:39.17039632Z
  CVE-2026-105531:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:39.355152696Z
  CVE-2026-105532:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:39.539817532Z
  CVE-2026-105533:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:39.725392728Z
  CVE-2026-105534:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:39.911048675Z
  CVE-2026-105537:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:40.096464201Z
  CVE-2026-105540:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:40.283186317Z
  CVE-2026-105541:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:40.475951273Z
  CVE-2026-105542:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:40.66110393Z
  CVE-2026-105543:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:40.845875596Z
  CVE-2026-105544:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:41.031355742Z
  CVE-2026-105545:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:41.298421927Z
  CVE-2026-105546:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:41.483831174Z
  CVE-2026-105547:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:41.67379496Z
  CVE-2026-105549:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:41.860108876Z
  CVE-2026-105551:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:42.044433263Z
  CVE-2026-105552:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:42.228218899Z
  CVE-2026-105553:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:42.413731686Z
  CVE-2026-105554:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:42.598894271Z
  CVE-2026-105557:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:42.782825117Z
  CVE-2026-105558:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:42.967331114Z
  CVE-2026-105559:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:00:43.238987638Z
  CVE-2026-105560:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:43.507898483Z
  CVE-2026-105561:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:43.691164769Z
  CVE-2026-105562:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:43.958431284Z
  CVE-2026-105565:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:44.14537567Z
  CVE-2026-105566:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:44.331791787Z
  CVE-2026-105567:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:44.516257593Z
  CVE-2026-105568:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:44.700478289Z
  CVE-2026-105569:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:44.885166225Z
  CVE-2026-105574:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:45.077499282Z
  CVE-2026-105575:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:45.263101028Z
  CVE-2026-105578:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:45.448902745Z
  CVE-2026-105579:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:45.632655651Z
  CVE-2026-105580:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:45.817774267Z
  CVE-2026-105581:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:46.002863124Z
  CVE-2026-105582:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:46.18867978Z
  CVE-2026-105583:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:46.374622506Z
  CVE-2026-105584:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:46.559197453Z
  CVE-2026-105586:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:46.743142409Z
  CVE-2026-105587:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:46.929933305Z
  CVE-2026-105588:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:47.115403601Z
  CVE-2026-105589:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:47.299723818Z
  CVE-2026-105590:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:47.485886134Z
  CVE-2026-105734:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:47.671150341Z
  CVE-2026-108401:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:47.855401766Z
  CVE-2026-108402:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:48.041029803Z
  CVE-2026-108403:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:48.226767079Z
  CVE-2026-108404:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:48.411221486Z
  CVE-2026-108405:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:48.596187122Z
  CVE-2026-108406:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:48.782222288Z
  CVE-2026-108407:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:48.968715964Z
  CVE-2026-108408:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:00:49.250995128Z
  CVE-2026-108409:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:49.521945563Z
  CVE-2026-108410:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:49.706725509Z
  CVE-2026-108411:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:49.891887345Z
  CVE-2026-108412:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:50.077339452Z
  CVE-2026-108413:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:50.262217348Z
  CVE-2026-108414:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:50.446730053Z
  CVE-2026-108415:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:50.63105243Z
  CVE-2026-108416:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:50.816858236Z
  CVE-2026-108417:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:51.006439772Z
  CVE-2026-108418:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:51.191852809Z
  CVE-2026-108419:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:51.376965605Z
  CVE-2026-108421:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:51.560842202Z
  CVE-2026-108423:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:51.744972698Z
  CVE-2026-108424:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:51.930396644Z
  CVE-2026-108425:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:52.115394191Z
  CVE-2026-108447:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:52.301916107Z
  CVE-2026-108469:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:52.485210664Z
  CVE-2026-108470:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:52.66884708Z
  CVE-2026-109454:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:52.854747786Z
  CVE-2026-109455:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:53.039407313Z
  CVE-2026-109456:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:53.223917199Z
  CVE-2026-109457:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:53.409246275Z
  CVE-2026-109459:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:53.594366212Z
  CVE-2026-109460:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:53.779504068Z
  CVE-2026-109462:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:53.965539945Z
  CVE-2026-109463:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:54.150590861Z
  CVE-2026-109464:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:54.340442768Z
  CVE-2026-109466:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:54.525407084Z
  CVE-2026-109467:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:54.70995337Z
  CVE-2026-109469:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:54.895721096Z
  CVE-2026-109472:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:55.080346602Z
  CVE-2026-109473:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:00:55.253451709Z
  CVE-2026-109475:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:55.524571064Z
  CVE-2026-109476:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:55.70885445Z
  CVE-2026-109478:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:55.895795876Z
  CVE-2026-109481:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:56.080336353Z
  CVE-2026-109485:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:56.265590419Z
  CVE-2026-109487:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:56.451765045Z
  CVE-2026-109491:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:56.634971531Z
  CVE-2026-109492:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:56.819387218Z
  CVE-2026-109493:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:57.005402764Z
  CVE-2026-109494:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:57.1896241Z
  CVE-2026-109495:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:57.375863976Z
  CVE-2026-109496:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:57.560710813Z
  CVE-2026-109497:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:57.74317339Z
  CVE-2026-109498:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:57.927288846Z
  CVE-2026-109499:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:58.114837962Z
  CVE-2026-109500:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:58.299458728Z
  CVE-2026-109501:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:58.484259014Z
  CVE-2026-109502:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:58.669419531Z
  CVE-2026-109503:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:58.854007077Z
  CVE-2026-109504:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:59.037565533Z
  CVE-2026-109505:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:59.22236753Z
  CVE-2026-110043:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:59.405850736Z
  CVE-2026-110044:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:59.590332992Z
  CVE-2026-110045:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:59.773926149Z
  CVE-2026-110046:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:00:59.957726455Z
  CVE-2026-110047:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:00.143083811Z
  CVE-2026-110048:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:00.332344377Z
  CVE-2026-110049:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:00.516923673Z
  CVE-2026-110050:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:00.70111985Z
  CVE-2026-110051:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:00.886050036Z
  CVE-2026-110052:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:01.070578802Z
  CVE-2026-110053:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:01:02.728006329Z
  CVE-2026-110054:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:02.996779724Z
  CVE-2026-110055:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:03.18241815Z
  CVE-2026-110056:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:03.368853246Z
  CVE-2026-110057:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:03.553106093Z
  CVE-2026-110058:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:03.737898059Z
  CVE-2026-110059:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:03.923379416Z
  CVE-2026-110060:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:04.107635082Z
  CVE-2026-110061:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:04.292824108Z
  CVE-2026-110062:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:04.479170565Z
  CVE-2026-110064:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:04.665393601Z
  CVE-2026-110065:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:04.850765066Z
  CVE-2026-110066:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:05.035468273Z
  CVE-2026-110067:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:05.220891059Z
  CVE-2026-110068:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:05.405661495Z
  CVE-2026-111285:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:05.590281862Z
  CVE-2026-111286:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:05.773765598Z
  CVE-2026-111287:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:05.959864744Z
  CVE-2026-111288:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:06.147082971Z
  CVE-2026-111289:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:06.331572167Z
  CVE-2026-111290:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:06.517074483Z
  CVE-2026-111291:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:06.70083735Z
  CVE-2026-111292:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:06.885202926Z
  CVE-2026-111293:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:07.071200863Z
  CVE-2026-111294:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:01:08.360579327Z
  CVE-2026-111295:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:08.630958271Z
  CVE-2026-111296:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:08.815505608Z
  CVE-2026-111297:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:08.998469034Z
  CVE-2026-111298:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:09.18463304Z
  CVE-2026-111299:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:09.372978506Z
  CVE-2026-111300:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:09.557811512Z
  CVE-2026-111301:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:09.743209119Z
  CVE-2026-111302:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:09.927317465Z
  CVE-2026-111303:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:10.112345461Z
  CVE-2026-111304:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:10.297695137Z
  CVE-2026-111305:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:10.484107104Z
  CVE-2026-111306:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:10.66880463Z
  CVE-2026-111307:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:10.855393186Z
  CVE-2026-111308:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:11.039841392Z
  CVE-2026-111309:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:11.223895529Z
  CVE-2026-111310:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:11.407541795Z
  CVE-2026-112714:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:11.593687282Z
  CVE-2026-112715:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:11.778719818Z
  CVE-2026-112716:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:11.962590204Z
  CVE-2026-112717:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:12.148134031Z
  CVE-2026-112718:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:12.335194396Z
  CVE-2026-112719:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:12.523804403Z
  CVE-2026-112720:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:12.709045369Z
  CVE-2026-112721:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:12.894852595Z
  CVE-2026-112722:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:13.080211671Z
  CVE-2026-112723:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:01:14.527363613Z
  CVE-2026-112724:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:14.794978398Z
  CVE-2026-112726:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:14.981180824Z
  CVE-2026-112727:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:15.165575951Z
  CVE-2026-112728:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:15.350397607Z
  CVE-2026-112729:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:15.534578844Z
  CVE-2026-112730:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:15.72035609Z
  CVE-2026-112731:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:15.905071636Z
  CVE-2026-112733:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:16.090334852Z
  CVE-2026-112734:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:16.275443978Z
  CVE-2026-112735:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:16.461292974Z
  CVE-2026-112736:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:16.645472291Z
  CVE-2026-112737:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:16.829321278Z
  CVE-2026-112738:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:17.013494424Z
  CVE-2026-112739:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:17.19737922Z
  CVE-2026-112741:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:17.381725976Z
  CVE-2026-112743:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:17.566176503Z
  CVE-2026-112745:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:17.75082862Z
  CVE-2026-112750:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:17.935241166Z
  CVE-2026-112751:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:18.120462072Z
  CVE-2026-112752:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:18.304914449Z
  CVE-2026-112753:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:18.490218455Z
  CVE-2026-112754:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:18.675264511Z
  CVE-2026-112755:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:18.859539668Z
  CVE-2026-112756:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:19.046258444Z
  CVE-2026-112757:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:01:19.333947378Z
  CVE-2026-112758:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:19.604260802Z
  CVE-2026-112759:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:19.791544629Z
  CVE-2026-112760:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:19.976918264Z
  CVE-2026-112761:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:20.16084916Z
  CVE-2026-112762:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:20.349018096Z
  CVE-2026-112763:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:20.533387953Z
  CVE-2026-112764:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:20.716510829Z
  CVE-2026-112765:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:20.901356785Z
  CVE-2026-112766:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:21.085710672Z
  CVE-2026-112789:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:21.269878489Z
  CVE-2026-112790:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:21.455899045Z
  CVE-2026-112791:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:21.644534681Z
  CVE-2026-112792:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:21.829435337Z
  CVE-2026-112793:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:22.013406143Z
  CVE-2026-112794:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:22.19879145Z
  CVE-2026-112795:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:22.383170466Z
  CVE-2026-112796:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:22.567302662Z
  CVE-2026-112797:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:22.751743228Z
  CVE-2026-112798:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:22.937821154Z
  CVE-2026-112799:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:23.127814831Z
  CVE-2026-112800:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:23.313781487Z
  CVE-2026-112801:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:23.497894613Z
  CVE-2026-112802:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:23.68371085Z
  CVE-2026-112803:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:23.870695986Z
  CVE-2026-112804:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:24.055542842Z
  CVE-2026-112805:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:24.240444958Z
  CVE-2026-112806:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:24.424804405Z
  CVE-2026-112807:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:24.610362511Z
  CVE-2026-112808:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:24.794552187Z
  CVE-2026-112809:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:24.980259463Z
  CVE-2026-112810:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:01:25.259840157Z
  CVE-2026-112811:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:25.61741105Z
  CVE-2026-112812:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:25.804008546Z
  CVE-2026-112813:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:25.989857573Z
  CVE-2026-112814:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:26.175154239Z
  CVE-2026-112965:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:26.361068495Z
  CVE-2026-112966:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:26.545084851Z
  CVE-2026-112967:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:26.811584967Z
  CVE-2026-112968:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:26.998040123Z
  CVE-2026-112969:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:27.183936629Z
  CVE-2026-112970:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:27.371006675Z
  CVE-2026-112971:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:27.557236422Z
  CVE-2026-112972:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:27.741227508Z
  CVE-2026-112973:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:27.927033314Z
  CVE-2026-112974:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:28.11494094Z
  CVE-2026-112975:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:28.301414006Z
  CVE-2026-112976:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:28.485736332Z
  CVE-2026-112977:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:28.671326889Z
  CVE-2026-112978:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:28.856474616Z
  CVE-2026-112979:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:29.042712841Z
  CVE-2026-112980:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:29.229312518Z
  CVE-2026-112981:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:29.414300844Z
  CVE-2026-112982:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:29.599556131Z
  CVE-2026-112984:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:29.787290097Z
  CVE-2026-112985:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:29.972512293Z
  CVE-2026-112986:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:30.157181169Z
  CVE-2026-112987:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:30.342922175Z
  CVE-2026-112988:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:30.528310701Z
  CVE-2026-112989:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:30.714199658Z
  CVE-2026-112990:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:30.899330283Z
  CVE-2026-113748:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:31.08509349Z
  CVE-2026-113749:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:01:31.219450818Z
  CVE-2026-113750:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:31.489070532Z
  CVE-2026-113751:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:31.674051459Z
  CVE-2026-113752:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:31.860148335Z
  CVE-2026-113753:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:32.044726501Z
  CVE-2026-113754:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:32.230264248Z
  CVE-2026-113755:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:32.419792493Z
  CVE-2026-113756:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:32.6054118Z
  CVE-2026-113757:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:32.790498166Z
  CVE-2026-113758:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:32.975133952Z
  CVE-2026-113759:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:33.160482118Z
  CVE-2026-113760:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:33.346671025Z
  CVE-2026-113761:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:33.532061991Z
  CVE-2026-113762:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:33.716817207Z
  CVE-2026-113763:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:33.902329443Z
  CVE-2026-113764:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:34.08717861Z
  CVE-2026-113765:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:34.272077176Z
  CVE-2026-113766:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:34.458884263Z
  CVE-2026-113767:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:34.644817989Z
  CVE-2026-113768:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:34.831017835Z
  CVE-2026-113769:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:35.022090181Z
  CVE-2026-113770:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:35.208726927Z
  CVE-2026-113771:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:35.393333093Z
  CVE-2026-113772:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:35.578509169Z
  CVE-2026-113773:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:35.763693225Z
  CVE-2026-113814:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:35.947772601Z
  CVE-2026-113815:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:36.133236908Z
  CVE-2026-113816:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:36.318693814Z
  CVE-2026-113817:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:36.50414897Z
  CVE-2026-113818:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:36.692446497Z
  CVE-2026-113819:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:36.876401453Z
  CVE-2026-113820:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:37.05988847Z
  CVE-2026-113821:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:01:37.189567077Z
  CVE-2026-113822:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:37.458433851Z
  CVE-2026-113823:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:37.642354288Z
  CVE-2026-113825:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:37.827107984Z
  CVE-2026-113842:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:38.01334168Z
  CVE-2026-113843:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:38.197817797Z
  CVE-2026-113844:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:38.383730813Z
  CVE-2026-113847:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:38.56954984Z
  CVE-2026-113848:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:38.757984715Z
  CVE-2026-113855:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:38.942990112Z
  CVE-2026-113856:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:39.132965338Z
  CVE-2026-113859:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:39.318502774Z
  CVE-2026-113860:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:39.50509377Z
  CVE-2026-113861:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:39.688779257Z
  CVE-2026-113862:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:39.874176093Z
  CVE-2026-113863:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:40.076038729Z
  CVE-2026-113864:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:40.268405665Z
  CVE-2026-113865:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:40.53380721Z
  CVE-2026-114146:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:40.720014087Z
  CVE-2026-114147:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:40.906242942Z
  CVE-2026-114149:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:41.091803399Z
  CVE-2026-114150:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:41.277706625Z
  CVE-2026-114151:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:41.463518831Z
  CVE-2026-114152:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:41.647868488Z
  CVE-2026-114154:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:41.833258354Z
  CVE-2026-114155:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:42.018016301Z
  CVE-2026-114156:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:42.203892757Z
  CVE-2026-114157:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:42.390561584Z
  CVE-2026-114158:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:42.576322801Z
  CVE-2026-114159:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:42.760086347Z
  CVE-2026-114160:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:42.945336675Z
  CVE-2026-114161:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:01:43.068902742Z
  CVE-2026-114162:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:43.336629607Z
  CVE-2026-114164:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:43.521427573Z
  CVE-2026-114165:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:43.70751277Z
  CVE-2026-114166:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:43.893025216Z
  CVE-2026-114167:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:44.079435743Z
  CVE-2026-114169:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:44.264632039Z
  CVE-2026-114170:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:44.450697895Z
  CVE-2026-114171:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:44.635338151Z
  CVE-2026-116697:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:44.819926538Z
  CVE-2026-116698:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:45.004964834Z
  CVE-2026-116699:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:45.18965138Z
  CVE-2026-116700:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:45.377296206Z
  CVE-2026-116706:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:45.560737192Z
  CVE-2026-116707:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:45.746367608Z
  CVE-2026-116710:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:45.930618114Z
  CVE-2026-116714:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:46.11717052Z
  CVE-2026-116717:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:46.302851306Z
  CVE-2026-116718:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:46.489740292Z
  CVE-2026-116719:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:46.676464068Z
  CVE-2026-116720:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:46.862469584Z
  CVE-2026-116721:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:47.046697361Z
  CVE-2026-116722:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:47.232115987Z
  CVE-2026-116922:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:47.418348453Z
  CVE-2026-116923:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:47.603216299Z
  CVE-2026-116925:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:47.790851994Z
  CVE-2026-116926:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:47.97656584Z
  CVE-2026-116927:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:48.160627886Z
  CVE-2026-116928:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:48.349762262Z
  CVE-2026-116929:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:48.536357408Z
  CVE-2026-116930:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:48.720828144Z
  CVE-2026-116931:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:48.90870408Z
  CVE-2026-116932:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:49.094397126Z
  CVE-2026-116933:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:01:49.280027113Z
  CVE-2026-116934:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:49.549003638Z
  CVE-2026-116935:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:49.733281174Z
  CVE-2026-116936:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:49.91927081Z
  CVE-2026-116937:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:50.106204736Z
  CVE-2026-116938:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:50.290352923Z
  CVE-2026-116939:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:50.475791498Z
  CVE-2026-116940:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:50.660693214Z
  CVE-2026-116941:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:50.84489779Z
  CVE-2026-116942:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:51.031087846Z
  CVE-2026-116943:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:51.215661962Z
  CVE-2026-116944:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:51.402964308Z
  CVE-2026-116945:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:51.586866603Z
  CVE-2026-116946:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:51.77187838Z
  CVE-2026-116947:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:51.955830666Z
  CVE-2026-118102:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:52.139844472Z
  CVE-2026-118103:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:52.328587798Z
  CVE-2026-118104:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:52.512951124Z
  CVE-2026-118105:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:52.69674459Z
  CVE-2026-118106:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:52.881426346Z
  CVE-2026-118108:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:53.073950132Z
  CVE-2026-118109:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:53.258809468Z
  CVE-2026-118110:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:53.444180534Z
  CVE-2026-118111:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:53.62919439Z
  CVE-2026-118112:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:53.815027546Z
  CVE-2026-118113:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:54.001804442Z
  CVE-2026-118114:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:54.187564638Z
  CVE-2026-118115:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:54.372263775Z
  CVE-2026-118116:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:54.556396691Z
  CVE-2026-118117:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:54.742210067Z
  CVE-2026-118118:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:54.926151993Z
  CVE-2026-118119:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:55.111176619Z
  CVE-2026-118120:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:01:55.253203346Z
  CVE-2026-118123:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:55.52241539Z
  CVE-2026-118124:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:55.707825536Z
  CVE-2026-118125:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:55.893724303Z
  CVE-2026-118126:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:56.081403439Z
  CVE-2026-118137:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:56.270784585Z
  CVE-2026-118138:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:56.456330011Z
  CVE-2026-118140:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:56.640458147Z
  CVE-2026-118141:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:56.824900223Z
  CVE-2026-118142:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:57.009764289Z
  CVE-2026-118143:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:57.193687795Z
  CVE-2026-118144:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:57.379868472Z
  CVE-2026-118145:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:57.564516857Z
  CVE-2026-118146:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:57.748506633Z
  CVE-2026-118148:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:57.934272629Z
  CVE-2026-118149:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:58.119180105Z
  CVE-2026-118150:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:58.304842681Z
  CVE-2026-118151:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:58.488379487Z
  CVE-2026-118152:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:58.671994303Z
  CVE-2026-118153:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:58.858280019Z
  CVE-2026-118154:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:59.041380365Z
  CVE-2026-118157:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:59.226886721Z
  CVE-2026-118207:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:59.412313167Z
  CVE-2026-118208:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:59.598421863Z
  CVE-2026-118213:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:59.781705319Z
  CVE-2026-118214:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:01:59.967747145Z
  CVE-2026-118215:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:00.153154081Z
  CVE-2026-118216:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:00.338231088Z
  CVE-2026-118217:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:00.522695554Z
  CVE-2026-118218:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:00.70820802Z
  CVE-2026-118219:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:00.892995146Z
  CVE-2026-118220:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:01.080129162Z
  CVE-2026-118221:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:02:01.205467399Z
  CVE-2026-118222:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:01.473397244Z
  CVE-2026-118223:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:01.65862256Z
  CVE-2026-118224:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:01.843404456Z
  CVE-2026-118225:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:02.028811762Z
  CVE-2026-118226:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:02.213857409Z
  CVE-2026-118227:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:02.399389945Z
  CVE-2026-118228:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:02.58695319Z
  CVE-2026-118229:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:02.772294816Z
  CVE-2026-118232:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:02.959944383Z
  CVE-2026-118277:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:03.145005599Z
  CVE-2026-118278:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:03.330054674Z
  CVE-2026-118279:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:03.517396441Z
  CVE-2026-118280:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:03.704802657Z
  CVE-2026-118283:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:03.890170633Z
  CVE-2026-118288:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:04.082111769Z
  CVE-2026-118292:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:04.267691775Z
  CVE-2026-118293:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:04.451932542Z
  CVE-2026-118294:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:04.635870398Z
  CVE-2026-118295:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:04.824722564Z
  CVE-2026-118296:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:05.01405889Z
  CVE-2026-118297:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:05.198749626Z
  CVE-2026-118298:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:05.383584192Z
  CVE-2026-118299:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:05.568425488Z
  CVE-2026-118300:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:05.751833124Z
  CVE-2026-118301:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:05.93693846Z
  CVE-2026-118302:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:06.120523076Z
  CVE-2026-118700:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:06.305541992Z
  CVE-2026-118701:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:06.490079939Z
  CVE-2026-118702:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:06.674247064Z
  CVE-2026-118703:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:06.858834251Z
  CVE-2026-118704:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:07.044707647Z
  CVE-2026-118705:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:02:07.176703604Z
  CVE-2026-118706:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:07.444343668Z
  CVE-2026-118707:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:07.627950644Z
  CVE-2026-118708:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:07.811562101Z
  CVE-2026-118709:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:07.996227187Z
  CVE-2026-118710:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:08.182054623Z
  CVE-2026-118711:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:08.369130688Z
  CVE-2026-118712:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:08.554429635Z
  CVE-2026-118713:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:08.74288033Z
  CVE-2026-118714:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:08.926690456Z
  CVE-2026-118715:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:09.111132073Z
  CVE-2026-118716:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:09.297451539Z
  CVE-2026-118717:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:09.482030095Z
  CVE-2026-118718:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:09.668120361Z
  CVE-2026-118719:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:09.853848167Z
  CVE-2026-118720:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:10.040313483Z
  CVE-2026-118721:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:10.226718729Z
  CVE-2026-118722:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:10.410065135Z
  CVE-2026-118723:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:10.59397872Z
  CVE-2026-118724:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:10.778558676Z
  CVE-2026-118725:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:10.963685822Z
  CVE-2026-118726:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:11.147646018Z
  CVE-2026-118727:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:11.332839954Z
  CVE-2026-118728:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:11.51925154Z
  CVE-2026-118729:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:11.705384995Z
  CVE-2026-118730:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:11.889528422Z
  CVE-2026-118731:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:12.074774047Z
  CVE-2026-118732:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:12.259811354Z
  CVE-2026-118735:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:12.445097599Z
  CVE-2026-118736:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:12.629000806Z
  CVE-2026-118737:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:12.812663522Z
  CVE-2026-118739:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:12.997830238Z
  CVE-2026-118741:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:02:13.121282045Z
  CVE-2026-118742:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:13.392524379Z
  CVE-2026-118745:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:13.577083056Z
  CVE-2026-118746:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:13.762098952Z
  CVE-2026-118747:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:13.947152358Z
  CVE-2026-118748:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:14.133268744Z
  CVE-2026-118749:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:14.31917448Z
  CVE-2026-118750:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:14.509168876Z
  CVE-2026-119382:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:14.693581732Z
  CVE-2026-119383:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:14.880317338Z
  CVE-2026-119385:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:15.066709954Z
  CVE-2026-119386:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:15.25314876Z
  CVE-2026-119387:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:15.440063295Z
  CVE-2026-119388:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:15.623127801Z
  CVE-2026-119389:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:15.812922067Z
  CVE-2026-119390:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:16.000322064Z
  CVE-2026-119391:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:16.18701067Z
  CVE-2026-119392:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:16.371847456Z
  CVE-2026-119393:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:16.557764812Z
  CVE-2026-119394:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:16.741500969Z
  CVE-2026-119395:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:16.925910275Z
  CVE-2026-119396:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:17.112899051Z
  CVE-2026-119397:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:17.296325167Z
  CVE-2026-119398:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:17.481112763Z
  CVE-2026-119399:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:17.665564959Z
  CVE-2026-119401:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:17.851707585Z
  CVE-2026-119402:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:18.038142111Z
  CVE-2026-119403:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:18.224013727Z
  CVE-2026-119404:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:18.408104023Z
  CVE-2026-119405:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:18.594293698Z
  CVE-2026-119816:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:18.780132745Z
  CVE-2026-119817:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:18.9665134Z
  CVE-2026-119818:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:02:19.107312598Z
  CVE-2026-119821:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:19.381123322Z
  CVE-2026-119822:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:19.565416318Z
  CVE-2026-119823:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:19.750676864Z
  CVE-2026-119824:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:19.936336871Z
  CVE-2026-119825:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:20.122004087Z
  CVE-2026-119826:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:20.306155193Z
  CVE-2026-119827:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:20.491699509Z
  CVE-2026-119829:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:20.680366204Z
  CVE-2026-119830:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:20.86665944Z
  CVE-2026-119831:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:21.052735727Z
  CVE-2026-119832:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:21.238150023Z
  CVE-2026-119833:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:21.424007739Z
  CVE-2026-119834:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:21.611243445Z
  CVE-2026-119835:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:21.79867384Z
  CVE-2026-119836:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:21.985121107Z
  CVE-2026-119837:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:22.169393793Z
  CVE-2026-119838:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:22.354944358Z
  CVE-2026-119839:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:22.540543174Z
  CVE-2026-119840:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:22.72589825Z
  CVE-2026-119841:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:22.911902456Z
  CVE-2026-119844:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:23.096591102Z
  CVE-2026-119846:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:23.282090379Z
  CVE-2026-119847:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:23.467721305Z
  CVE-2026-119848:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:23.651346901Z
  CVE-2026-119849:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:23.835554027Z
  CVE-2026-119851:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:24.022483124Z
  CVE-2026-119852:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:24.2078768Z
  CVE-2026-119853:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:24.394854036Z
  CVE-2026-119855:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:24.579902192Z
  CVE-2026-119856:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:24.765416548Z
  CVE-2026-119857:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:24.951375544Z
  CVE-2026-119858:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:02:25.091134571Z
  CVE-2026-119859:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:25.369906535Z
  CVE-2026-119860:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:25.555459571Z
  CVE-2026-119861:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:25.741031907Z
  CVE-2026-119862:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:25.924584733Z
  CVE-2026-119865:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:26.109263709Z
  CVE-2026-119866:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:26.293692936Z
  CVE-2026-119867:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:26.478978982Z
  CVE-2026-119868:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:26.663712558Z
  CVE-2026-119869:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:26.847972394Z
  CVE-2026-119870:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:27.0333607Z
  CVE-2026-119871:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:27.218378816Z
  CVE-2026-119872:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:27.403968332Z
  CVE-2026-119873:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:27.589407468Z
  CVE-2026-119874:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:27.772663284Z
  CVE-2026-119875:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:27.95792333Z
  CVE-2026-119876:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:28.144471446Z
  CVE-2026-119880:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:28.328905752Z
  CVE-2026-119881:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:28.513350869Z
  CVE-2026-119882:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:28.697208634Z
  CVE-2026-119883:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:28.88713254Z
  CVE-2026-119884:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:29.071372926Z
  CVE-2026-119885:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:29.256386922Z
  CVE-2026-119886:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:29.443502249Z
  CVE-2026-119887:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:29.627883275Z
  CVE-2026-119888:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:29.813533931Z
  CVE-2026-119889:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:29.999152766Z
  CVE-2026-119890:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:30.183197962Z
  CVE-2026-119892:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:30.372329799Z
  CVE-2026-119893:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:30.556776515Z
  CVE-2026-119894:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:30.740918531Z
  CVE-2026-119895:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:30.927242737Z
  CVE-2026-119898:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:31.114032763Z
  CVE-2026-119899:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:02:31.24822779Z
  CVE-2026-119900:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:31.523785085Z
  CVE-2026-119901:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:31.709382101Z
  CVE-2026-119903:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:31.894534667Z
  CVE-2026-119904:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:32.080941422Z
  CVE-2026-119905:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:32.264149498Z
  CVE-2026-119906:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:32.448434505Z
  CVE-2026-119907:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:32.63348073Z
  CVE-2026-119908:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:32.817896837Z
  CVE-2026-119909:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:33.005692143Z
  CVE-2026-119910:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:33.192328009Z
  CVE-2026-119912:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:33.378195294Z
  CVE-2026-119913:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:33.562957871Z
  CVE-2026-119914:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:33.748851227Z
  CVE-2026-119916:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:33.935581383Z
  CVE-2026-119917:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:34.12017675Z
  CVE-2026-119918:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:34.305964376Z
  CVE-2026-119919:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:34.492189252Z
  CVE-2026-119921:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:34.676556478Z
  CVE-2026-119925:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:34.865871274Z
  CVE-2026-119928:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:35.0507765Z
  CVE-2026-119929:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:35.235910996Z
  CVE-2026-119931:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:35.419901222Z
  CVE-2026-119932:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:35.605238138Z
  CVE-2026-119933:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:35.788732804Z
  CVE-2026-119934:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:35.97394332Z
  CVE-2026-119935:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:36.159126056Z
  CVE-2026-119936:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:36.343671742Z
  CVE-2026-119937:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:36.527680208Z
  CVE-2026-119938:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:36.714278734Z
  CVE-2026-119939:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:36.89916059Z
  CVE-2026-119940:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:37.084759906Z
  CVE-2026-119941:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:02:37.210263524Z
  CVE-2026-119942:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:37.489024858Z
  CVE-2026-119943:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:37.674672234Z
  CVE-2026-119944:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:37.85873025Z
  CVE-2026-119945:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:38.049762716Z
  CVE-2026-119946:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:38.236399062Z
  CVE-2026-119947:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:38.420708269Z
  CVE-2026-119948:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:38.604800914Z
  CVE-2026-119950:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:38.79108354Z
  CVE-2026-119951:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:38.976203646Z
  CVE-2026-119952:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:39.162969392Z
  CVE-2026-119953:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:39.347982728Z
  CVE-2026-119954:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:39.531464064Z
  CVE-2026-119955:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:39.71588263Z
  CVE-2026-119957:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:39.901727156Z
  CVE-2026-119958:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:40.086905202Z
  CVE-2026-119959:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:40.271052179Z
  CVE-2026-119960:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:40.457380465Z
  CVE-2026-119961:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:40.641688471Z
  CVE-2026-119962:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:40.825748777Z
  CVE-2026-119963:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:41.010042583Z
  CVE-2026-119964:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:41.1937277Z
  CVE-2026-119965:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:41.379087716Z
  CVE-2026-119966:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:41.564199362Z
  CVE-2026-119967:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:41.749779658Z
  CVE-2026-119969:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:41.934228254Z
  CVE-2026-119970:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:42.12011789Z
  CVE-2026-119971:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:42.307851556Z
  CVE-2026-119972:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:42.493430822Z
  CVE-2026-119974:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:42.682127918Z
  CVE-2026-119975:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:42.866809633Z
  CVE-2026-119976:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:43.050982729Z
  CVE-2026-119981:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:02:43.187546797Z
  CVE-2026-119982:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:43.454867251Z
  CVE-2026-119983:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:43.640129797Z
  CVE-2026-119985:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:43.824736503Z
  CVE-2026-119986:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:44.008634549Z
  CVE-2026-119987:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:44.193983305Z
  CVE-2026-119988:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:44.383515951Z
  CVE-2026-119989:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:44.567906188Z
  CVE-2026-119990:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:44.753471414Z
  CVE-2026-119991:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:44.93736928Z
  CVE-2026-119992:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:45.121518106Z
  CVE-2026-119993:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:45.306036312Z
  CVE-2026-119995:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:45.491785468Z
  CVE-2026-119996:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:45.675911654Z
  CVE-2026-119997:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:45.8617256Z
  CVE-2026-119998:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:46.046891836Z
  CVE-2026-119999:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:46.231859252Z
  CVE-2026-120000:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:46.415924938Z
  CVE-2026-120001:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:46.600131024Z
  CVE-2026-120002:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:46.786353481Z
  CVE-2026-120003:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:46.971244777Z
  CVE-2026-120005:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:47.155692362Z
  CVE-2026-120006:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:47.344302619Z
  CVE-2026-120778:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:47.529233675Z
  CVE-2026-120779:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:47.713703371Z
  CVE-2026-120780:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:47.898439107Z
  CVE-2026-120782:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:48.082775813Z
  CVE-2026-120783:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:48.267838379Z
  CVE-2026-120785:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:48.452989765Z
  CVE-2026-120786:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:48.637542331Z
  CVE-2026-120788:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:48.822698447Z
  CVE-2026-120789:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:49.006378153Z
  CVE-2026-120790:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:02:52.271643064Z
  CVE-2026-120791:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:52.539379409Z
  CVE-2026-120792:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:52.724772595Z
  CVE-2026-120796:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:52.909296611Z
  CVE-2026-121660:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:53.096072197Z
  CVE-2026-121661:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:53.279869663Z
  CVE-2026-121662:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:53.465617949Z
  CVE-2026-121663:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:53.650090576Z
  CVE-2026-121664:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:53.833408882Z
  CVE-2026-121665:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:54.020587238Z
  CVE-2026-121668:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:54.204847594Z
  CVE-2026-121669:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:54.39400327Z
  CVE-2026-121670:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:54.579252906Z
  CVE-2026-121671:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:54.790953262Z
  CVE-2026-121673:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:55.001760677Z
  CVE-2026-121674:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:02:55.159072154Z
  CVE-2026-121675:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:55.430850728Z
  CVE-2026-121677:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:55.614923505Z
  CVE-2026-121678:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:55.798776631Z
  CVE-2026-121680:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:55.983974336Z
  CVE-2026-121681:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:56.169792272Z
  CVE-2026-122162:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:56.354986759Z
  CVE-2026-122163:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:56.541109845Z
  CVE-2026-122164:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:56.724563201Z
  CVE-2026-122165:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:56.910352987Z
  CVE-2026-122166:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:57.094627963Z
  CVE-2026-122167:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:57.279968959Z
  CVE-2026-122168:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:57.468800985Z
  CVE-2026-122169:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:57.654916101Z
  CVE-2026-122170:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:57.839803737Z
  CVE-2026-122171:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:58.024445553Z
  CVE-2026-122172:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:58.209958869Z
  CVE-2026-122173:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:58.394876716Z
  CVE-2026-122174:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:58.580288321Z
  CVE-2026-122175:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:58.763656568Z
  CVE-2026-122176:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:58.948820334Z
  CVE-2026-122177:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:59.13306886Z
  CVE-2026-122179:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:59.318856606Z
  CVE-2026-122182:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:59.502718773Z
  CVE-2026-122183:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:59.689352818Z
  CVE-2026-122194:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:02:59.873744005Z
  CVE-2026-122196:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:00.06824075Z
  CVE-2026-122198:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:00.253533946Z
  CVE-2026-122297:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:00.436873362Z
  CVE-2026-122474:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:00.623270538Z
  CVE-2026-122475:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:00.808546894Z
  CVE-2026-122979:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:00.994388311Z
  CVE-2026-122984:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:03:01.551409259Z
  CVE-2026-122985:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:01.825540603Z
  CVE-2026-122986:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:02.009935139Z
  CVE-2026-122987:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:02.193463545Z
  CVE-2026-122988:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:02.377375362Z
  CVE-2026-123375:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:02.561336888Z
  CVE-2026-123376:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:02.746154154Z
  CVE-2026-123377:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:02.929826969Z
  CVE-2026-123378:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:03.114735726Z
  CVE-2026-123379:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:03.324297821Z
  CVE-2026-123380:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:03.509661918Z
  CVE-2026-123381:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:03.693925064Z
  CVE-2026-123382:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:03.88034668Z
  CVE-2026-123383:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:04.065711845Z
  CVE-2026-123384:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:04.250634301Z
  CVE-2026-123385:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:04.436312888Z
  CVE-2026-123387:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:04.620689564Z
  CVE-2026-123388:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:04.80592116Z
  CVE-2026-123389:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:04.991147046Z
  CVE-2026-123390:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:05.175890332Z
  CVE-2026-123391:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:05.361771278Z
  CVE-2026-123394:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:05.545353304Z
  CVE-2026-123395:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:05.73049014Z
  CVE-2026-124170:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:05.914982416Z
  CVE-2026-124174:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:06.104902632Z
  CVE-2026-124176:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:06.290612209Z
  CVE-2026-124178:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:06.475361054Z
  CVE-2026-124179:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:06.659986881Z
  CVE-2026-124183:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:06.843918126Z
  CVE-2026-124185:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:07.028145983Z
  CVE-2026-124187:
    status: verified
    source: nvd
    checked_at: 2026-11-21T20:03:07.19047803Z
  CVE-2026-124210:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:07.458586334Z
  CVE-2026-124224:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:07.64366397Z
  CVE-2026-124225:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:07.828143126Z
  CVE-2026-124226:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:08.016852662Z
  CVE-2026-124227:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:08.201228548Z
  CVE-2026-124228:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:08.390494134Z
  CVE-2026-124229:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:08.5754516Z
  CVE-2026-124233:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:08.759865686Z
  CVE-2026-125134:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:08.946002842Z
  CVE-2026-125135:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:09.133307748Z
  CVE-2026-125136:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:09.318797664Z
  CVE-2026-125137:
    status: verified
    source: cve_program
    checked_at: 2026-11-21T20:03:09.505392781Z
cves:
  - id: CVE-2026-109469
    epss: 0.01221
    kev_status: "false"
  - id: CVE-2026-109454
    product: Office SharePoint
    kev_status: "false"
  - id: CVE-2026-120002
    product: SharePoint
    kev_status: "false"
  - id: CVE-2026-80095
    kev_status: "false"
  - id: CVE-2026-105505
    kev_status: "false"
  - id: CVE-2026-105586
    kev_status: "false"
  - id: CVE-2026-88176
    kev_status: "false"
  - id: CVE-2026-114167
    kev_status: "false"
  - id: CVE-2026-114164
    kev_status: "false"
  - id: CVE-2026-109485
    kev_status: "false"
  - id: CVE-2026-105578
    kev_status: "false"
  - id: CVE-2026-109455
    kev_status: "false"
  - id: CVE-2026-109491
    kev_status: "false"
  - id: CVE-2026-70120
    kev_status: "false"
  - id: CVE-2026-109492
    kev_status: "false"
  - id: CVE-2026-114165
    kev_status: "false"
  - id: CVE-2026-109487
    kev_status: "false"
  - id: CVE-2026-96054
    kev_status: "false"
  - id: CVE-2026-108447
    kev_status: "false"
  - id: CVE-2026-88236
    epss: 0.01054
    kev_status: "false"
  - id: CVE-2026-109472
    epss: 0.0159
    kev_status: "false"
  - id: CVE-2026-109460
    kev_status: "false"
  - id: CVE-2026-105512
    epss: 0.0133
    kev_status: "false"
  - id: CVE-2026-95896
    kev_status: "false"
  - id: CVE-2026-96158
    kev_status: "false"
  - id: CVE-2026-95901
    kev_status: "false"
  - id: CVE-2026-96078
    kev_status: "false"
  - id: CVE-2026-85838
    kev_status: "false"
  - id: CVE-2026-109456
    kev_status: "false"
  - id: CVE-2026-109466
    kev_status: "false"
  - id: CVE-2026-113759
    kev_status: "false"
  - id: CVE-2026-95891
    kev_status: "false"
  - id: CVE-2026-112982
    kev_status: "false"
  - id: CVE-2026-96157
    kev_status: "false"
  - id: CVE-2026-112807
    epss: 0.01231
    kev_status: "false"
  - id: CVE-2026-85839
    kev_status: "false"
  - id: CVE-2026-69901
    kev_status: "false"
  - id: CVE-2026-95882
    epss: 0.01105
    kev_status: "false"
  - id: CVE-2026-112974
    kev_status: "false"
  - id: CVE-2026-109464
    epss: 0.0192
    kev_status: "false"
  - id: CVE-2026-112985
    kev_status: "false"
  - id: CVE-2026-119991
    kev_status: "false"
  - id: CVE-2026-122196
    kev_status: "false"
  - id: CVE-2026-109494
    kev_status: "false"
  - id: CVE-2026-110050
    kev_status: "false"
  - id: CVE-2026-110057
    kev_status: "false"
  - id: CVE-2026-108470
    kev_status: "false"
  - id: CVE-2026-112754
    kev_status: "false"
  - id: CVE-2026-109499
    epss: 0.01034
    kev_status: "false"
  - id: CVE-2026-112724
    kev_status: "false"
  - id: CVE-2026-111295
    kev_status: "false"
  - id: CVE-2026-112716
    kev_status: "false"
  - id: CVE-2026-88222
    cvss: 8.8
    epss: 0.00608
    kev_status: "false"
  - id: CVE-2026-110045
    kev_status: "false"
  - id: CVE-2026-111309
    epss: 0.01081
    kev_status: "false"
  - id: CVE-2026-122194
    kev_status: "false"
  - id: CVE-2026-109504
    kev_status: "false"
  - id: CVE-2026-105492
    kev_status: "false"
  - id: CVE-2026-118208
    kev_status: "false"
  - id: CVE-2026-110059
    kev_status: "false"
  - id: CVE-2026-111304
    kev_status: "false"
  - id: CVE-2026-110056
    kev_status: "false"
  - id: CVE-2026-111288
    kev_status: "false"
  - id: CVE-2026-112718
    kev_status: "false"
  - id: CVE-2026-96150
    kev_status: "false"
  - id: CVE-2026-123391
    product: Office SharePoint
    kev_status: "false"
  - id: CVE-2026-109493
    kev_status: "false"
  - id: CVE-2026-119987
    kev_status: "false"
  - id: CVE-2026-111292
    epss: 0.01045
    kev_status: "false"
  - id: CVE-2026-110049
    kev_status: "false"
  - id: CVE-2026-112734
    kev_status: "false"
  - id: CVE-2026-111306
    kev_status: "false"
  - id: CVE-2026-120789
    epss: 0.01044
    kev_status: "false"
  - id: CVE-2026-123383
    kev_status: "false"
  - id: CVE-2026-123384
    kev_status: "false"
  - id: CVE-2026-108469
    kev_status: "false"
  - id: CVE-2026-110043
    epss: 0.01104
    kev_status: "false"
  - id: CVE-2026-110064
    kev_status: "false"
  - id: CVE-2026-112714
    kev_status: "false"
  - id: CVE-2026-118149
    epss: 0.01119
    kev_status: "false"
  - id: CVE-2026-123376
    kev_status: "false"
  - id: CVE-2026-111285
    epss: 0.01057
    kev_status: "false"
  - id: CVE-2026-112715
    kev_status: "false"
  - id: CVE-2026-123375
    kev_status: "false"
  - id: CVE-2026-110061
    kev_status: "false"
  - id: CVE-2026-109495
    kev_status: "false"
  - id: CVE-2026-110053
    cvss: 7.5
    epss: 0.00689
    kev_status: "false"
  - id: CVE-2026-110060
    kev_status: "false"
  - id: CVE-2026-114162
    kev_status: "false"
  - id: CVE-2026-118150
    kev_status: "false"
  - id: CVE-2026-109501
    kev_status: "false"
  - id: CVE-2026-120785
    kev_status: "false"
  - id: CVE-2026-110067
    epss: 0.01079
    kev_status: "false"
  - id: CVE-2026-111305
    kev_status: "false"
  - id: CVE-2026-112729
    kev_status: "false"
  - id: CVE-2026-118207
    epss: 0.01176
    kev_status: "false"
  - id: CVE-2026-123378
    kev_status: "false"
  - id: CVE-2026-112720
    kev_status: "false"
  - id: CVE-2026-124179
    epss: 0.01045
    kev_status: "false"
  - id: CVE-2026-111296
    kev_status: "false"
  - id: CVE-2026-112719
    kev_status: "false"
  - id: CVE-2026-120791
    kev_status: "false"
  - id: CVE-2026-111298
    kev_status: "false"
  - id: CVE-2026-110047
    epss: 0.01079
    kev_status: "false"
  - id: CVE-2026-111287
    kev_status: "false"
  - id: CVE-2026-124187
    cvss: 8.8
    epss: 0.0082
    kev_status: "false"
  - id: CVE-2026-122987
    kev_status: "false"
  - id: CVE-2026-111310
    kev_status: "false"
  - id: CVE-2026-110054
    kev_status: "false"
  - id: CVE-2026-112735
    kev_status: "false"
  - id: CVE-2026-111307
    kev_status: "false"
  - id: CVE-2026-124227
    kev_status: "false"
  - id: CVE-2026-111302
    kev_status: "false"
  - id: CVE-2026-112722
    kev_status: "false"
  - id: CVE-2026-111299
    kev_status: "false"
  - id: CVE-2026-109502
    kev_status: "false"
  - id: CVE-2026-112739
    kev_status: "false"
  - id: CVE-2026-122172
    kev_status: "false"
  - id: CVE-2026-124233
    kev_status: "false"
  - id: CVE-2026-119937
    kev_status: "false"
  - id: CVE-2026-110046
    kev_status: "false"
  - id: CVE-2026-119816
    kev_status: "false"
  - id: CVE-2026-110066
    epss: 0.01045
    kev_status: "false"
  - id: CVE-2026-112738
    kev_status: "false"
  - id: CVE-2026-109498
    kev_status: "false"
  - id: CVE-2026-110068
    epss: 0.01081
    kev_status: "false"
  - id: CVE-2026-112721
    kev_status: "false"
  - id: CVE-2026-124174
    kev_status: "false"
  - id: CVE-2026-124185
    kev_status: "false"
  - id: CVE-2026-96067
    epss: 0.01014
    kev_status: "false"
  - id: CVE-2026-110058
    kev_status: "false"
  - id: CVE-2026-116928
    epss: 0.08959
    kev_status: "false"
  - id: CVE-2026-119943
    kev_status: "false"
  - id: CVE-2026-116718
    kev_status: "false"
  - id: CVE-2026-124228
    kev_status: "false"
  - id: CVE-2026-110052
    kev_status: "false"
  - id: CVE-2026-112731
    kev_status: "false"
  - id: CVE-2026-120786
    epss: 0.01057
    kev_status: "false"
  - id: CVE-2026-121674
    cvss: 6.1
    epss: 0.00707
    kev_status: "false"
  - id: CVE-2026-116925
    kev_status: "false"
  - id: CVE-2026-116927
    kev_status: "false"
  - id: CVE-2026-118709
    kev_status: "false"
  - id: CVE-2026-122979
    kev_status: "false"
  - id: CVE-2026-119986
    kev_status: "false"
  - id: CVE-2026-118152
    kev_status: "false"
  - id: CVE-2026-119880
    kev_status: "false"
  - id: CVE-2026-118298
    kev_status: "false"
  - id: CVE-2026-120790
    cvss: 8.8
    epss: 0.00928
    kev_status: "false"
  - id: CVE-2026-118718
    kev_status: "false"
  - id: CVE-2026-123380
    kev_status: "false"
  - id: CVE-2026-118723
    kev_status: "false"
  - id: CVE-2026-120003
    kev_status: "false"
  - id: CVE-2026-111286
    kev_status: "false"
  - id: CVE-2026-118293
    kev_status: "false"
  - id: CVE-2026-118714
    kev_status: "false"
  - id: CVE-2026-116720
    kev_status: "false"
  - id: CVE-2026-121669
    kev_status: "false"
  - id: CVE-2026-116721
    kev_status: "false"
  - id: CVE-2026-109500
    kev_status: "false"
  - id: CVE-2026-120000
    epss: 0.01395
    kev_status: "false"
  - id: CVE-2026-118707
    kev_status: "false"
  - id: CVE-2026-100204
    cvss: 7
    epss: 0.00481
    kev_status: "false"
  - id: CVE-2026-100223
    cvss: 7.8
    epss: 0.00321
    kev_status: "false"
  - id: CVE-2026-102200
    kev_status: "false"
  - id: CVE-2026-102219
    kev_status: "false"
  - id: CVE-2026-102224
    kev_status: "false"
  - id: CVE-2026-102230
    kev_status: "false"
  - id: CVE-2026-102236
    kev_status: "false"
  - id: CVE-2026-102868
    kev_status: "false"
  - id: CVE-2026-103571
    kev_status: "false"
  - id: CVE-2026-105017
    kev_status: "false"
  - id: CVE-2026-105018
    kev_status: "false"
  - id: CVE-2026-105020
    kev_status: "false"
  - id: CVE-2026-105021
    kev_status: "false"
  - id: CVE-2026-105022
    kev_status: "false"
  - id: CVE-2026-105023
    kev_status: "false"
  - id: CVE-2026-105024
    kev_status: "false"
  - id: CVE-2026-105025
    kev_status: "false"
  - id: CVE-2026-105026
    kev_status: "false"
  - id: CVE-2026-105028
    kev_status: "false"
  - id: CVE-2026-105490
    kev_status: "false"
  - id: CVE-2026-105491
    kev_status: "false"
  - id: CVE-2026-105493
    cvss: 8.8
    epss: 0.00333
    kev_status: "false"
  - id: CVE-2026-105494
    kev_status: "false"
  - id: CVE-2026-105495
    kev_status: "false"
  - id: CVE-2026-105496
    kev_status: "false"
  - id: CVE-2026-105497
    kev_status: "false"
  - id: CVE-2026-105498
    kev_status: "false"
  - id: CVE-2026-105499
    kev_status: "false"
  - id: CVE-2026-105501
    kev_status: "false"
  - id: CVE-2026-105503
    kev_status: "false"
  - id: CVE-2026-105504
    kev_status: "false"
  - id: CVE-2026-105506
    kev_status: "false"
  - id: CVE-2026-105507
    kev_status: "false"
  - id: CVE-2026-105509
    kev_status: "false"
  - id: CVE-2026-105510
    kev_status: "false"
  - id: CVE-2026-105511
    kev_status: "false"
  - id: CVE-2026-105513
    kev_status: "false"
  - id: CVE-2026-105515
    epss: 0.01055
    kev_status: "false"
  - id: CVE-2026-105518
    kev_status: "false"
  - id: CVE-2026-105520
    kev_status: "false"
  - id: CVE-2026-105522
    kev_status: "false"
  - id: CVE-2026-105524
    cvss: 7.8
    epss: 0.00346
    kev_status: "false"
  - id: CVE-2026-105525
    kev_status: "false"
  - id: CVE-2026-105526
    kev_status: "false"
  - id: CVE-2026-105527
    kev_status: "false"
  - id: CVE-2026-105528
    kev_status: "false"
  - id: CVE-2026-105529
    kev_status: "false"
  - id: CVE-2026-105530
    kev_status: "false"
  - id: CVE-2026-105531
    kev_status: "false"
  - id: CVE-2026-105532
    kev_status: "false"
  - id: CVE-2026-105533
    kev_status: "false"
  - id: CVE-2026-105534
    kev_status: "false"
  - id: CVE-2026-105537
    kev_status: "false"
  - id: CVE-2026-105540
    kev_status: "false"
  - id: CVE-2026-105541
    kev_status: "false"
  - id: CVE-2026-105542
    kev_status: "false"
  - id: CVE-2026-105543
    kev_status: "false"
  - id: CVE-2026-105544
    kev_status: "false"
  - id: CVE-2026-105545
    kev_status: "false"
  - id: CVE-2026-105546
    kev_status: "false"
  - id: CVE-2026-105547
    kev_status: "false"
  - id: CVE-2026-105549
    kev_status: "false"
  - id: CVE-2026-105551
    kev_status: "false"
  - id: CVE-2026-105552
    kev_status: "false"
  - id: CVE-2026-105553
    kev_status: "false"
  - id: CVE-2026-105554
    kev_status: "false"
  - id: CVE-2026-105557
    kev_status: "false"
  - id: CVE-2026-105558
    kev_status: "false"
  - id: CVE-2026-105559
    cvss: 6.5
    epss: 0.01022
    kev_status: "false"
  - id: CVE-2026-105560
    kev_status: "false"
  - id: CVE-2026-105561
    epss: 0.01055
    kev_status: "false"
  - id: CVE-2026-105562
    kev_status: "false"
  - id: CVE-2026-105565
    kev_status: "false"
  - id: CVE-2026-105566
    kev_status: "false"
  - id: CVE-2026-105567
    kev_status: "false"
  - id: CVE-2026-105568
    kev_status: "false"
  - id: CVE-2026-105569
    kev_status: "false"
  - id: CVE-2026-105574
    kev_status: "false"
  - id: CVE-2026-105575
    kev_status: "false"
  - id: CVE-2026-105579
    kev_status: "false"
  - id: CVE-2026-105580
    kev_status: "false"
  - id: CVE-2026-105581
    kev_status: "false"
  - id: CVE-2026-105582
    kev_status: "false"
  - id: CVE-2026-105583
    kev_status: "false"
  - id: CVE-2026-105584
    kev_status: "false"
  - id: CVE-2026-105587
    kev_status: "false"
  - id: CVE-2026-105588
    kev_status: "false"
  - id: CVE-2026-105589
    kev_status: "false"
  - id: CVE-2026-105590
    kev_status: "false"
  - id: CVE-2026-105734
    kev_status: "false"
  - id: CVE-2026-108401
    epss: 0.01056
    kev_status: "false"
  - id: CVE-2026-108402
    kev_status: "false"
  - id: CVE-2026-108403
    kev_status: "false"
  - id: CVE-2026-108404
    kev_status: "false"
  - id: CVE-2026-108405
    kev_status: "false"
  - id: CVE-2026-108406
    kev_status: "false"
  - id: CVE-2026-108407
    kev_status: "false"
  - id: CVE-2026-108408
    cvss: 5.5
    epss: 0.00394
    kev_status: "false"
  - id: CVE-2026-108409
    kev_status: "false"
  - id: CVE-2026-108410
    kev_status: "false"
  - id: CVE-2026-108411
    kev_status: "false"
  - id: CVE-2026-108412
    kev_status: "false"
  - id: CVE-2026-108413
    kev_status: "false"
  - id: CVE-2026-108414
    kev_status: "false"
  - id: CVE-2026-108415
    kev_status: "false"
  - id: CVE-2026-108416
    kev_status: "false"
  - id: CVE-2026-108417
    epss: 0.01011
    kev_status: "false"
  - id: CVE-2026-108418
    epss: 0.01011
    kev_status: "false"
  - id: CVE-2026-108419
    kev_status: "false"
  - id: CVE-2026-108421
    kev_status: "false"
  - id: CVE-2026-108423
    kev_status: "false"
  - id: CVE-2026-108424
    kev_status: "false"
  - id: CVE-2026-108425
    kev_status: "false"
  - id: CVE-2026-109457
    kev_status: "false"
  - id: CVE-2026-109459
    kev_status: "false"
  - id: CVE-2026-109462
    kev_status: "false"
  - id: CVE-2026-109463
    epss: 0.01115
    kev_status: "false"
  - id: CVE-2026-109467
    kev_status: "false"
  - id: CVE-2026-109473
    cvss: 7.8
    epss: 0.0027
    kev_status: "false"
  - id: CVE-2026-109475
    epss: 0.01279
    kev_status: "false"
  - id: CVE-2026-109476
    kev_status: "false"
  - id: CVE-2026-109478
    epss: 0.01279
    kev_status: "false"
  - id: CVE-2026-109481
    kev_status: "false"
  - id: CVE-2026-109496
    kev_status: "false"
  - id: CVE-2026-109497
    kev_status: "false"
  - id: CVE-2026-109503
    kev_status: "false"
  - id: CVE-2026-109505
    kev_status: "false"
  - id: CVE-2026-110044
    epss: 0.0159
    kev_status: "false"
  - id: CVE-2026-110048
    kev_status: "false"
  - id: CVE-2026-110051
    epss: 0.01045
    kev_status: "false"
  - id: CVE-2026-110055
    kev_status: "false"
  - id: CVE-2026-110062
    kev_status: "false"
  - id: CVE-2026-110065
    kev_status: "false"
  - id: CVE-2026-111289
    epss: 0.01057
    kev_status: "false"
  - id: CVE-2026-111290
    kev_status: "false"
  - id: CVE-2026-111291
    kev_status: "false"
  - id: CVE-2026-111293
    kev_status: "false"
  - id: CVE-2026-111294
    cvss: 8.8
    epss: 0.00929
    kev_status: "false"
  - id: CVE-2026-111297
    kev_status: "false"
  - id: CVE-2026-111300
    kev_status: "false"
  - id: CVE-2026-111301
    kev_status: "false"
  - id: CVE-2026-111303
    kev_status: "false"
  - id: CVE-2026-111308
    kev_status: "false"
  - id: CVE-2026-112717
    kev_status: "false"
  - id: CVE-2026-112723
    cvss: 8.8
    epss: 0.00769
    kev_status: "false"
  - id: CVE-2026-112726
    kev_status: "false"
  - id: CVE-2026-112727
    kev_status: "false"
  - id: CVE-2026-112728
    kev_status: "false"
  - id: CVE-2026-112730
    kev_status: "false"
  - id: CVE-2026-112733
    kev_status: "false"
  - id: CVE-2026-112736
    kev_status: "false"
  - id: CVE-2026-112737
    kev_status: "false"
  - id: CVE-2026-112741
    kev_status: "false"
  - id: CVE-2026-112743
    kev_status: "false"
  - id: CVE-2026-112745
    kev_status: "false"
  - id: CVE-2026-112750
    kev_status: "false"
  - id: CVE-2026-112751
    kev_status: "false"
  - id: CVE-2026-112752
    kev_status: "false"
  - id: CVE-2026-112753
    kev_status: "false"
  - id: CVE-2026-112755
    kev_status: "false"
  - id: CVE-2026-112756
    kev_status: "false"
  - id: CVE-2026-112757
    cvss: 6
    epss: 0.00965
    kev_status: "false"
  - id: CVE-2026-112758
    kev_status: "false"
  - id: CVE-2026-112759
    kev_status: "false"
  - id: CVE-2026-112760
    kev_status: "false"
  - id: CVE-2026-112761
    kev_status: "false"
  - id: CVE-2026-112762
    epss: 0.01064
    kev_status: "false"
  - id: CVE-2026-112763
    kev_status: "false"
  - id: CVE-2026-112764
    kev_status: "false"
  - id: CVE-2026-112765
    kev_status: "false"
  - id: CVE-2026-112766
    kev_status: "false"
  - id: CVE-2026-112789
    kev_status: "false"
  - id: CVE-2026-112790
    kev_status: "false"
  - id: CVE-2026-112791
    kev_status: "false"
  - id: CVE-2026-112792
    kev_status: "false"
  - id: CVE-2026-112793
    kev_status: "false"
  - id: CVE-2026-112794
    kev_status: "false"
  - id: CVE-2026-112795
    epss: 0.01289
    kev_status: "false"
  - id: CVE-2026-112796
    kev_status: "false"
  - id: CVE-2026-112797
    kev_status: "false"
  - id: CVE-2026-112798
    kev_status: "false"
  - id: CVE-2026-112799
    kev_status: "false"
  - id: CVE-2026-112800
    kev_status: "false"
  - id: CVE-2026-112801
    kev_status: "false"
  - id: CVE-2026-112802
    kev_status: "false"
  - id: CVE-2026-112803
    kev_status: "false"
  - id: CVE-2026-112804
    kev_status: "false"
  - id: CVE-2026-112805
    kev_status: "false"
  - id: CVE-2026-112806
    kev_status: "false"
  - id: CVE-2026-112808
    epss: 0.01127
    kev_status: "false"
  - id: CVE-2026-112809
    kev_status: "false"
  - id: CVE-2026-112810
    cvss: 7
    epss: 0.00212
    kev_status: "false"
  - id: CVE-2026-112811
    kev_status: "false"
  - id: CVE-2026-112812
    kev_status: "false"
  - id: CVE-2026-112813
    kev_status: "false"
  - id: CVE-2026-112814
    kev_status: "false"
  - id: CVE-2026-112965
    kev_status: "false"
  - id: CVE-2026-112966
    epss: 0.01101
    kev_status: "false"
  - id: CVE-2026-112967
    epss: 0.01369
    kev_status: "false"
  - id: CVE-2026-112968
    kev_status: "false"
  - id: CVE-2026-112969
    kev_status: "false"
  - id: CVE-2026-112970
    kev_status: "false"
  - id: CVE-2026-112971
    kev_status: "false"
  - id: CVE-2026-112972
    kev_status: "false"
  - id: CVE-2026-112973
    kev_status: "false"
  - id: CVE-2026-112975
    kev_status: "false"
  - id: CVE-2026-112976
    kev_status: "false"
  - id: CVE-2026-112977
    kev_status: "false"
  - id: CVE-2026-112978
    kev_status: "false"
  - id: CVE-2026-112979
    kev_status: "false"
  - id: CVE-2026-112980
    kev_status: "false"
  - id: CVE-2026-112981
    kev_status: "false"
  - id: CVE-2026-112984
    kev_status: "false"
  - id: CVE-2026-112986
    kev_status: "false"
  - id: CVE-2026-112987
    kev_status: "false"
  - id: CVE-2026-112988
    kev_status: "false"
  - id: CVE-2026-112989
    kev_status: "false"
  - id: CVE-2026-112990
    kev_status: "false"
  - id: CVE-2026-113748
    kev_status: "false"
  - id: CVE-2026-113749
    cvss: 7.5
    epss: 0.00788
    kev_status: "false"
  - id: CVE-2026-113750
    kev_status: "false"
  - id: CVE-2026-113751
    kev_status: "false"
  - id: CVE-2026-113752
    kev_status: "false"
  - id: CVE-2026-113753
    kev_status: "false"
  - id: CVE-2026-113754
    kev_status: "false"
  - id: CVE-2026-113755
    kev_status: "false"
  - id: CVE-2026-113756
    kev_status: "false"
  - id: CVE-2026-113757
    kev_status: "false"
  - id: CVE-2026-113758
    kev_status: "false"
  - id: CVE-2026-113760
    kev_status: "false"
  - id: CVE-2026-113761
    kev_status: "false"
  - id: CVE-2026-113762
    kev_status: "false"
  - id: CVE-2026-113763
    kev_status: "false"
  - id: CVE-2026-113764
    kev_status: "false"
  - id: CVE-2026-113765
    kev_status: "false"
  - id: CVE-2026-113766
    kev_status: "false"
  - id: CVE-2026-113767
    kev_status: "false"
  - id: CVE-2026-113768
    kev_status: "false"
  - id: CVE-2026-113769
    kev_status: "false"
  - id: CVE-2026-113770
    kev_status: "false"
  - id: CVE-2026-113771
    kev_status: "false"
  - id: CVE-2026-113772
    kev_status: "false"
  - id: CVE-2026-113773
    kev_status: "false"
  - id: CVE-2026-113814
    kev_status: "false"
  - id: CVE-2026-113815
    kev_status: "false"
  - id: CVE-2026-113816
    kev_status: "false"
  - id: CVE-2026-113817
    kev_status: "false"
  - id: CVE-2026-113818
    epss: 0.01286
    kev_status: "false"
  - id: CVE-2026-113819
    kev_status: "false"
  - id: CVE-2026-113820
    kev_status: "false"
  - id: CVE-2026-113821
    cvss: 4.1
    epss: 0.00321
    kev_status: "false"
  - id: CVE-2026-113822
    kev_status: "false"
  - id: CVE-2026-113823
    epss: 0.01312
    kev_status: "false"
  - id: CVE-2026-113825
    kev_status: "false"
  - id: CVE-2026-113842
    kev_status: "false"
  - id: CVE-2026-113843
    kev_status: "false"
  - id: CVE-2026-113844
    kev_status: "false"
  - id: CVE-2026-113847
    kev_status: "false"
  - id: CVE-2026-113848
    kev_status: "false"
  - id: CVE-2026-113855
    kev_status: "false"
  - id: CVE-2026-113856
    kev_status: "false"
  - id: CVE-2026-113859
    kev_status: "false"
  - id: CVE-2026-113860
    kev_status: "false"
  - id: CVE-2026-113861
    kev_status: "false"
  - id: CVE-2026-113862
    kev_status: "false"
  - id: CVE-2026-113863
    kev_status: "false"
  - id: CVE-2026-113864
    kev_status: "false"
  - id: CVE-2026-113865
    kev_status: "false"
  - id: CVE-2026-114146
    kev_status: "false"
  - id: CVE-2026-114147
    epss: 0.013
    kev_status: "false"
  - id: CVE-2026-114149
    epss: 0.01279
    kev_status: "false"
  - id: CVE-2026-114150
    kev_status: "false"
  - id: CVE-2026-114151
    epss: 0.01492
    kev_status: "false"
  - id: CVE-2026-114152
    kev_status: "false"
  - id: CVE-2026-114154
    epss: 0.013
    kev_status: "false"
  - id: CVE-2026-114155
    kev_status: "false"
  - id: CVE-2026-114156
    kev_status: "false"
  - id: CVE-2026-114157
    kev_status: "false"
  - id: CVE-2026-114158
    kev_status: "false"
  - id: CVE-2026-114159
    kev_status: "false"
  - id: CVE-2026-114160
    epss: 0.01146
    kev_status: "false"
  - id: CVE-2026-114161
    cvss: 7.8
    epss: 0.00431
    kev_status: "false"
  - id: CVE-2026-114166
    kev_status: "false"
  - id: CVE-2026-114169
    kev_status: "false"
  - id: CVE-2026-114170
    kev_status: "false"
  - id: CVE-2026-114171
    epss: 0.00837
    kev_status: "false"
  - id: CVE-2026-116697
    epss: 0.01115
    kev_status: "false"
  - id: CVE-2026-116698
    kev_status: "false"
  - id: CVE-2026-116699
    epss: 0.01024
    kev_status: "false"
  - id: CVE-2026-116700
    kev_status: "false"
  - id: CVE-2026-116706
    kev_status: "false"
  - id: CVE-2026-116707
    kev_status: "false"
  - id: CVE-2026-116710
    kev_status: "false"
  - id: CVE-2026-116714
    epss: 0.00343
    kev_status: "false"
  - id: CVE-2026-116717
    kev_status: "false"
  - id: CVE-2026-116719
    kev_status: "false"
  - id: CVE-2026-116722
    kev_status: "false"
  - id: CVE-2026-116922
    kev_status: "false"
  - id: CVE-2026-116923
    kev_status: "false"
  - id: CVE-2026-116926
    epss: 0.01138
    kev_status: "false"
  - id: CVE-2026-116929
    kev_status: "false"
  - id: CVE-2026-116930
    kev_status: "false"
  - id: CVE-2026-116931
    kev_status: "false"
  - id: CVE-2026-116932
    epss: 0.01078
    kev_status: "false"
  - id: CVE-2026-116933
    cvss: 7.2
    epss: 0.01006
    kev_status: "false"
  - id: CVE-2026-116934
    kev_status: "false"
  - id: CVE-2026-116935
    kev_status: "false"
  - id: CVE-2026-116936
    epss: 0.01056
    kev_status: "false"
  - id: CVE-2026-116937
    kev_status: "false"
  - id: CVE-2026-116938
    kev_status: "false"
  - id: CVE-2026-116939
    kev_status: "false"
  - id: CVE-2026-116940
    kev_status: "false"
  - id: CVE-2026-116941
    kev_status: "false"
  - id: CVE-2026-116942
    kev_status: "false"
  - id: CVE-2026-116943
    kev_status: "false"
  - id: CVE-2026-116944
    kev_status: "false"
  - id: CVE-2026-116945
    epss: 0.01177
    kev_status: "false"
  - id: CVE-2026-116946
    epss: 0.01036
    kev_status: "false"
  - id: CVE-2026-116947
    kev_status: "false"
  - id: CVE-2026-118102
    kev_status: "false"
  - id: CVE-2026-118103
    kev_status: "false"
  - id: CVE-2026-118104
    kev_status: "false"
  - id: CVE-2026-118105
    kev_status: "false"
  - id: CVE-2026-118106
    kev_status: "false"
  - id: CVE-2026-118108
    kev_status: "false"
  - id: CVE-2026-118109
    epss: 0.01118
    kev_status: "false"
  - id: CVE-2026-118110
    epss: 0.01118
    kev_status: "false"
  - id: CVE-2026-118111
    kev_status: "false"
  - id: CVE-2026-118112
    kev_status: "false"
  - id: CVE-2026-118113
    kev_status: "false"
  - id: CVE-2026-118114
    kev_status: "false"
  - id: CVE-2026-118115
    kev_status: "false"
  - id: CVE-2026-118116
    kev_status: "false"
  - id: CVE-2026-118117
    kev_status: "false"
  - id: CVE-2026-118118
    kev_status: "false"
  - id: CVE-2026-118119
    kev_status: "false"
  - id: CVE-2026-118120
    cvss: 8.8
    epss: 0.01118
    kev_status: "false"
  - id: CVE-2026-118123
    kev_status: "false"
  - id: CVE-2026-118124
    kev_status: "false"
  - id: CVE-2026-118125
    kev_status: "false"
  - id: CVE-2026-118126
    kev_status: "false"
  - id: CVE-2026-118137
    kev_status: "false"
  - id: CVE-2026-118138
    kev_status: "false"
  - id: CVE-2026-118140
    kev_status: "false"
  - id: CVE-2026-118141
    kev_status: "false"
  - id: CVE-2026-118142
    kev_status: "false"
  - id: CVE-2026-118143
    kev_status: "false"
  - id: CVE-2026-118144
    kev_status: "false"
  - id: CVE-2026-118145
    kev_status: "false"
  - id: CVE-2026-118146
    epss: 0.01023
    kev_status: "false"
  - id: CVE-2026-118148
    epss: 0.01001
    kev_status: "false"
  - id: CVE-2026-118151
    epss: 0.01057
    kev_status: "false"
  - id: CVE-2026-118153
    epss: 0.01272
    kev_status: "false"
  - id: CVE-2026-118154
    epss: 0.01036
    kev_status: "false"
  - id: CVE-2026-118157
    kev_status: "false"
  - id: CVE-2026-118213
    kev_status: "false"
  - id: CVE-2026-118214
    kev_status: "false"
  - id: CVE-2026-118215
    kev_status: "false"
  - id: CVE-2026-118216
    kev_status: "false"
  - id: CVE-2026-118217
    kev_status: "false"
  - id: CVE-2026-118218
    kev_status: "false"
  - id: CVE-2026-118219
    kev_status: "false"
  - id: CVE-2026-118220
    kev_status: "false"
  - id: CVE-2026-118221
    cvss: 8.8
    epss: 0.00388
    kev_status: "false"
  - id: CVE-2026-118222
    kev_status: "false"
  - id: CVE-2026-118223
    kev_status: "false"
  - id: CVE-2026-118224
    kev_status: "false"
  - id: CVE-2026-118225
    kev_status: "false"
  - id: CVE-2026-118226
    kev_status: "false"
  - id: CVE-2026-118227
    kev_status: "false"
  - id: CVE-2026-118228
    kev_status: "false"
  - id: CVE-2026-118229
    kev_status: "false"
  - id: CVE-2026-118232
    kev_status: "false"
  - id: CVE-2026-118277
    kev_status: "false"
  - id: CVE-2026-118278
    kev_status: "false"
  - id: CVE-2026-118279
    kev_status: "false"
  - id: CVE-2026-118280
    kev_status: "false"
  - id: CVE-2026-118283
    kev_status: "false"
  - id: CVE-2026-118288
    kev_status: "false"
  - id: CVE-2026-118292
    epss: 0.01079
    kev_status: "false"
  - id: CVE-2026-118294
    kev_status: "false"
  - id: CVE-2026-118295
    kev_status: "false"
  - id: CVE-2026-118296
    epss: 0.01079
    kev_status: "false"
  - id: CVE-2026-118297
    kev_status: "false"
  - id: CVE-2026-118299
    kev_status: "false"
  - id: CVE-2026-118300
    kev_status: "false"
  - id: CVE-2026-118301
    kev_status: "false"
  - id: CVE-2026-118302
    kev_status: "false"
  - id: CVE-2026-118700
    kev_status: "false"
  - id: CVE-2026-118701
    epss: 0.01079
    kev_status: "false"
  - id: CVE-2026-118702
    epss: 0.01079
    kev_status: "false"
  - id: CVE-2026-118703
    kev_status: "false"
  - id: CVE-2026-118704
    kev_status: "false"
  - id: CVE-2026-118705
    cvss: 8.8
    epss: 0.00928
    kev_status: "false"
  - id: CVE-2026-118706
    kev_status: "false"
  - id: CVE-2026-118708
    kev_status: "false"
  - id: CVE-2026-118710
    kev_status: "false"
  - id: CVE-2026-118711
    epss: 0.01057
    kev_status: "false"
  - id: CVE-2026-118712
    kev_status: "false"
  - id: CVE-2026-118713
    epss: 0.01079
    kev_status: "false"
  - id: CVE-2026-118715
    kev_status: "false"
  - id: CVE-2026-118716
    kev_status: "false"
  - id: CVE-2026-118717
    kev_status: "false"
  - id: CVE-2026-118719
    kev_status: "false"
  - id: CVE-2026-118720
    kev_status: "false"
  - id: CVE-2026-118721
    kev_status: "false"
  - id: CVE-2026-118722
    kev_status: "false"
  - id: CVE-2026-118724
    kev_status: "false"
  - id: CVE-2026-118725
    kev_status: "false"
  - id: CVE-2026-118726
    kev_status: "false"
  - id: CVE-2026-118727
    epss: 0.01045
    kev_status: "false"
  - id: CVE-2026-118728
    kev_status: "false"
  - id: CVE-2026-118729
    kev_status: "false"
  - id: CVE-2026-118730
    epss: 0.01079
    kev_status: "false"
  - id: CVE-2026-118731
    kev_status: "false"
  - id: CVE-2026-118732
    kev_status: "false"
  - id: CVE-2026-118735
    kev_status: "false"
  - id: CVE-2026-118736
    kev_status: "false"
  - id: CVE-2026-118737
    kev_status: "false"
  - id: CVE-2026-118739
    kev_status: "false"
  - id: CVE-2026-118741
    cvss: 8.1
    epss: 0.00757
    kev_status: "false"
  - id: CVE-2026-118742
    kev_status: "false"
  - id: CVE-2026-118745
    kev_status: "false"
  - id: CVE-2026-118746
    kev_status: "false"
  - id: CVE-2026-118747
    epss: 0.013
    kev_status: "false"
  - id: CVE-2026-118748
    epss: 0.01076
    kev_status: "false"
  - id: CVE-2026-118749
    epss: 0.01076
    kev_status: "false"
  - id: CVE-2026-118750
    epss: 0.01076
    kev_status: "false"
  - id: CVE-2026-119382
    kev_status: "false"
  - id: CVE-2026-119383
    kev_status: "false"
  - id: CVE-2026-119385
    kev_status: "false"
  - id: CVE-2026-119386
    kev_status: "false"
  - id: CVE-2026-119387
    kev_status: "false"
  - id: CVE-2026-119388
    kev_status: "false"
  - id: CVE-2026-119389
    kev_status: "false"
  - id: CVE-2026-119390
    kev_status: "false"
  - id: CVE-2026-119391
    kev_status: "false"
  - id: CVE-2026-119392
    kev_status: "false"
  - id: CVE-2026-119393
    kev_status: "false"
  - id: CVE-2026-119394
    kev_status: "false"
  - id: CVE-2026-119395
    kev_status: "false"
  - id: CVE-2026-119396
    kev_status: "false"
  - id: CVE-2026-119397
    kev_status: "false"
  - id: CVE-2026-119398
    kev_status: "false"
  - id: CVE-2026-119399
    kev_status: "false"
  - id: CVE-2026-119401
    kev_status: "false"
  - id: CVE-2026-119402
    kev_status: "false"
  - id: CVE-2026-119403
    kev_status: "false"
  - id: CVE-2026-119404
    kev_status: "false"
  - id: CVE-2026-119405
    kev_status: "false"
  - id: CVE-2026-119817
    kev_status: "false"
  - id: CVE-2026-119818
    cvss: 7.8
    epss: 0.00385
    kev_status: "false"
  - id: CVE-2026-119821
    kev_status: "false"
  - id: CVE-2026-119822
    kev_status: "false"
  - id: CVE-2026-119823
    kev_status: "false"
  - id: CVE-2026-119824
    epss: 0.01047
    kev_status: "false"
  - id: CVE-2026-119825
    kev_status: "false"
  - id: CVE-2026-119826
    kev_status: "false"
  - id: CVE-2026-119827
    kev_status: "false"
  - id: CVE-2026-119829
    kev_status: "false"
  - id: CVE-2026-119830
    kev_status: "false"
  - id: CVE-2026-119831
    kev_status: "false"
  - id: CVE-2026-119832
    kev_status: "false"
  - id: CVE-2026-119833
    kev_status: "false"
  - id: CVE-2026-119834
    kev_status: "false"
  - id: CVE-2026-119835
    kev_status: "false"
  - id: CVE-2026-119836
    kev_status: "false"
  - id: CVE-2026-119837
    kev_status: "false"
  - id: CVE-2026-119838
    kev_status: "false"
  - id: CVE-2026-119839
    kev_status: "false"
  - id: CVE-2026-119840
    kev_status: "false"
  - id: CVE-2026-119841
    kev_status: "false"
  - id: CVE-2026-119844
    kev_status: "false"
  - id: CVE-2026-119846
    kev_status: "false"
  - id: CVE-2026-119847
    kev_status: "false"
  - id: CVE-2026-119848
    kev_status: "false"
  - id: CVE-2026-119849
    kev_status: "false"
  - id: CVE-2026-119851
    kev_status: "false"
  - id: CVE-2026-119852
    kev_status: "false"
  - id: CVE-2026-119853
    kev_status: "false"
  - id: CVE-2026-119855
    kev_status: "false"
  - id: CVE-2026-119856
    kev_status: "false"
  - id: CVE-2026-119857
    kev_status: "false"
  - id: CVE-2026-119858
    cvss: 7.5
    epss: 0.00704
    kev_status: "false"
  - id: CVE-2026-119859
    kev_status: "false"
  - id: CVE-2026-119860
    kev_status: "false"
  - id: CVE-2026-119861
    kev_status: "false"
  - id: CVE-2026-119862
    kev_status: "false"
  - id: CVE-2026-119865
    kev_status: "false"
  - id: CVE-2026-119866
    kev_status: "false"
  - id: CVE-2026-119867
    kev_status: "false"
  - id: CVE-2026-119868
    kev_status: "false"
  - id: CVE-2026-119869
    kev_status: "false"
  - id: CVE-2026-119870
    kev_status: "false"
  - id: CVE-2026-119871
    kev_status: "false"
  - id: CVE-2026-119872
    kev_status: "false"
  - id: CVE-2026-119873
    kev_status: "false"
  - id: CVE-2026-119874
    kev_status: "false"
  - id: CVE-2026-119875
    kev_status: "false"
  - id: CVE-2026-119876
    kev_status: "false"
  - id: CVE-2026-119881
    kev_status: "false"
  - id: CVE-2026-119882
    kev_status: "false"
  - id: CVE-2026-119883
    kev_status: "false"
  - id: CVE-2026-119884
    kev_status: "false"
  - id: CVE-2026-119885
    kev_status: "false"
  - id: CVE-2026-119886
    kev_status: "false"
  - id: CVE-2026-119887
    epss: 0.01045
    kev_status: "false"
  - id: CVE-2026-119888
    kev_status: "false"
  - id: CVE-2026-119889
    kev_status: "false"
  - id: CVE-2026-119890
    epss: 0.01034
    kev_status: "false"
  - id: CVE-2026-119892
    kev_status: "false"
  - id: CVE-2026-119893
    kev_status: "false"
  - id: CVE-2026-119894
    kev_status: "false"
  - id: CVE-2026-119895
    kev_status: "false"
  - id: CVE-2026-119898
    kev_status: "false"
  - id: CVE-2026-119899
    cvss: 7.8
    epss: 0.00304
    kev_status: "false"
  - id: CVE-2026-119900
    kev_status: "false"
  - id: CVE-2026-119901
    kev_status: "false"
  - id: CVE-2026-119903
    kev_status: "false"
  - id: CVE-2026-119904
    kev_status: "false"
  - id: CVE-2026-119905
    epss: 0.01115
    kev_status: "false"
  - id: CVE-2026-119906
    kev_status: "false"
  - id: CVE-2026-119907
    kev_status: "false"
  - id: CVE-2026-119908
    kev_status: "false"
  - id: CVE-2026-119909
    kev_status: "false"
  - id: CVE-2026-119910
    kev_status: "false"
  - id: CVE-2026-119912
    kev_status: "false"
  - id: CVE-2026-119913
    kev_status: "false"
  - id: CVE-2026-119914
    kev_status: "false"
  - id: CVE-2026-119916
    kev_status: "false"
  - id: CVE-2026-119917
    kev_status: "false"
  - id: CVE-2026-119918
    kev_status: "false"
  - id: CVE-2026-119919
    kev_status: "false"
  - id: CVE-2026-119921
    kev_status: "false"
  - id: CVE-2026-119925
    kev_status: "false"
  - id: CVE-2026-119928
    kev_status: "false"
  - id: CVE-2026-119929
    kev_status: "false"
  - id: CVE-2026-119931
    kev_status: "false"
  - id: CVE-2026-119932
    epss: 0.0136
    kev_status: "false"
  - id: CVE-2026-119933
    kev_status: "false"
  - id: CVE-2026-119934
    kev_status: "false"
  - id: CVE-2026-119935
    kev_status: "false"
  - id: CVE-2026-119936
    kev_status: "false"
  - id: CVE-2026-119938
    kev_status: "false"
  - id: CVE-2026-119939
    kev_status: "false"
  - id: CVE-2026-119940
    epss: 0.01068
    kev_status: "false"
  - id: CVE-2026-119941
    cvss: 7.8
    epss: 0.00465
    kev_status: "false"
  - id: CVE-2026-119942
    kev_status: "false"
  - id: CVE-2026-119944
    kev_status: "false"
  - id: CVE-2026-119945
    kev_status: "false"
  - id: CVE-2026-119946
    kev_status: "false"
  - id: CVE-2026-119947
    kev_status: "false"
  - id: CVE-2026-119948
    kev_status: "false"
  - id: CVE-2026-119950
    kev_status: "false"
  - id: CVE-2026-119951
    kev_status: "false"
  - id: CVE-2026-119952
    kev_status: "false"
  - id: CVE-2026-119953
    kev_status: "false"
  - id: CVE-2026-119954
    kev_status: "false"
  - id: CVE-2026-119955
    kev_status: "false"
  - id: CVE-2026-119957
    kev_status: "false"
  - id: CVE-2026-119958
    epss: 0.01583
    kev_status: "false"
  - id: CVE-2026-119959
    kev_status: "false"
  - id: CVE-2026-119960
    kev_status: "false"
  - id: CVE-2026-119961
    kev_status: "false"
  - id: CVE-2026-119962
    kev_status: "false"
  - id: CVE-2026-119963
    kev_status: "false"
  - id: CVE-2026-119964
    kev_status: "false"
  - id: CVE-2026-119965
    kev_status: "false"
  - id: CVE-2026-119966
    kev_status: "false"
  - id: CVE-2026-119967
    kev_status: "false"
  - id: CVE-2026-119969
    kev_status: "false"
  - id: CVE-2026-119970
    kev_status: "false"
  - id: CVE-2026-119971
    kev_status: "false"
  - id: CVE-2026-119972
    kev_status: "false"
  - id: CVE-2026-119974
    kev_status: "false"
  - id: CVE-2026-119975
    epss: 0.01
    kev_status: "false"
  - id: CVE-2026-119976
    kev_status: "false"
  - id: CVE-2026-119981
    cvss: 7
    epss: 0.00242
    kev_status: "false"
  - id: CVE-2026-119982
    kev_status: "false"
  - id: CVE-2026-119983
    epss: 0.00881
    kev_status: "false"
  - id: CVE-2026-119985
    kev_status: "false"
  - id: CVE-2026-119988
    kev_status: "false"
  - id: CVE-2026-119989
    kev_status: "false"
  - id: CVE-2026-119990
    epss: 0.01254
    kev_status: "false"
  - id: CVE-2026-119992
    kev_status: "false"
  - id: CVE-2026-119993
    kev_status: "false"
  - id: CVE-2026-119995
    kev_status: "false"
  - id: CVE-2026-119996
    kev_status: "false"
  - id: CVE-2026-119997
    kev_status: "false"
  - id: CVE-2026-119998
    kev_status: "false"
  - id: CVE-2026-119999
    kev_status: "false"
  - id: CVE-2026-120001
    kev_status: "false"
  - id: CVE-2026-120005
    kev_status: "false"
  - id: CVE-2026-120006
    kev_status: "false"
  - id: CVE-2026-120778
    kev_status: "false"
  - id: CVE-2026-120779
    kev_status: "false"
  - id: CVE-2026-120780
    kev_status: "false"
  - id: CVE-2026-120782
    epss: 0.00551
    kev_status: "false"
  - id: CVE-2026-120783
    kev_status: "false"
  - id: CVE-2026-120788
    epss: 0.01079
    kev_status: "false"
  - id: CVE-2026-120792
    kev_status: "false"
  - id: CVE-2026-120796
    epss: 0.01169
    kev_status: "false"
  - id: CVE-2026-121660
    kev_status: "false"
  - id: CVE-2026-121661
    kev_status: "false"
  - id: CVE-2026-121662
    kev_status: "false"
  - id: CVE-2026-121663
    kev_status: "false"
  - id: CVE-2026-121664
    kev_status: "false"
  - id: CVE-2026-121665
    kev_status: "false"
  - id: CVE-2026-121668
    kev_status: "false"
  - id: CVE-2026-121670
    kev_status: "false"
  - id: CVE-2026-121671
    kev_status: "false"
  - id: CVE-2026-121673
    kev_status: "false"
  - id: CVE-2026-121675
    kev_status: "false"
  - id: CVE-2026-121677
    kev_status: "false"
  - id: CVE-2026-121678
    kev_status: "false"
  - id: CVE-2026-121680
    epss: 0.01126
    kev_status: "false"
  - id: CVE-2026-121681
    kev_status: "false"
  - id: CVE-2026-122162
    kev_status: "false"
  - id: CVE-2026-122163
    kev_status: "false"
  - id: CVE-2026-122164
    kev_status: "false"
  - id: CVE-2026-122165
    kev_status: "false"
  - id: CVE-2026-122166
    kev_status: "false"
  - id: CVE-2026-122167
    kev_status: "false"
  - id: CVE-2026-122168
    kev_status: "false"
  - id: CVE-2026-122169
    kev_status: "false"
  - id: CVE-2026-122170
    kev_status: "false"
  - id: CVE-2026-122171
    kev_status: "false"
  - id: CVE-2026-122173
    kev_status: "false"
  - id: CVE-2026-122174
    kev_status: "false"
  - id: CVE-2026-122175
    kev_status: "false"
  - id: CVE-2026-122176
    kev_status: "false"
  - id: CVE-2026-122177
    kev_status: "false"
  - id: CVE-2026-122179
    kev_status: "false"
  - id: CVE-2026-122182
    kev_status: "false"
  - id: CVE-2026-122183
    kev_status: "false"
  - id: CVE-2026-122198
    kev_status: "false"
  - id: CVE-2026-122297
    kev_status: "false"
  - id: CVE-2026-122474
    kev_status: "false"
  - id: CVE-2026-122475
    kev_status: "false"
  - id: CVE-2026-122984
    cvss: 7.8
    epss: 0.00258
    kev_status: "false"
  - id: CVE-2026-122985
    kev_status: "false"
  - id: CVE-2026-122986
    kev_status: "false"
  - id: CVE-2026-122988
    kev_status: "false"
  - id: CVE-2026-123377
    kev_status: "false"
  - id: CVE-2026-123379
    kev_status: "false"
  - id: CVE-2026-123381
    kev_status: "false"
  - id: CVE-2026-123382
    kev_status: "false"
  - id: CVE-2026-123385
    kev_status: "false"
  - id: CVE-2026-123387
    kev_status: "false"
  - id: CVE-2026-123388
    kev_status: "false"
  - id: CVE-2026-123389
    kev_status: "false"
  - id: CVE-2026-123390
    epss: 0.0192
    kev_status: "false"
  - id: CVE-2026-123394
    kev_status: "false"
  - id: CVE-2026-123395
    kev_status: "false"
  - id: CVE-2026-124170
    kev_status: "false"
  - id: CVE-2026-124176
    kev_status: "false"
  - id: CVE-2026-124178
    kev_status: "false"
  - id: CVE-2026-124183
    kev_status: "false"
  - id: CVE-2026-124210
    kev_status: "false"
  - id: CVE-2026-124224
    kev_status: "false"
  - id: CVE-2026-124225
    kev_status: "false"
  - id: CVE-2026-124226
    kev_status: "false"
  - id: CVE-2026-124229
    epss: 0.02116
    kev_status: "false"
  - id: CVE-2026-125134
    kev_status: "false"
  - id: CVE-2026-125135
    kev_status: "false"
  - id: CVE-2026-125136
    kev_status: "false"
  - id: CVE-2026-125137
    kev_status: "false"
  - id: CVE-2026-62903
    kev_status: "false"
  - id: CVE-2026-66801
    epss: 0.01127
    kev_status: "false"
  - id: CVE-2026-66813
    kev_status: "false"
  - id: CVE-2026-67372
    kev_status: "false"
  - id: CVE-2026-67374
    kev_status: "false"
  - id: CVE-2026-67375
    kev_status: "false"
  - id: CVE-2026-67382
    epss: 0.01126
    kev_status: "false"
  - id: CVE-2026-67387
    epss: 0.01034
    kev_status: "false"
  - id: CVE-2026-67391
    kev_status: "false"
  - id: CVE-2026-67632
    kev_status: "false"
  - id: CVE-2026-67637
    kev_status: "false"
  - id: CVE-2026-67646
    kev_status: "false"
  - id: CVE-2026-68783
    epss: 0.01078
    kev_status: "false"
  - id: CVE-2026-69327
    kev_status: "false"
  - id: CVE-2026-69565
    kev_status: "false"
  - id: CVE-2026-70003
    kev_status: "false"
  - id: CVE-2026-70094
    epss: 0.00779
    kev_status: "false"
  - id: CVE-2026-70182
    cvss: 7.8
    epss: 0.00285
    kev_status: "false"
  - id: CVE-2026-70231
    kev_status: "false"
  - id: CVE-2026-70240
    epss: 0.01054
    kev_status: "false"
  - id: CVE-2026-72998
    kev_status: "false"
  - id: CVE-2026-80094
    kev_status: "false"
  - id: CVE-2026-81384
    kev_status: "false"
  - id: CVE-2026-83563
    kev_status: "false"
  - id: CVE-2026-83684
    kev_status: "false"
  - id: CVE-2026-83894
    kev_status: "false"
  - id: CVE-2026-84010
    kev_status: "false"
  - id: CVE-2026-85801
    kev_status: "false"
  - id: CVE-2026-85844
    epss: 0.01084
    kev_status: "false"
  - id: CVE-2026-85862
    kev_status: "false"
  - id: CVE-2026-85907
    kev_status: "false"
  - id: CVE-2026-85923
    kev_status: "false"
  - id: CVE-2026-85929
    kev_status: "false"
  - id: CVE-2026-85942
    kev_status: "false"
  - id: CVE-2026-88111
    kev_status: "false"
  - id: CVE-2026-88187
    kev_status: "false"
  - id: CVE-2026-88211
    kev_status: "false"
  - id: CVE-2026-88212
    kev_status: "false"
  - id: CVE-2026-88213
    kev_status: "false"
  - id: CVE-2026-88215
    kev_status: "false"
  - id: CVE-2026-88216
    kev_status: "false"
  - id: CVE-2026-88217
    kev_status: "false"
  - id: CVE-2026-88218
    epss: 0.01172
    kev_status: "false"
  - id: CVE-2026-88220
    kev_status: "false"
  - id: CVE-2026-88221
    kev_status: "false"
  - id: CVE-2026-88224
    kev_status: "false"
  - id: CVE-2026-88227
    kev_status: "false"
  - id: CVE-2026-88228
    kev_status: "false"
  - id: CVE-2026-88229
    kev_status: "false"
  - id: CVE-2026-88230
    kev_status: "false"
  - id: CVE-2026-88231
    kev_status: "false"
  - id: CVE-2026-88232
    kev_status: "false"
  - id: CVE-2026-88233
    kev_status: "false"
  - id: CVE-2026-88234
    kev_status: "false"
  - id: CVE-2026-88235
    kev_status: "false"
  - id: CVE-2026-88237
    kev_status: "false"
  - id: CVE-2026-88238
    kev_status: "false"
  - id: CVE-2026-88239
    kev_status: "false"
  - id: CVE-2026-88240
    kev_status: "false"
  - id: CVE-2026-88241
    kev_status: "false"
  - id: CVE-2026-88242
    kev_status: "false"
  - id: CVE-2026-88243
    epss: 0.01217
    kev_status: "false"
  - id: CVE-2026-88244
    kev_status: "false"
  - id: CVE-2026-88245
    kev_status: "false"
  - id: CVE-2026-88247
    kev_status: "false"
  - id: CVE-2026-88249
    kev_status: "false"
  - id: CVE-2026-94507
    kev_status: "false"
  - id: CVE-2026-94511
    kev_status: "false"
  - id: CVE-2026-94513
    kev_status: "false"
  - id: CVE-2026-94514
    kev_status: "false"
  - id: CVE-2026-94515
    kev_status: "false"
  - id: CVE-2026-94517
    kev_status: "false"
  - id: CVE-2026-94519
    kev_status: "false"
  - id: CVE-2026-94522
    kev_status: "false"
  - id: CVE-2026-94525
    kev_status: "false"
  - id: CVE-2026-94527
    cvss: 7.8
    epss: 0.0031
    kev_status: "false"
  - id: CVE-2026-94529
    kev_status: "false"
  - id: CVE-2026-94531
    kev_status: "false"
  - id: CVE-2026-95871
    kev_status: "false"
  - id: CVE-2026-95872
    kev_status: "false"
  - id: CVE-2026-95874
    kev_status: "false"
  - id: CVE-2026-95876
    kev_status: "false"
  - id: CVE-2026-95877
    kev_status: "false"
  - id: CVE-2026-95879
    kev_status: "false"
  - id: CVE-2026-95881
    kev_status: "false"
  - id: CVE-2026-95884
    kev_status: "false"
  - id: CVE-2026-95885
    kev_status: "false"
  - id: CVE-2026-95888
    kev_status: "false"
  - id: CVE-2026-95889
    kev_status: "false"
  - id: CVE-2026-95893
    kev_status: "false"
  - id: CVE-2026-95894
    kev_status: "false"
  - id: CVE-2026-95895
    kev_status: "false"
  - id: CVE-2026-95898
    kev_status: "false"
  - id: CVE-2026-95902
    kev_status: "false"
  - id: CVE-2026-95905
    kev_status: "false"
  - id: CVE-2026-95906
    kev_status: "false"
  - id: CVE-2026-95908
    kev_status: "false"
  - id: CVE-2026-95909
    kev_status: "false"
  - id: CVE-2026-95910
    kev_status: "false"
  - id: CVE-2026-95913
    kev_status: "false"
  - id: CVE-2026-95920
    kev_status: "false"
  - id: CVE-2026-95922
    kev_status: "false"
  - id: CVE-2026-95923
    kev_status: "false"
  - id: CVE-2026-95932
    cvss: 7.8
    epss: 0.0031
    kev_status: "false"
  - id: CVE-2026-95933
    kev_status: "false"
  - id: CVE-2026-95934
    kev_status: "false"
  - id: CVE-2026-95935
    kev_status: "false"
  - id: CVE-2026-95938
    kev_status: "false"
  - id: CVE-2026-95942
    kev_status: "false"
  - id: CVE-2026-95944
    kev_status: "false"
  - id: CVE-2026-95946
    kev_status: "false"
  - id: CVE-2026-95947
    kev_status: "false"
  - id: CVE-2026-95948
    kev_status: "false"
  - id: CVE-2026-95950
    kev_status: "false"
  - id: CVE-2026-95951
    kev_status: "false"
  - id: CVE-2026-95953
    kev_status: "false"
  - id: CVE-2026-95956
    kev_status: "false"
  - id: CVE-2026-95960
    kev_status: "false"
  - id: CVE-2026-95961
    kev_status: "false"
  - id: CVE-2026-95962
    kev_status: "false"
  - id: CVE-2026-95963
    kev_status: "false"
  - id: CVE-2026-95964
    kev_status: "false"
  - id: CVE-2026-95965
    kev_status: "false"
  - id: CVE-2026-95966
    kev_status: "false"
  - id: CVE-2026-95968
    kev_status: "false"
  - id: CVE-2026-95971
    kev_status: "false"
  - id: CVE-2026-95973
    kev_status: "false"
  - id: CVE-2026-95974
    kev_status: "false"
  - id: CVE-2026-95975
    kev_status: "false"
  - id: CVE-2026-95976
    kev_status: "false"
  - id: CVE-2026-95977
    kev_status: "false"
  - id: CVE-2026-95979
    kev_status: "false"
  - id: CVE-2026-95983
    kev_status: "false"
  - id: CVE-2026-95987
    kev_status: "false"
  - id: CVE-2026-95988
    kev_status: "false"
  - id: CVE-2026-95989
    cvss: 7
    epss: 0.00202
    kev_status: "false"
  - id: CVE-2026-95991
    kev_status: "false"
  - id: CVE-2026-95996
    kev_status: "false"
  - id: CVE-2026-95997
    kev_status: "false"
  - id: CVE-2026-95998
    kev_status: "false"
  - id: CVE-2026-95999
    kev_status: "false"
  - id: CVE-2026-96001
    kev_status: "false"
  - id: CVE-2026-96002
    kev_status: "false"
  - id: CVE-2026-96004
    kev_status: "false"
  - id: CVE-2026-96005
    kev_status: "false"
  - id: CVE-2026-96007
    kev_status: "false"
  - id: CVE-2026-96008
    kev_status: "false"
  - id: CVE-2026-96010
    kev_status: "false"
  - id: CVE-2026-96016
    kev_status: "false"
  - id: CVE-2026-96017
    epss: 0.01218
    kev_status: "false"
  - id: CVE-2026-96018
    kev_status: "false"
  - id: CVE-2026-96019
    kev_status: "false"
  - id: CVE-2026-96020
    kev_status: "false"
  - id: CVE-2026-96022
    kev_status: "false"
  - id: CVE-2026-96023
    kev_status: "false"
  - id: CVE-2026-96026
    kev_status: "false"
  - id: CVE-2026-96027
    kev_status: "false"
  - id: CVE-2026-96028
    kev_status: "false"
  - id: CVE-2026-96029
    kev_status: "false"
  - id: CVE-2026-96031
    kev_status: "false"
  - id: CVE-2026-96035
    kev_status: "false"
  - id: CVE-2026-96036
    kev_status: "false"
  - id: CVE-2026-96037
    kev_status: "false"
  - id: CVE-2026-96038
    kev_status: "false"
  - id: CVE-2026-96041
    kev_status: "false"
  - id: CVE-2026-96042
    kev_status: "false"
  - id: CVE-2026-96043
    kev_status: "false"
  - id: CVE-2026-96046
    cvss: 7
    epss: 0.00258
    kev_status: "false"
  - id: CVE-2026-96047
    kev_status: "false"
  - id: CVE-2026-96048
    kev_status: "false"
  - id: CVE-2026-96051
    kev_status: "false"
  - id: CVE-2026-96052
    kev_status: "false"
  - id: CVE-2026-96053
    kev_status: "false"
  - id: CVE-2026-96055
    kev_status: "false"
  - id: CVE-2026-96056
    kev_status: "false"
  - id: CVE-2026-96057
    kev_status: "false"
  - id: CVE-2026-96058
    kev_status: "false"
  - id: CVE-2026-96059
    kev_status: "false"
  - id: CVE-2026-96060
    kev_status: "false"
  - id: CVE-2026-96061
    kev_status: "false"
  - id: CVE-2026-96062
    kev_status: "false"
  - id: CVE-2026-96064
    kev_status: "false"
  - id: CVE-2026-96066
    kev_status: "false"
  - id: CVE-2026-96072
    kev_status: "false"
  - id: CVE-2026-96073
    kev_status: "false"
  - id: CVE-2026-96074
    kev_status: "false"
  - id: CVE-2026-96075
    kev_status: "false"
  - id: CVE-2026-96076
    kev_status: "false"
  - id: CVE-2026-96077
    epss: 0.01549
    kev_status: "false"
  - id: CVE-2026-96081
    kev_status: "false"
  - id: CVE-2026-96082
    epss: 0.01021
    kev_status: "false"
  - id: CVE-2026-96084
    kev_status: "false"
  - id: CVE-2026-96085
    kev_status: "false"
  - id: CVE-2026-96086
    kev_status: "false"
  - id: CVE-2026-96088
    kev_status: "false"
  - id: CVE-2026-96092
    kev_status: "false"
  - id: CVE-2026-96093
    cvss: 4.7
    epss: 0.00339
    kev_status: "false"
  - id: CVE-2026-96097
    kev_status: "false"
  - id: CVE-2026-96101
    kev_status: "false"
  - id: CVE-2026-96102
    kev_status: "false"
  - id: CVE-2026-96103
    kev_status: "false"
  - id: CVE-2026-96107
    kev_status: "false"
  - id: CVE-2026-96110
    kev_status: "false"
  - id: CVE-2026-96112
    kev_status: "false"
  - id: CVE-2026-96115
    kev_status: "false"
  - id: CVE-2026-96117
    kev_status: "false"
  - id: CVE-2026-96122
    kev_status: "false"
  - id: CVE-2026-96124
    kev_status: "false"
  - id: CVE-2026-96126
    kev_status: "false"
  - id: CVE-2026-96127
    kev_status: "false"
  - id: CVE-2026-96129
    kev_status: "false"
  - id: CVE-2026-96133
    kev_status: "false"
  - id: CVE-2026-96134
    epss: 0.01055
    kev_status: "false"
  - id: CVE-2026-96137
    kev_status: "false"
  - id: CVE-2026-96139
    kev_status: "false"
  - id: CVE-2026-96144
    kev_status: "false"
  - id: CVE-2026-96152
    kev_status: "false"
  - id: CVE-2026-96153
    kev_status: "false"
  - id: CVE-2026-96155
    kev_status: "false"
  - id: CVE-2026-96156
    kev_status: "false"
  - id: CVE-2026-96160
    kev_status: "false"
  - id: CVE-2026-96162
    kev_status: "false"
  - id: CVE-2026-96164
    kev_status: "false"
  - id: CVE-2026-96168
    kev_status: "false"
  - id: CVE-2026-96171
    kev_status: "false"
  - id: CVE-2026-96172
    cvss: 7.8
    epss: 0.00341
    kev_status: "false"
  - id: CVE-2026-96174
    kev_status: "false"
  - id: CVE-2026-96175
    kev_status: "false"
  - id: CVE-2026-96176
    epss: 0.01055
    kev_status: "false"
  - id: CVE-2026-96177
    kev_status: "false"
  - id: CVE-2026-96179
    kev_status: "false"
  - id: CVE-2026-96184
    kev_status: "false"
  - id: CVE-2026-96845
    kev_status: "false"
  - id: CVE-2026-96965
    kev_status: "false"
  - id: CVE-2026-96969
    kev_status: "false"
  - id: CVE-2026-96970
    kev_status: "false"
  - id: CVE-2026-96971
    kev_status: "false"
  - id: CVE-2026-96972
    kev_status: "false"
  - id: CVE-2026-96973
    kev_status: "false"
  - id: CVE-2026-96974
    kev_status: "false"
  - id: CVE-2026-96975
    kev_status: "false"
  - id: CVE-2026-96976
    kev_status: "false"
  - id: CVE-2026-96978
    kev_status: "false"
  - id: CVE-2026-96979
    kev_status: "false"
  - id: CVE-2026-96980
    kev_status: "false"
  - id: CVE-2026-96981
    kev_status: "false"
  - id: CVE-2026-96982
    kev_status: "false"
  - id: CVE-2026-96983
    kev_status: "false"
  - id: CVE-2026-96984
    kev_status: "false"
  - id: CVE-2026-96985
    kev_status: "false"
  - id: CVE-2026-96986
    epss: 0.01066
    kev_status: "false"
  - id: CVE-2026-96987
    kev_status: "false"
  - id: CVE-2026-96988
    kev_status: "false"
  - id: CVE-2026-96989
    kev_status: "false"
  - id: CVE-2026-96992
    kev_status: "false"
  - id: CVE-2026-96993
    kev_status: "false"
  - id: CVE-2026-96994
    kev_status: "false"
  - id: CVE-2026-97000
    cvss: 7
    epss: 0.00252
    kev_status: "false"
  - id: CVE-2026-97002
    kev_status: "false"
  - id: CVE-2026-97006
    kev_status: "false"
  - id: CVE-2026-97013
    kev_status: "false"
  - id: CVE-2026-97015
    kev_status: "false"
references:
  - https://msrc.microsoft.com/update-guide
updates:
  - at: "2026-11-11T05:56:44Z"
    level: L2
    summary: added CVE-2026-120000
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-80094
  - at: "2026-11-11T05:57:07Z"
    level: L2
    summary: added CVE-2026-118707
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-84010
  - at: "2026-11-14T13:55:58Z"
    level: L1
    summary: 'merged coverage from Microsoft Windows Graphics Kernel: Heap-based buffer overflow (CVE-2026-95922)'
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-95922
  - at: "2026-11-20T02:25:46Z"
    level: L1
    summary: OS windows; OS macos
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-111299
  - at: "2026-11-20T02:25:54Z"
    level: L1
    summary: OS 32-bit systems; OS x64-based systems
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-111306
---

## Overview

This historical index contains 1,090 CVE records grouped under Microsoft security updates for November 2026. A previous version presented this roundup as a single vulnerability; the links below lead to the individual CVE records. Inclusion does not establish that a vulnerability affects every Microsoft product. Check the vendor advisory and the CVE record for current affected versions, exploitation status, and fixes.

## CVE records

- [CVE-2026-100204](https://nvd.nist.gov/vuln/detail/CVE-2026-100204)
- [CVE-2026-100223](https://nvd.nist.gov/vuln/detail/CVE-2026-100223)
- [CVE-2026-102200](https://nvd.nist.gov/vuln/detail/CVE-2026-102200)
- [CVE-2026-102219](https://nvd.nist.gov/vuln/detail/CVE-2026-102219)
- [CVE-2026-102224](https://nvd.nist.gov/vuln/detail/CVE-2026-102224)
- [CVE-2026-102230](https://nvd.nist.gov/vuln/detail/CVE-2026-102230)
- [CVE-2026-102236](https://nvd.nist.gov/vuln/detail/CVE-2026-102236)
- [CVE-2026-102868](https://nvd.nist.gov/vuln/detail/CVE-2026-102868)
- [CVE-2026-103571](https://nvd.nist.gov/vuln/detail/CVE-2026-103571)
- [CVE-2026-105017](https://nvd.nist.gov/vuln/detail/CVE-2026-105017)
- [CVE-2026-105018](https://nvd.nist.gov/vuln/detail/CVE-2026-105018)
- [CVE-2026-105020](https://nvd.nist.gov/vuln/detail/CVE-2026-105020)
- [CVE-2026-105021](https://nvd.nist.gov/vuln/detail/CVE-2026-105021)
- [CVE-2026-105022](https://nvd.nist.gov/vuln/detail/CVE-2026-105022)
- [CVE-2026-105023](https://nvd.nist.gov/vuln/detail/CVE-2026-105023)
- [CVE-2026-105024](https://nvd.nist.gov/vuln/detail/CVE-2026-105024)
- [CVE-2026-105025](https://nvd.nist.gov/vuln/detail/CVE-2026-105025)
- [CVE-2026-105026](https://nvd.nist.gov/vuln/detail/CVE-2026-105026)
- [CVE-2026-105028](https://nvd.nist.gov/vuln/detail/CVE-2026-105028)
- [CVE-2026-105490](https://nvd.nist.gov/vuln/detail/CVE-2026-105490)
- [CVE-2026-105491](https://nvd.nist.gov/vuln/detail/CVE-2026-105491)
- [CVE-2026-105492](https://nvd.nist.gov/vuln/detail/CVE-2026-105492)
- [CVE-2026-105493](https://nvd.nist.gov/vuln/detail/CVE-2026-105493)
- [CVE-2026-105494](https://nvd.nist.gov/vuln/detail/CVE-2026-105494)
- [CVE-2026-105495](https://nvd.nist.gov/vuln/detail/CVE-2026-105495)
- [CVE-2026-105496](https://nvd.nist.gov/vuln/detail/CVE-2026-105496)
- [CVE-2026-105497](https://nvd.nist.gov/vuln/detail/CVE-2026-105497)
- [CVE-2026-105498](https://nvd.nist.gov/vuln/detail/CVE-2026-105498)
- [CVE-2026-105499](https://nvd.nist.gov/vuln/detail/CVE-2026-105499)
- [CVE-2026-105501](https://nvd.nist.gov/vuln/detail/CVE-2026-105501)
- [CVE-2026-105503](https://nvd.nist.gov/vuln/detail/CVE-2026-105503)
- [CVE-2026-105504](https://nvd.nist.gov/vuln/detail/CVE-2026-105504)
- [CVE-2026-105505](https://nvd.nist.gov/vuln/detail/CVE-2026-105505)
- [CVE-2026-105506](https://nvd.nist.gov/vuln/detail/CVE-2026-105506)
- [CVE-2026-105507](https://nvd.nist.gov/vuln/detail/CVE-2026-105507)
- [CVE-2026-105509](https://nvd.nist.gov/vuln/detail/CVE-2026-105509)
- [CVE-2026-105510](https://nvd.nist.gov/vuln/detail/CVE-2026-105510)
- [CVE-2026-105511](https://nvd.nist.gov/vuln/detail/CVE-2026-105511)
- [CVE-2026-105512](https://nvd.nist.gov/vuln/detail/CVE-2026-105512)
- [CVE-2026-105513](https://nvd.nist.gov/vuln/detail/CVE-2026-105513)
- [CVE-2026-105515](https://nvd.nist.gov/vuln/detail/CVE-2026-105515)
- [CVE-2026-105518](https://nvd.nist.gov/vuln/detail/CVE-2026-105518)
- [CVE-2026-105520](https://nvd.nist.gov/vuln/detail/CVE-2026-105520)
- [CVE-2026-105522](https://nvd.nist.gov/vuln/detail/CVE-2026-105522)
- [CVE-2026-105524](https://nvd.nist.gov/vuln/detail/CVE-2026-105524)
- [CVE-2026-105525](https://nvd.nist.gov/vuln/detail/CVE-2026-105525)
- [CVE-2026-105526](https://nvd.nist.gov/vuln/detail/CVE-2026-105526)
- [CVE-2026-105527](https://nvd.nist.gov/vuln/detail/CVE-2026-105527)
- [CVE-2026-105528](https://nvd.nist.gov/vuln/detail/CVE-2026-105528)
- [CVE-2026-105529](https://nvd.nist.gov/vuln/detail/CVE-2026-105529)
- [CVE-2026-105530](https://nvd.nist.gov/vuln/detail/CVE-2026-105530)
- [CVE-2026-105531](https://nvd.nist.gov/vuln/detail/CVE-2026-105531)
- [CVE-2026-105532](https://nvd.nist.gov/vuln/detail/CVE-2026-105532)
- [CVE-2026-105533](https://nvd.nist.gov/vuln/detail/CVE-2026-105533)
- [CVE-2026-105534](https://nvd.nist.gov/vuln/detail/CVE-2026-105534)
- [CVE-2026-105537](https://nvd.nist.gov/vuln/detail/CVE-2026-105537)
- [CVE-2026-105540](https://nvd.nist.gov/vuln/detail/CVE-2026-105540)
- [CVE-2026-105541](https://nvd.nist.gov/vuln/detail/CVE-2026-105541)
- [CVE-2026-105542](https://nvd.nist.gov/vuln/detail/CVE-2026-105542)
- [CVE-2026-105543](https://nvd.nist.gov/vuln/detail/CVE-2026-105543)
- [CVE-2026-105544](https://nvd.nist.gov/vuln/detail/CVE-2026-105544)
- [CVE-2026-105545](https://nvd.nist.gov/vuln/detail/CVE-2026-105545)
- [CVE-2026-105546](https://nvd.nist.gov/vuln/detail/CVE-2026-105546)
- [CVE-2026-105547](https://nvd.nist.gov/vuln/detail/CVE-2026-105547)
- [CVE-2026-105549](https://nvd.nist.gov/vuln/detail/CVE-2026-105549)
- [CVE-2026-105551](https://nvd.nist.gov/vuln/detail/CVE-2026-105551)
- [CVE-2026-105552](https://nvd.nist.gov/vuln/detail/CVE-2026-105552)
- [CVE-2026-105553](https://nvd.nist.gov/vuln/detail/CVE-2026-105553)
- [CVE-2026-105554](https://nvd.nist.gov/vuln/detail/CVE-2026-105554)
- [CVE-2026-105557](https://nvd.nist.gov/vuln/detail/CVE-2026-105557)
- [CVE-2026-105558](https://nvd.nist.gov/vuln/detail/CVE-2026-105558)
- [CVE-2026-105559](https://nvd.nist.gov/vuln/detail/CVE-2026-105559)
- [CVE-2026-105560](https://nvd.nist.gov/vuln/detail/CVE-2026-105560)
- [CVE-2026-105561](https://nvd.nist.gov/vuln/detail/CVE-2026-105561)
- [CVE-2026-105562](https://nvd.nist.gov/vuln/detail/CVE-2026-105562)
- [CVE-2026-105565](https://nvd.nist.gov/vuln/detail/CVE-2026-105565)
- [CVE-2026-105566](https://nvd.nist.gov/vuln/detail/CVE-2026-105566)
- [CVE-2026-105567](https://nvd.nist.gov/vuln/detail/CVE-2026-105567)
- [CVE-2026-105568](https://nvd.nist.gov/vuln/detail/CVE-2026-105568)
- [CVE-2026-105569](https://nvd.nist.gov/vuln/detail/CVE-2026-105569)
- [CVE-2026-105574](https://nvd.nist.gov/vuln/detail/CVE-2026-105574)
- [CVE-2026-105575](https://nvd.nist.gov/vuln/detail/CVE-2026-105575)
- [CVE-2026-105578](https://nvd.nist.gov/vuln/detail/CVE-2026-105578)
- [CVE-2026-105579](https://nvd.nist.gov/vuln/detail/CVE-2026-105579)
- [CVE-2026-105580](https://nvd.nist.gov/vuln/detail/CVE-2026-105580)
- [CVE-2026-105581](https://nvd.nist.gov/vuln/detail/CVE-2026-105581)
- [CVE-2026-105582](https://nvd.nist.gov/vuln/detail/CVE-2026-105582)
- [CVE-2026-105583](https://nvd.nist.gov/vuln/detail/CVE-2026-105583)
- [CVE-2026-105584](https://nvd.nist.gov/vuln/detail/CVE-2026-105584)
- [CVE-2026-105586](https://nvd.nist.gov/vuln/detail/CVE-2026-105586)
- [CVE-2026-105587](https://nvd.nist.gov/vuln/detail/CVE-2026-105587)
- [CVE-2026-105588](https://nvd.nist.gov/vuln/detail/CVE-2026-105588)
- [CVE-2026-105589](https://nvd.nist.gov/vuln/detail/CVE-2026-105589)
- [CVE-2026-105590](https://nvd.nist.gov/vuln/detail/CVE-2026-105590)
- [CVE-2026-105734](https://nvd.nist.gov/vuln/detail/CVE-2026-105734)
- [CVE-2026-108401](https://nvd.nist.gov/vuln/detail/CVE-2026-108401)
- [CVE-2026-108402](https://nvd.nist.gov/vuln/detail/CVE-2026-108402)
- [CVE-2026-108403](https://nvd.nist.gov/vuln/detail/CVE-2026-108403)
- [CVE-2026-108404](https://nvd.nist.gov/vuln/detail/CVE-2026-108404)
- [CVE-2026-108405](https://nvd.nist.gov/vuln/detail/CVE-2026-108405)
- [CVE-2026-108406](https://nvd.nist.gov/vuln/detail/CVE-2026-108406)
- [CVE-2026-108407](https://nvd.nist.gov/vuln/detail/CVE-2026-108407)
- [CVE-2026-108408](https://nvd.nist.gov/vuln/detail/CVE-2026-108408)
- [CVE-2026-108409](https://nvd.nist.gov/vuln/detail/CVE-2026-108409)
- [CVE-2026-108410](https://nvd.nist.gov/vuln/detail/CVE-2026-108410)
- [CVE-2026-108411](https://nvd.nist.gov/vuln/detail/CVE-2026-108411)
- [CVE-2026-108412](https://nvd.nist.gov/vuln/detail/CVE-2026-108412)
- [CVE-2026-108413](https://nvd.nist.gov/vuln/detail/CVE-2026-108413)
- [CVE-2026-108414](https://nvd.nist.gov/vuln/detail/CVE-2026-108414)
- [CVE-2026-108415](https://nvd.nist.gov/vuln/detail/CVE-2026-108415)
- [CVE-2026-108416](https://nvd.nist.gov/vuln/detail/CVE-2026-108416)
- [CVE-2026-108417](https://nvd.nist.gov/vuln/detail/CVE-2026-108417)
- [CVE-2026-108418](https://nvd.nist.gov/vuln/detail/CVE-2026-108418)
- [CVE-2026-108419](https://nvd.nist.gov/vuln/detail/CVE-2026-108419)
- [CVE-2026-108421](https://nvd.nist.gov/vuln/detail/CVE-2026-108421)
- [CVE-2026-108423](https://nvd.nist.gov/vuln/detail/CVE-2026-108423)
- [CVE-2026-108424](https://nvd.nist.gov/vuln/detail/CVE-2026-108424)
- [CVE-2026-108425](https://nvd.nist.gov/vuln/detail/CVE-2026-108425)
- [CVE-2026-108447](https://nvd.nist.gov/vuln/detail/CVE-2026-108447)
- [CVE-2026-108469](https://nvd.nist.gov/vuln/detail/CVE-2026-108469)
- [CVE-2026-108470](https://nvd.nist.gov/vuln/detail/CVE-2026-108470)
- [CVE-2026-109454](https://nvd.nist.gov/vuln/detail/CVE-2026-109454)
- [CVE-2026-109455](https://nvd.nist.gov/vuln/detail/CVE-2026-109455)
- [CVE-2026-109456](https://nvd.nist.gov/vuln/detail/CVE-2026-109456)
- [CVE-2026-109457](https://nvd.nist.gov/vuln/detail/CVE-2026-109457)
- [CVE-2026-109459](https://nvd.nist.gov/vuln/detail/CVE-2026-109459)
- [CVE-2026-109460](https://nvd.nist.gov/vuln/detail/CVE-2026-109460)
- [CVE-2026-109462](https://nvd.nist.gov/vuln/detail/CVE-2026-109462)
- [CVE-2026-109463](https://nvd.nist.gov/vuln/detail/CVE-2026-109463)
- [CVE-2026-109464](https://nvd.nist.gov/vuln/detail/CVE-2026-109464)
- [CVE-2026-109466](https://nvd.nist.gov/vuln/detail/CVE-2026-109466)
- [CVE-2026-109467](https://nvd.nist.gov/vuln/detail/CVE-2026-109467)
- [CVE-2026-109469](https://nvd.nist.gov/vuln/detail/CVE-2026-109469)
- [CVE-2026-109472](https://nvd.nist.gov/vuln/detail/CVE-2026-109472)
- [CVE-2026-109473](https://nvd.nist.gov/vuln/detail/CVE-2026-109473)
- [CVE-2026-109475](https://nvd.nist.gov/vuln/detail/CVE-2026-109475)
- [CVE-2026-109476](https://nvd.nist.gov/vuln/detail/CVE-2026-109476)
- [CVE-2026-109478](https://nvd.nist.gov/vuln/detail/CVE-2026-109478)
- [CVE-2026-109481](https://nvd.nist.gov/vuln/detail/CVE-2026-109481)
- [CVE-2026-109485](https://nvd.nist.gov/vuln/detail/CVE-2026-109485)
- [CVE-2026-109487](https://nvd.nist.gov/vuln/detail/CVE-2026-109487)
- [CVE-2026-109491](https://nvd.nist.gov/vuln/detail/CVE-2026-109491)
- [CVE-2026-109492](https://nvd.nist.gov/vuln/detail/CVE-2026-109492)
- [CVE-2026-109493](https://nvd.nist.gov/vuln/detail/CVE-2026-109493)
- [CVE-2026-109494](https://nvd.nist.gov/vuln/detail/CVE-2026-109494)
- [CVE-2026-109495](https://nvd.nist.gov/vuln/detail/CVE-2026-109495)
- [CVE-2026-109496](https://nvd.nist.gov/vuln/detail/CVE-2026-109496)
- [CVE-2026-109497](https://nvd.nist.gov/vuln/detail/CVE-2026-109497)
- [CVE-2026-109498](https://nvd.nist.gov/vuln/detail/CVE-2026-109498)
- [CVE-2026-109499](https://nvd.nist.gov/vuln/detail/CVE-2026-109499)
- [CVE-2026-109500](https://nvd.nist.gov/vuln/detail/CVE-2026-109500)
- [CVE-2026-109501](https://nvd.nist.gov/vuln/detail/CVE-2026-109501)
- [CVE-2026-109502](https://nvd.nist.gov/vuln/detail/CVE-2026-109502)
- [CVE-2026-109503](https://nvd.nist.gov/vuln/detail/CVE-2026-109503)
- [CVE-2026-109504](https://nvd.nist.gov/vuln/detail/CVE-2026-109504)
- [CVE-2026-109505](https://nvd.nist.gov/vuln/detail/CVE-2026-109505)
- [CVE-2026-110043](https://nvd.nist.gov/vuln/detail/CVE-2026-110043)
- [CVE-2026-110044](https://nvd.nist.gov/vuln/detail/CVE-2026-110044)
- [CVE-2026-110045](https://nvd.nist.gov/vuln/detail/CVE-2026-110045)
- [CVE-2026-110046](https://nvd.nist.gov/vuln/detail/CVE-2026-110046)
- [CVE-2026-110047](https://nvd.nist.gov/vuln/detail/CVE-2026-110047)
- [CVE-2026-110048](https://nvd.nist.gov/vuln/detail/CVE-2026-110048)
- [CVE-2026-110049](https://nvd.nist.gov/vuln/detail/CVE-2026-110049)
- [CVE-2026-110050](https://nvd.nist.gov/vuln/detail/CVE-2026-110050)
- [CVE-2026-110051](https://nvd.nist.gov/vuln/detail/CVE-2026-110051)
- [CVE-2026-110052](https://nvd.nist.gov/vuln/detail/CVE-2026-110052)
- [CVE-2026-110053](https://nvd.nist.gov/vuln/detail/CVE-2026-110053)
- [CVE-2026-110054](https://nvd.nist.gov/vuln/detail/CVE-2026-110054)
- [CVE-2026-110055](https://nvd.nist.gov/vuln/detail/CVE-2026-110055)
- [CVE-2026-110056](https://nvd.nist.gov/vuln/detail/CVE-2026-110056)
- [CVE-2026-110057](https://nvd.nist.gov/vuln/detail/CVE-2026-110057)
- [CVE-2026-110058](https://nvd.nist.gov/vuln/detail/CVE-2026-110058)
- [CVE-2026-110059](https://nvd.nist.gov/vuln/detail/CVE-2026-110059)
- [CVE-2026-110060](https://nvd.nist.gov/vuln/detail/CVE-2026-110060)
- [CVE-2026-110061](https://nvd.nist.gov/vuln/detail/CVE-2026-110061)
- [CVE-2026-110062](https://nvd.nist.gov/vuln/detail/CVE-2026-110062)
- [CVE-2026-110064](https://nvd.nist.gov/vuln/detail/CVE-2026-110064)
- [CVE-2026-110065](https://nvd.nist.gov/vuln/detail/CVE-2026-110065)
- [CVE-2026-110066](https://nvd.nist.gov/vuln/detail/CVE-2026-110066)
- [CVE-2026-110067](https://nvd.nist.gov/vuln/detail/CVE-2026-110067)
- [CVE-2026-110068](https://nvd.nist.gov/vuln/detail/CVE-2026-110068)
- [CVE-2026-111285](https://nvd.nist.gov/vuln/detail/CVE-2026-111285)
- [CVE-2026-111286](https://nvd.nist.gov/vuln/detail/CVE-2026-111286)
- [CVE-2026-111287](https://nvd.nist.gov/vuln/detail/CVE-2026-111287)
- [CVE-2026-111288](https://nvd.nist.gov/vuln/detail/CVE-2026-111288)
- [CVE-2026-111289](https://nvd.nist.gov/vuln/detail/CVE-2026-111289)
- [CVE-2026-111290](https://nvd.nist.gov/vuln/detail/CVE-2026-111290)
- [CVE-2026-111291](https://nvd.nist.gov/vuln/detail/CVE-2026-111291)
- [CVE-2026-111292](https://nvd.nist.gov/vuln/detail/CVE-2026-111292)
- [CVE-2026-111293](https://nvd.nist.gov/vuln/detail/CVE-2026-111293)
- [CVE-2026-111294](https://nvd.nist.gov/vuln/detail/CVE-2026-111294)
- [CVE-2026-111295](https://nvd.nist.gov/vuln/detail/CVE-2026-111295)
- [CVE-2026-111296](https://nvd.nist.gov/vuln/detail/CVE-2026-111296)
- [CVE-2026-111297](https://nvd.nist.gov/vuln/detail/CVE-2026-111297)
- [CVE-2026-111298](https://nvd.nist.gov/vuln/detail/CVE-2026-111298)
- [CVE-2026-111299](https://nvd.nist.gov/vuln/detail/CVE-2026-111299)
- [CVE-2026-111300](https://nvd.nist.gov/vuln/detail/CVE-2026-111300)
- [CVE-2026-111301](https://nvd.nist.gov/vuln/detail/CVE-2026-111301)
- [CVE-2026-111302](https://nvd.nist.gov/vuln/detail/CVE-2026-111302)
- [CVE-2026-111303](https://nvd.nist.gov/vuln/detail/CVE-2026-111303)
- [CVE-2026-111304](https://nvd.nist.gov/vuln/detail/CVE-2026-111304)
- [CVE-2026-111305](https://nvd.nist.gov/vuln/detail/CVE-2026-111305)
- [CVE-2026-111306](https://nvd.nist.gov/vuln/detail/CVE-2026-111306)
- [CVE-2026-111307](https://nvd.nist.gov/vuln/detail/CVE-2026-111307)
- [CVE-2026-111308](https://nvd.nist.gov/vuln/detail/CVE-2026-111308)
- [CVE-2026-111309](https://nvd.nist.gov/vuln/detail/CVE-2026-111309)
- [CVE-2026-111310](https://nvd.nist.gov/vuln/detail/CVE-2026-111310)
- [CVE-2026-112714](https://nvd.nist.gov/vuln/detail/CVE-2026-112714)
- [CVE-2026-112715](https://nvd.nist.gov/vuln/detail/CVE-2026-112715)
- [CVE-2026-112716](https://nvd.nist.gov/vuln/detail/CVE-2026-112716)
- [CVE-2026-112717](https://nvd.nist.gov/vuln/detail/CVE-2026-112717)
- [CVE-2026-112718](https://nvd.nist.gov/vuln/detail/CVE-2026-112718)
- [CVE-2026-112719](https://nvd.nist.gov/vuln/detail/CVE-2026-112719)
- [CVE-2026-112720](https://nvd.nist.gov/vuln/detail/CVE-2026-112720)
- [CVE-2026-112721](https://nvd.nist.gov/vuln/detail/CVE-2026-112721)
- [CVE-2026-112722](https://nvd.nist.gov/vuln/detail/CVE-2026-112722)
- [CVE-2026-112723](https://nvd.nist.gov/vuln/detail/CVE-2026-112723)
- [CVE-2026-112724](https://nvd.nist.gov/vuln/detail/CVE-2026-112724)
- [CVE-2026-112726](https://nvd.nist.gov/vuln/detail/CVE-2026-112726)
- [CVE-2026-112727](https://nvd.nist.gov/vuln/detail/CVE-2026-112727)
- [CVE-2026-112728](https://nvd.nist.gov/vuln/detail/CVE-2026-112728)
- [CVE-2026-112729](https://nvd.nist.gov/vuln/detail/CVE-2026-112729)
- [CVE-2026-112730](https://nvd.nist.gov/vuln/detail/CVE-2026-112730)
- [CVE-2026-112731](https://nvd.nist.gov/vuln/detail/CVE-2026-112731)
- [CVE-2026-112733](https://nvd.nist.gov/vuln/detail/CVE-2026-112733)
- [CVE-2026-112734](https://nvd.nist.gov/vuln/detail/CVE-2026-112734)
- [CVE-2026-112735](https://nvd.nist.gov/vuln/detail/CVE-2026-112735)
- [CVE-2026-112736](https://nvd.nist.gov/vuln/detail/CVE-2026-112736)
- [CVE-2026-112737](https://nvd.nist.gov/vuln/detail/CVE-2026-112737)
- [CVE-2026-112738](https://nvd.nist.gov/vuln/detail/CVE-2026-112738)
- [CVE-2026-112739](https://nvd.nist.gov/vuln/detail/CVE-2026-112739)
- [CVE-2026-112741](https://nvd.nist.gov/vuln/detail/CVE-2026-112741)
- [CVE-2026-112743](https://nvd.nist.gov/vuln/detail/CVE-2026-112743)
- [CVE-2026-112745](https://nvd.nist.gov/vuln/detail/CVE-2026-112745)
- [CVE-2026-112750](https://nvd.nist.gov/vuln/detail/CVE-2026-112750)
- [CVE-2026-112751](https://nvd.nist.gov/vuln/detail/CVE-2026-112751)
- [CVE-2026-112752](https://nvd.nist.gov/vuln/detail/CVE-2026-112752)
- [CVE-2026-112753](https://nvd.nist.gov/vuln/detail/CVE-2026-112753)
- [CVE-2026-112754](https://nvd.nist.gov/vuln/detail/CVE-2026-112754)
- [CVE-2026-112755](https://nvd.nist.gov/vuln/detail/CVE-2026-112755)
- [CVE-2026-112756](https://nvd.nist.gov/vuln/detail/CVE-2026-112756)
- [CVE-2026-112757](https://nvd.nist.gov/vuln/detail/CVE-2026-112757)
- [CVE-2026-112758](https://nvd.nist.gov/vuln/detail/CVE-2026-112758)
- [CVE-2026-112759](https://nvd.nist.gov/vuln/detail/CVE-2026-112759)
- [CVE-2026-112760](https://nvd.nist.gov/vuln/detail/CVE-2026-112760)
- [CVE-2026-112761](https://nvd.nist.gov/vuln/detail/CVE-2026-112761)
- [CVE-2026-112762](https://nvd.nist.gov/vuln/detail/CVE-2026-112762)
- [CVE-2026-112763](https://nvd.nist.gov/vuln/detail/CVE-2026-112763)
- [CVE-2026-112764](https://nvd.nist.gov/vuln/detail/CVE-2026-112764)
- [CVE-2026-112765](https://nvd.nist.gov/vuln/detail/CVE-2026-112765)
- [CVE-2026-112766](https://nvd.nist.gov/vuln/detail/CVE-2026-112766)
- [CVE-2026-112789](https://nvd.nist.gov/vuln/detail/CVE-2026-112789)
- [CVE-2026-112790](https://nvd.nist.gov/vuln/detail/CVE-2026-112790)
- [CVE-2026-112791](https://nvd.nist.gov/vuln/detail/CVE-2026-112791)
- [CVE-2026-112792](https://nvd.nist.gov/vuln/detail/CVE-2026-112792)
- [CVE-2026-112793](https://nvd.nist.gov/vuln/detail/CVE-2026-112793)
- [CVE-2026-112794](https://nvd.nist.gov/vuln/detail/CVE-2026-112794)
- [CVE-2026-112795](https://nvd.nist.gov/vuln/detail/CVE-2026-112795)
- [CVE-2026-112796](https://nvd.nist.gov/vuln/detail/CVE-2026-112796)
- [CVE-2026-112797](https://nvd.nist.gov/vuln/detail/CVE-2026-112797)
- [CVE-2026-112798](https://nvd.nist.gov/vuln/detail/CVE-2026-112798)
- [CVE-2026-112799](https://nvd.nist.gov/vuln/detail/CVE-2026-112799)
- [CVE-2026-112800](https://nvd.nist.gov/vuln/detail/CVE-2026-112800)
- [CVE-2026-112801](https://nvd.nist.gov/vuln/detail/CVE-2026-112801)
- [CVE-2026-112802](https://nvd.nist.gov/vuln/detail/CVE-2026-112802)
- [CVE-2026-112803](https://nvd.nist.gov/vuln/detail/CVE-2026-112803)
- [CVE-2026-112804](https://nvd.nist.gov/vuln/detail/CVE-2026-112804)
- [CVE-2026-112805](https://nvd.nist.gov/vuln/detail/CVE-2026-112805)
- [CVE-2026-112806](https://nvd.nist.gov/vuln/detail/CVE-2026-112806)
- [CVE-2026-112807](https://nvd.nist.gov/vuln/detail/CVE-2026-112807)
- [CVE-2026-112808](https://nvd.nist.gov/vuln/detail/CVE-2026-112808)
- [CVE-2026-112809](https://nvd.nist.gov/vuln/detail/CVE-2026-112809)
- [CVE-2026-112810](https://nvd.nist.gov/vuln/detail/CVE-2026-112810)
- [CVE-2026-112811](https://nvd.nist.gov/vuln/detail/CVE-2026-112811)
- [CVE-2026-112812](https://nvd.nist.gov/vuln/detail/CVE-2026-112812)
- [CVE-2026-112813](https://nvd.nist.gov/vuln/detail/CVE-2026-112813)
- [CVE-2026-112814](https://nvd.nist.gov/vuln/detail/CVE-2026-112814)
- [CVE-2026-112965](https://nvd.nist.gov/vuln/detail/CVE-2026-112965)
- [CVE-2026-112966](https://nvd.nist.gov/vuln/detail/CVE-2026-112966)
- [CVE-2026-112967](https://nvd.nist.gov/vuln/detail/CVE-2026-112967)
- [CVE-2026-112968](https://nvd.nist.gov/vuln/detail/CVE-2026-112968)
- [CVE-2026-112969](https://nvd.nist.gov/vuln/detail/CVE-2026-112969)
- [CVE-2026-112970](https://nvd.nist.gov/vuln/detail/CVE-2026-112970)
- [CVE-2026-112971](https://nvd.nist.gov/vuln/detail/CVE-2026-112971)
- [CVE-2026-112972](https://nvd.nist.gov/vuln/detail/CVE-2026-112972)
- [CVE-2026-112973](https://nvd.nist.gov/vuln/detail/CVE-2026-112973)
- [CVE-2026-112974](https://nvd.nist.gov/vuln/detail/CVE-2026-112974)
- [CVE-2026-112975](https://nvd.nist.gov/vuln/detail/CVE-2026-112975)
- [CVE-2026-112976](https://nvd.nist.gov/vuln/detail/CVE-2026-112976)
- [CVE-2026-112977](https://nvd.nist.gov/vuln/detail/CVE-2026-112977)
- [CVE-2026-112978](https://nvd.nist.gov/vuln/detail/CVE-2026-112978)
- [CVE-2026-112979](https://nvd.nist.gov/vuln/detail/CVE-2026-112979)
- [CVE-2026-112980](https://nvd.nist.gov/vuln/detail/CVE-2026-112980)
- [CVE-2026-112981](https://nvd.nist.gov/vuln/detail/CVE-2026-112981)
- [CVE-2026-112982](https://nvd.nist.gov/vuln/detail/CVE-2026-112982)
- [CVE-2026-112984](https://nvd.nist.gov/vuln/detail/CVE-2026-112984)
- [CVE-2026-112985](https://nvd.nist.gov/vuln/detail/CVE-2026-112985)
- [CVE-2026-112986](https://nvd.nist.gov/vuln/detail/CVE-2026-112986)
- [CVE-2026-112987](https://nvd.nist.gov/vuln/detail/CVE-2026-112987)
- [CVE-2026-112988](https://nvd.nist.gov/vuln/detail/CVE-2026-112988)
- [CVE-2026-112989](https://nvd.nist.gov/vuln/detail/CVE-2026-112989)
- [CVE-2026-112990](https://nvd.nist.gov/vuln/detail/CVE-2026-112990)
- [CVE-2026-113748](https://nvd.nist.gov/vuln/detail/CVE-2026-113748)
- [CVE-2026-113749](https://nvd.nist.gov/vuln/detail/CVE-2026-113749)
- [CVE-2026-113750](https://nvd.nist.gov/vuln/detail/CVE-2026-113750)
- [CVE-2026-113751](https://nvd.nist.gov/vuln/detail/CVE-2026-113751)
- [CVE-2026-113752](https://nvd.nist.gov/vuln/detail/CVE-2026-113752)
- [CVE-2026-113753](https://nvd.nist.gov/vuln/detail/CVE-2026-113753)
- [CVE-2026-113754](https://nvd.nist.gov/vuln/detail/CVE-2026-113754)
- [CVE-2026-113755](https://nvd.nist.gov/vuln/detail/CVE-2026-113755)
- [CVE-2026-113756](https://nvd.nist.gov/vuln/detail/CVE-2026-113756)
- [CVE-2026-113757](https://nvd.nist.gov/vuln/detail/CVE-2026-113757)
- [CVE-2026-113758](https://nvd.nist.gov/vuln/detail/CVE-2026-113758)
- [CVE-2026-113759](https://nvd.nist.gov/vuln/detail/CVE-2026-113759)
- [CVE-2026-113760](https://nvd.nist.gov/vuln/detail/CVE-2026-113760)
- [CVE-2026-113761](https://nvd.nist.gov/vuln/detail/CVE-2026-113761)
- [CVE-2026-113762](https://nvd.nist.gov/vuln/detail/CVE-2026-113762)
- [CVE-2026-113763](https://nvd.nist.gov/vuln/detail/CVE-2026-113763)
- [CVE-2026-113764](https://nvd.nist.gov/vuln/detail/CVE-2026-113764)
- [CVE-2026-113765](https://nvd.nist.gov/vuln/detail/CVE-2026-113765)
- [CVE-2026-113766](https://nvd.nist.gov/vuln/detail/CVE-2026-113766)
- [CVE-2026-113767](https://nvd.nist.gov/vuln/detail/CVE-2026-113767)
- [CVE-2026-113768](https://nvd.nist.gov/vuln/detail/CVE-2026-113768)
- [CVE-2026-113769](https://nvd.nist.gov/vuln/detail/CVE-2026-113769)
- [CVE-2026-113770](https://nvd.nist.gov/vuln/detail/CVE-2026-113770)
- [CVE-2026-113771](https://nvd.nist.gov/vuln/detail/CVE-2026-113771)
- [CVE-2026-113772](https://nvd.nist.gov/vuln/detail/CVE-2026-113772)
- [CVE-2026-113773](https://nvd.nist.gov/vuln/detail/CVE-2026-113773)
- [CVE-2026-113814](https://nvd.nist.gov/vuln/detail/CVE-2026-113814)
- [CVE-2026-113815](https://nvd.nist.gov/vuln/detail/CVE-2026-113815)
- [CVE-2026-113816](https://nvd.nist.gov/vuln/detail/CVE-2026-113816)
- [CVE-2026-113817](https://nvd.nist.gov/vuln/detail/CVE-2026-113817)
- [CVE-2026-113818](https://nvd.nist.gov/vuln/detail/CVE-2026-113818)
- [CVE-2026-113819](https://nvd.nist.gov/vuln/detail/CVE-2026-113819)
- [CVE-2026-113820](https://nvd.nist.gov/vuln/detail/CVE-2026-113820)
- [CVE-2026-113821](https://nvd.nist.gov/vuln/detail/CVE-2026-113821)
- [CVE-2026-113822](https://nvd.nist.gov/vuln/detail/CVE-2026-113822)
- [CVE-2026-113823](https://nvd.nist.gov/vuln/detail/CVE-2026-113823)
- [CVE-2026-113825](https://nvd.nist.gov/vuln/detail/CVE-2026-113825)
- [CVE-2026-113842](https://nvd.nist.gov/vuln/detail/CVE-2026-113842)
- [CVE-2026-113843](https://nvd.nist.gov/vuln/detail/CVE-2026-113843)
- [CVE-2026-113844](https://nvd.nist.gov/vuln/detail/CVE-2026-113844)
- [CVE-2026-113847](https://nvd.nist.gov/vuln/detail/CVE-2026-113847)
- [CVE-2026-113848](https://nvd.nist.gov/vuln/detail/CVE-2026-113848)
- [CVE-2026-113855](https://nvd.nist.gov/vuln/detail/CVE-2026-113855)
- [CVE-2026-113856](https://nvd.nist.gov/vuln/detail/CVE-2026-113856)
- [CVE-2026-113859](https://nvd.nist.gov/vuln/detail/CVE-2026-113859)
- [CVE-2026-113860](https://nvd.nist.gov/vuln/detail/CVE-2026-113860)
- [CVE-2026-113861](https://nvd.nist.gov/vuln/detail/CVE-2026-113861)
- [CVE-2026-113862](https://nvd.nist.gov/vuln/detail/CVE-2026-113862)
- [CVE-2026-113863](https://nvd.nist.gov/vuln/detail/CVE-2026-113863)
- [CVE-2026-113864](https://nvd.nist.gov/vuln/detail/CVE-2026-113864)
- [CVE-2026-113865](https://nvd.nist.gov/vuln/detail/CVE-2026-113865)
- [CVE-2026-114146](https://nvd.nist.gov/vuln/detail/CVE-2026-114146)
- [CVE-2026-114147](https://nvd.nist.gov/vuln/detail/CVE-2026-114147)
- [CVE-2026-114149](https://nvd.nist.gov/vuln/detail/CVE-2026-114149)
- [CVE-2026-114150](https://nvd.nist.gov/vuln/detail/CVE-2026-114150)
- [CVE-2026-114151](https://nvd.nist.gov/vuln/detail/CVE-2026-114151)
- [CVE-2026-114152](https://nvd.nist.gov/vuln/detail/CVE-2026-114152)
- [CVE-2026-114154](https://nvd.nist.gov/vuln/detail/CVE-2026-114154)
- [CVE-2026-114155](https://nvd.nist.gov/vuln/detail/CVE-2026-114155)
- [CVE-2026-114156](https://nvd.nist.gov/vuln/detail/CVE-2026-114156)
- [CVE-2026-114157](https://nvd.nist.gov/vuln/detail/CVE-2026-114157)
- [CVE-2026-114158](https://nvd.nist.gov/vuln/detail/CVE-2026-114158)
- [CVE-2026-114159](https://nvd.nist.gov/vuln/detail/CVE-2026-114159)
- [CVE-2026-114160](https://nvd.nist.gov/vuln/detail/CVE-2026-114160)
- [CVE-2026-114161](https://nvd.nist.gov/vuln/detail/CVE-2026-114161)
- [CVE-2026-114162](https://nvd.nist.gov/vuln/detail/CVE-2026-114162)
- [CVE-2026-114164](https://nvd.nist.gov/vuln/detail/CVE-2026-114164)
- [CVE-2026-114165](https://nvd.nist.gov/vuln/detail/CVE-2026-114165)
- [CVE-2026-114166](https://nvd.nist.gov/vuln/detail/CVE-2026-114166)
- [CVE-2026-114167](https://nvd.nist.gov/vuln/detail/CVE-2026-114167)
- [CVE-2026-114169](https://nvd.nist.gov/vuln/detail/CVE-2026-114169)
- [CVE-2026-114170](https://nvd.nist.gov/vuln/detail/CVE-2026-114170)
- [CVE-2026-114171](https://nvd.nist.gov/vuln/detail/CVE-2026-114171)
- [CVE-2026-116697](https://nvd.nist.gov/vuln/detail/CVE-2026-116697)
- [CVE-2026-116698](https://nvd.nist.gov/vuln/detail/CVE-2026-116698)
- [CVE-2026-116699](https://nvd.nist.gov/vuln/detail/CVE-2026-116699)
- [CVE-2026-116700](https://nvd.nist.gov/vuln/detail/CVE-2026-116700)
- [CVE-2026-116706](https://nvd.nist.gov/vuln/detail/CVE-2026-116706)
- [CVE-2026-116707](https://nvd.nist.gov/vuln/detail/CVE-2026-116707)
- [CVE-2026-116710](https://nvd.nist.gov/vuln/detail/CVE-2026-116710)
- [CVE-2026-116714](https://nvd.nist.gov/vuln/detail/CVE-2026-116714)
- [CVE-2026-116717](https://nvd.nist.gov/vuln/detail/CVE-2026-116717)
- [CVE-2026-116718](https://nvd.nist.gov/vuln/detail/CVE-2026-116718)
- [CVE-2026-116719](https://nvd.nist.gov/vuln/detail/CVE-2026-116719)
- [CVE-2026-116720](https://nvd.nist.gov/vuln/detail/CVE-2026-116720)
- [CVE-2026-116721](https://nvd.nist.gov/vuln/detail/CVE-2026-116721)
- [CVE-2026-116722](https://nvd.nist.gov/vuln/detail/CVE-2026-116722)
- [CVE-2026-116922](https://nvd.nist.gov/vuln/detail/CVE-2026-116922)
- [CVE-2026-116923](https://nvd.nist.gov/vuln/detail/CVE-2026-116923)
- [CVE-2026-116925](https://nvd.nist.gov/vuln/detail/CVE-2026-116925)
- [CVE-2026-116926](https://nvd.nist.gov/vuln/detail/CVE-2026-116926)
- [CVE-2026-116927](https://nvd.nist.gov/vuln/detail/CVE-2026-116927)
- [CVE-2026-116928](https://nvd.nist.gov/vuln/detail/CVE-2026-116928)
- [CVE-2026-116929](https://nvd.nist.gov/vuln/detail/CVE-2026-116929)
- [CVE-2026-116930](https://nvd.nist.gov/vuln/detail/CVE-2026-116930)
- [CVE-2026-116931](https://nvd.nist.gov/vuln/detail/CVE-2026-116931)
- [CVE-2026-116932](https://nvd.nist.gov/vuln/detail/CVE-2026-116932)
- [CVE-2026-116933](https://nvd.nist.gov/vuln/detail/CVE-2026-116933)
- [CVE-2026-116934](https://nvd.nist.gov/vuln/detail/CVE-2026-116934)
- [CVE-2026-116935](https://nvd.nist.gov/vuln/detail/CVE-2026-116935)
- [CVE-2026-116936](https://nvd.nist.gov/vuln/detail/CVE-2026-116936)
- [CVE-2026-116937](https://nvd.nist.gov/vuln/detail/CVE-2026-116937)
- [CVE-2026-116938](https://nvd.nist.gov/vuln/detail/CVE-2026-116938)
- [CVE-2026-116939](https://nvd.nist.gov/vuln/detail/CVE-2026-116939)
- [CVE-2026-116940](https://nvd.nist.gov/vuln/detail/CVE-2026-116940)
- [CVE-2026-116941](https://nvd.nist.gov/vuln/detail/CVE-2026-116941)
- [CVE-2026-116942](https://nvd.nist.gov/vuln/detail/CVE-2026-116942)
- [CVE-2026-116943](https://nvd.nist.gov/vuln/detail/CVE-2026-116943)
- [CVE-2026-116944](https://nvd.nist.gov/vuln/detail/CVE-2026-116944)
- [CVE-2026-116945](https://nvd.nist.gov/vuln/detail/CVE-2026-116945)
- [CVE-2026-116946](https://nvd.nist.gov/vuln/detail/CVE-2026-116946)
- [CVE-2026-116947](https://nvd.nist.gov/vuln/detail/CVE-2026-116947)
- [CVE-2026-118102](https://nvd.nist.gov/vuln/detail/CVE-2026-118102)
- [CVE-2026-118103](https://nvd.nist.gov/vuln/detail/CVE-2026-118103)
- [CVE-2026-118104](https://nvd.nist.gov/vuln/detail/CVE-2026-118104)
- [CVE-2026-118105](https://nvd.nist.gov/vuln/detail/CVE-2026-118105)
- [CVE-2026-118106](https://nvd.nist.gov/vuln/detail/CVE-2026-118106)
- [CVE-2026-118108](https://nvd.nist.gov/vuln/detail/CVE-2026-118108)
- [CVE-2026-118109](https://nvd.nist.gov/vuln/detail/CVE-2026-118109)
- [CVE-2026-118110](https://nvd.nist.gov/vuln/detail/CVE-2026-118110)
- [CVE-2026-118111](https://nvd.nist.gov/vuln/detail/CVE-2026-118111)
- [CVE-2026-118112](https://nvd.nist.gov/vuln/detail/CVE-2026-118112)
- [CVE-2026-118113](https://nvd.nist.gov/vuln/detail/CVE-2026-118113)
- [CVE-2026-118114](https://nvd.nist.gov/vuln/detail/CVE-2026-118114)
- [CVE-2026-118115](https://nvd.nist.gov/vuln/detail/CVE-2026-118115)
- [CVE-2026-118116](https://nvd.nist.gov/vuln/detail/CVE-2026-118116)
- [CVE-2026-118117](https://nvd.nist.gov/vuln/detail/CVE-2026-118117)
- [CVE-2026-118118](https://nvd.nist.gov/vuln/detail/CVE-2026-118118)
- [CVE-2026-118119](https://nvd.nist.gov/vuln/detail/CVE-2026-118119)
- [CVE-2026-118120](https://nvd.nist.gov/vuln/detail/CVE-2026-118120)
- [CVE-2026-118123](https://nvd.nist.gov/vuln/detail/CVE-2026-118123)
- [CVE-2026-118124](https://nvd.nist.gov/vuln/detail/CVE-2026-118124)
- [CVE-2026-118125](https://nvd.nist.gov/vuln/detail/CVE-2026-118125)
- [CVE-2026-118126](https://nvd.nist.gov/vuln/detail/CVE-2026-118126)
- [CVE-2026-118137](https://nvd.nist.gov/vuln/detail/CVE-2026-118137)
- [CVE-2026-118138](https://nvd.nist.gov/vuln/detail/CVE-2026-118138)
- [CVE-2026-118140](https://nvd.nist.gov/vuln/detail/CVE-2026-118140)
- [CVE-2026-118141](https://nvd.nist.gov/vuln/detail/CVE-2026-118141)
- [CVE-2026-118142](https://nvd.nist.gov/vuln/detail/CVE-2026-118142)
- [CVE-2026-118143](https://nvd.nist.gov/vuln/detail/CVE-2026-118143)
- [CVE-2026-118144](https://nvd.nist.gov/vuln/detail/CVE-2026-118144)
- [CVE-2026-118145](https://nvd.nist.gov/vuln/detail/CVE-2026-118145)
- [CVE-2026-118146](https://nvd.nist.gov/vuln/detail/CVE-2026-118146)
- [CVE-2026-118148](https://nvd.nist.gov/vuln/detail/CVE-2026-118148)
- [CVE-2026-118149](https://nvd.nist.gov/vuln/detail/CVE-2026-118149)
- [CVE-2026-118150](https://nvd.nist.gov/vuln/detail/CVE-2026-118150)
- [CVE-2026-118151](https://nvd.nist.gov/vuln/detail/CVE-2026-118151)
- [CVE-2026-118152](https://nvd.nist.gov/vuln/detail/CVE-2026-118152)
- [CVE-2026-118153](https://nvd.nist.gov/vuln/detail/CVE-2026-118153)
- [CVE-2026-118154](https://nvd.nist.gov/vuln/detail/CVE-2026-118154)
- [CVE-2026-118157](https://nvd.nist.gov/vuln/detail/CVE-2026-118157)
- [CVE-2026-118207](https://nvd.nist.gov/vuln/detail/CVE-2026-118207)
- [CVE-2026-118208](https://nvd.nist.gov/vuln/detail/CVE-2026-118208)
- [CVE-2026-118213](https://nvd.nist.gov/vuln/detail/CVE-2026-118213)
- [CVE-2026-118214](https://nvd.nist.gov/vuln/detail/CVE-2026-118214)
- [CVE-2026-118215](https://nvd.nist.gov/vuln/detail/CVE-2026-118215)
- [CVE-2026-118216](https://nvd.nist.gov/vuln/detail/CVE-2026-118216)
- [CVE-2026-118217](https://nvd.nist.gov/vuln/detail/CVE-2026-118217)
- [CVE-2026-118218](https://nvd.nist.gov/vuln/detail/CVE-2026-118218)
- [CVE-2026-118219](https://nvd.nist.gov/vuln/detail/CVE-2026-118219)
- [CVE-2026-118220](https://nvd.nist.gov/vuln/detail/CVE-2026-118220)
- [CVE-2026-118221](https://nvd.nist.gov/vuln/detail/CVE-2026-118221)
- [CVE-2026-118222](https://nvd.nist.gov/vuln/detail/CVE-2026-118222)
- [CVE-2026-118223](https://nvd.nist.gov/vuln/detail/CVE-2026-118223)
- [CVE-2026-118224](https://nvd.nist.gov/vuln/detail/CVE-2026-118224)
- [CVE-2026-118225](https://nvd.nist.gov/vuln/detail/CVE-2026-118225)
- [CVE-2026-118226](https://nvd.nist.gov/vuln/detail/CVE-2026-118226)
- [CVE-2026-118227](https://nvd.nist.gov/vuln/detail/CVE-2026-118227)
- [CVE-2026-118228](https://nvd.nist.gov/vuln/detail/CVE-2026-118228)
- [CVE-2026-118229](https://nvd.nist.gov/vuln/detail/CVE-2026-118229)
- [CVE-2026-118232](https://nvd.nist.gov/vuln/detail/CVE-2026-118232)
- [CVE-2026-118277](https://nvd.nist.gov/vuln/detail/CVE-2026-118277)
- [CVE-2026-118278](https://nvd.nist.gov/vuln/detail/CVE-2026-118278)
- [CVE-2026-118279](https://nvd.nist.gov/vuln/detail/CVE-2026-118279)
- [CVE-2026-118280](https://nvd.nist.gov/vuln/detail/CVE-2026-118280)
- [CVE-2026-118283](https://nvd.nist.gov/vuln/detail/CVE-2026-118283)
- [CVE-2026-118288](https://nvd.nist.gov/vuln/detail/CVE-2026-118288)
- [CVE-2026-118292](https://nvd.nist.gov/vuln/detail/CVE-2026-118292)
- [CVE-2026-118293](https://nvd.nist.gov/vuln/detail/CVE-2026-118293)
- [CVE-2026-118294](https://nvd.nist.gov/vuln/detail/CVE-2026-118294)
- [CVE-2026-118295](https://nvd.nist.gov/vuln/detail/CVE-2026-118295)
- [CVE-2026-118296](https://nvd.nist.gov/vuln/detail/CVE-2026-118296)
- [CVE-2026-118297](https://nvd.nist.gov/vuln/detail/CVE-2026-118297)
- [CVE-2026-118298](https://nvd.nist.gov/vuln/detail/CVE-2026-118298)
- [CVE-2026-118299](https://nvd.nist.gov/vuln/detail/CVE-2026-118299)
- [CVE-2026-118300](https://nvd.nist.gov/vuln/detail/CVE-2026-118300)
- [CVE-2026-118301](https://nvd.nist.gov/vuln/detail/CVE-2026-118301)
- [CVE-2026-118302](https://nvd.nist.gov/vuln/detail/CVE-2026-118302)
- [CVE-2026-118700](https://nvd.nist.gov/vuln/detail/CVE-2026-118700)
- [CVE-2026-118701](https://nvd.nist.gov/vuln/detail/CVE-2026-118701)
- [CVE-2026-118702](https://nvd.nist.gov/vuln/detail/CVE-2026-118702)
- [CVE-2026-118703](https://nvd.nist.gov/vuln/detail/CVE-2026-118703)
- [CVE-2026-118704](https://nvd.nist.gov/vuln/detail/CVE-2026-118704)
- [CVE-2026-118705](https://nvd.nist.gov/vuln/detail/CVE-2026-118705)
- [CVE-2026-118706](https://nvd.nist.gov/vuln/detail/CVE-2026-118706)
- [CVE-2026-118707](https://nvd.nist.gov/vuln/detail/CVE-2026-118707)
- [CVE-2026-118708](https://nvd.nist.gov/vuln/detail/CVE-2026-118708)
- [CVE-2026-118709](https://nvd.nist.gov/vuln/detail/CVE-2026-118709)
- [CVE-2026-118710](https://nvd.nist.gov/vuln/detail/CVE-2026-118710)
- [CVE-2026-118711](https://nvd.nist.gov/vuln/detail/CVE-2026-118711)
- [CVE-2026-118712](https://nvd.nist.gov/vuln/detail/CVE-2026-118712)
- [CVE-2026-118713](https://nvd.nist.gov/vuln/detail/CVE-2026-118713)
- [CVE-2026-118714](https://nvd.nist.gov/vuln/detail/CVE-2026-118714)
- [CVE-2026-118715](https://nvd.nist.gov/vuln/detail/CVE-2026-118715)
- [CVE-2026-118716](https://nvd.nist.gov/vuln/detail/CVE-2026-118716)
- [CVE-2026-118717](https://nvd.nist.gov/vuln/detail/CVE-2026-118717)
- [CVE-2026-118718](https://nvd.nist.gov/vuln/detail/CVE-2026-118718)
- [CVE-2026-118719](https://nvd.nist.gov/vuln/detail/CVE-2026-118719)
- [CVE-2026-118720](https://nvd.nist.gov/vuln/detail/CVE-2026-118720)
- [CVE-2026-118721](https://nvd.nist.gov/vuln/detail/CVE-2026-118721)
- [CVE-2026-118722](https://nvd.nist.gov/vuln/detail/CVE-2026-118722)
- [CVE-2026-118723](https://nvd.nist.gov/vuln/detail/CVE-2026-118723)
- [CVE-2026-118724](https://nvd.nist.gov/vuln/detail/CVE-2026-118724)
- [CVE-2026-118725](https://nvd.nist.gov/vuln/detail/CVE-2026-118725)
- [CVE-2026-118726](https://nvd.nist.gov/vuln/detail/CVE-2026-118726)
- [CVE-2026-118727](https://nvd.nist.gov/vuln/detail/CVE-2026-118727)
- [CVE-2026-118728](https://nvd.nist.gov/vuln/detail/CVE-2026-118728)
- [CVE-2026-118729](https://nvd.nist.gov/vuln/detail/CVE-2026-118729)
- [CVE-2026-118730](https://nvd.nist.gov/vuln/detail/CVE-2026-118730)
- [CVE-2026-118731](https://nvd.nist.gov/vuln/detail/CVE-2026-118731)
- [CVE-2026-118732](https://nvd.nist.gov/vuln/detail/CVE-2026-118732)
- [CVE-2026-118735](https://nvd.nist.gov/vuln/detail/CVE-2026-118735)
- [CVE-2026-118736](https://nvd.nist.gov/vuln/detail/CVE-2026-118736)
- [CVE-2026-118737](https://nvd.nist.gov/vuln/detail/CVE-2026-118737)
- [CVE-2026-118739](https://nvd.nist.gov/vuln/detail/CVE-2026-118739)
- [CVE-2026-118741](https://nvd.nist.gov/vuln/detail/CVE-2026-118741)
- [CVE-2026-118742](https://nvd.nist.gov/vuln/detail/CVE-2026-118742)
- [CVE-2026-118745](https://nvd.nist.gov/vuln/detail/CVE-2026-118745)
- [CVE-2026-118746](https://nvd.nist.gov/vuln/detail/CVE-2026-118746)
- [CVE-2026-118747](https://nvd.nist.gov/vuln/detail/CVE-2026-118747)
- [CVE-2026-118748](https://nvd.nist.gov/vuln/detail/CVE-2026-118748)
- [CVE-2026-118749](https://nvd.nist.gov/vuln/detail/CVE-2026-118749)
- [CVE-2026-118750](https://nvd.nist.gov/vuln/detail/CVE-2026-118750)
- [CVE-2026-119382](https://nvd.nist.gov/vuln/detail/CVE-2026-119382)
- [CVE-2026-119383](https://nvd.nist.gov/vuln/detail/CVE-2026-119383)
- [CVE-2026-119385](https://nvd.nist.gov/vuln/detail/CVE-2026-119385)
- [CVE-2026-119386](https://nvd.nist.gov/vuln/detail/CVE-2026-119386)
- [CVE-2026-119387](https://nvd.nist.gov/vuln/detail/CVE-2026-119387)
- [CVE-2026-119388](https://nvd.nist.gov/vuln/detail/CVE-2026-119388)
- [CVE-2026-119389](https://nvd.nist.gov/vuln/detail/CVE-2026-119389)
- [CVE-2026-119390](https://nvd.nist.gov/vuln/detail/CVE-2026-119390)
- [CVE-2026-119391](https://nvd.nist.gov/vuln/detail/CVE-2026-119391)
- [CVE-2026-119392](https://nvd.nist.gov/vuln/detail/CVE-2026-119392)
- [CVE-2026-119393](https://nvd.nist.gov/vuln/detail/CVE-2026-119393)
- [CVE-2026-119394](https://nvd.nist.gov/vuln/detail/CVE-2026-119394)
- [CVE-2026-119395](https://nvd.nist.gov/vuln/detail/CVE-2026-119395)
- [CVE-2026-119396](https://nvd.nist.gov/vuln/detail/CVE-2026-119396)
- [CVE-2026-119397](https://nvd.nist.gov/vuln/detail/CVE-2026-119397)
- [CVE-2026-119398](https://nvd.nist.gov/vuln/detail/CVE-2026-119398)
- [CVE-2026-119399](https://nvd.nist.gov/vuln/detail/CVE-2026-119399)
- [CVE-2026-119401](https://nvd.nist.gov/vuln/detail/CVE-2026-119401)
- [CVE-2026-119402](https://nvd.nist.gov/vuln/detail/CVE-2026-119402)
- [CVE-2026-119403](https://nvd.nist.gov/vuln/detail/CVE-2026-119403)
- [CVE-2026-119404](https://nvd.nist.gov/vuln/detail/CVE-2026-119404)
- [CVE-2026-119405](https://nvd.nist.gov/vuln/detail/CVE-2026-119405)
- [CVE-2026-119816](https://nvd.nist.gov/vuln/detail/CVE-2026-119816)
- [CVE-2026-119817](https://nvd.nist.gov/vuln/detail/CVE-2026-119817)
- [CVE-2026-119818](https://nvd.nist.gov/vuln/detail/CVE-2026-119818)
- [CVE-2026-119821](https://nvd.nist.gov/vuln/detail/CVE-2026-119821)
- [CVE-2026-119822](https://nvd.nist.gov/vuln/detail/CVE-2026-119822)
- [CVE-2026-119823](https://nvd.nist.gov/vuln/detail/CVE-2026-119823)
- [CVE-2026-119824](https://nvd.nist.gov/vuln/detail/CVE-2026-119824)
- [CVE-2026-119825](https://nvd.nist.gov/vuln/detail/CVE-2026-119825)
- [CVE-2026-119826](https://nvd.nist.gov/vuln/detail/CVE-2026-119826)
- [CVE-2026-119827](https://nvd.nist.gov/vuln/detail/CVE-2026-119827)
- [CVE-2026-119829](https://nvd.nist.gov/vuln/detail/CVE-2026-119829)
- [CVE-2026-119830](https://nvd.nist.gov/vuln/detail/CVE-2026-119830)
- [CVE-2026-119831](https://nvd.nist.gov/vuln/detail/CVE-2026-119831)
- [CVE-2026-119832](https://nvd.nist.gov/vuln/detail/CVE-2026-119832)
- [CVE-2026-119833](https://nvd.nist.gov/vuln/detail/CVE-2026-119833)
- [CVE-2026-119834](https://nvd.nist.gov/vuln/detail/CVE-2026-119834)
- [CVE-2026-119835](https://nvd.nist.gov/vuln/detail/CVE-2026-119835)
- [CVE-2026-119836](https://nvd.nist.gov/vuln/detail/CVE-2026-119836)
- [CVE-2026-119837](https://nvd.nist.gov/vuln/detail/CVE-2026-119837)
- [CVE-2026-119838](https://nvd.nist.gov/vuln/detail/CVE-2026-119838)
- [CVE-2026-119839](https://nvd.nist.gov/vuln/detail/CVE-2026-119839)
- [CVE-2026-119840](https://nvd.nist.gov/vuln/detail/CVE-2026-119840)
- [CVE-2026-119841](https://nvd.nist.gov/vuln/detail/CVE-2026-119841)
- [CVE-2026-119844](https://nvd.nist.gov/vuln/detail/CVE-2026-119844)
- [CVE-2026-119846](https://nvd.nist.gov/vuln/detail/CVE-2026-119846)
- [CVE-2026-119847](https://nvd.nist.gov/vuln/detail/CVE-2026-119847)
- [CVE-2026-119848](https://nvd.nist.gov/vuln/detail/CVE-2026-119848)
- [CVE-2026-119849](https://nvd.nist.gov/vuln/detail/CVE-2026-119849)
- [CVE-2026-119851](https://nvd.nist.gov/vuln/detail/CVE-2026-119851)
- [CVE-2026-119852](https://nvd.nist.gov/vuln/detail/CVE-2026-119852)
- [CVE-2026-119853](https://nvd.nist.gov/vuln/detail/CVE-2026-119853)
- [CVE-2026-119855](https://nvd.nist.gov/vuln/detail/CVE-2026-119855)
- [CVE-2026-119856](https://nvd.nist.gov/vuln/detail/CVE-2026-119856)
- [CVE-2026-119857](https://nvd.nist.gov/vuln/detail/CVE-2026-119857)
- [CVE-2026-119858](https://nvd.nist.gov/vuln/detail/CVE-2026-119858)
- [CVE-2026-119859](https://nvd.nist.gov/vuln/detail/CVE-2026-119859)
- [CVE-2026-119860](https://nvd.nist.gov/vuln/detail/CVE-2026-119860)
- [CVE-2026-119861](https://nvd.nist.gov/vuln/detail/CVE-2026-119861)
- [CVE-2026-119862](https://nvd.nist.gov/vuln/detail/CVE-2026-119862)
- [CVE-2026-119865](https://nvd.nist.gov/vuln/detail/CVE-2026-119865)
- [CVE-2026-119866](https://nvd.nist.gov/vuln/detail/CVE-2026-119866)
- [CVE-2026-119867](https://nvd.nist.gov/vuln/detail/CVE-2026-119867)
- [CVE-2026-119868](https://nvd.nist.gov/vuln/detail/CVE-2026-119868)
- [CVE-2026-119869](https://nvd.nist.gov/vuln/detail/CVE-2026-119869)
- [CVE-2026-119870](https://nvd.nist.gov/vuln/detail/CVE-2026-119870)
- [CVE-2026-119871](https://nvd.nist.gov/vuln/detail/CVE-2026-119871)
- [CVE-2026-119872](https://nvd.nist.gov/vuln/detail/CVE-2026-119872)
- [CVE-2026-119873](https://nvd.nist.gov/vuln/detail/CVE-2026-119873)
- [CVE-2026-119874](https://nvd.nist.gov/vuln/detail/CVE-2026-119874)
- [CVE-2026-119875](https://nvd.nist.gov/vuln/detail/CVE-2026-119875)
- [CVE-2026-119876](https://nvd.nist.gov/vuln/detail/CVE-2026-119876)
- [CVE-2026-119880](https://nvd.nist.gov/vuln/detail/CVE-2026-119880)
- [CVE-2026-119881](https://nvd.nist.gov/vuln/detail/CVE-2026-119881)
- [CVE-2026-119882](https://nvd.nist.gov/vuln/detail/CVE-2026-119882)
- [CVE-2026-119883](https://nvd.nist.gov/vuln/detail/CVE-2026-119883)
- [CVE-2026-119884](https://nvd.nist.gov/vuln/detail/CVE-2026-119884)
- [CVE-2026-119885](https://nvd.nist.gov/vuln/detail/CVE-2026-119885)
- [CVE-2026-119886](https://nvd.nist.gov/vuln/detail/CVE-2026-119886)
- [CVE-2026-119887](https://nvd.nist.gov/vuln/detail/CVE-2026-119887)
- [CVE-2026-119888](https://nvd.nist.gov/vuln/detail/CVE-2026-119888)
- [CVE-2026-119889](https://nvd.nist.gov/vuln/detail/CVE-2026-119889)
- [CVE-2026-119890](https://nvd.nist.gov/vuln/detail/CVE-2026-119890)
- [CVE-2026-119892](https://nvd.nist.gov/vuln/detail/CVE-2026-119892)
- [CVE-2026-119893](https://nvd.nist.gov/vuln/detail/CVE-2026-119893)
- [CVE-2026-119894](https://nvd.nist.gov/vuln/detail/CVE-2026-119894)
- [CVE-2026-119895](https://nvd.nist.gov/vuln/detail/CVE-2026-119895)
- [CVE-2026-119898](https://nvd.nist.gov/vuln/detail/CVE-2026-119898)
- [CVE-2026-119899](https://nvd.nist.gov/vuln/detail/CVE-2026-119899)
- [CVE-2026-119900](https://nvd.nist.gov/vuln/detail/CVE-2026-119900)
- [CVE-2026-119901](https://nvd.nist.gov/vuln/detail/CVE-2026-119901)
- [CVE-2026-119903](https://nvd.nist.gov/vuln/detail/CVE-2026-119903)
- [CVE-2026-119904](https://nvd.nist.gov/vuln/detail/CVE-2026-119904)
- [CVE-2026-119905](https://nvd.nist.gov/vuln/detail/CVE-2026-119905)
- [CVE-2026-119906](https://nvd.nist.gov/vuln/detail/CVE-2026-119906)
- [CVE-2026-119907](https://nvd.nist.gov/vuln/detail/CVE-2026-119907)
- [CVE-2026-119908](https://nvd.nist.gov/vuln/detail/CVE-2026-119908)
- [CVE-2026-119909](https://nvd.nist.gov/vuln/detail/CVE-2026-119909)
- [CVE-2026-119910](https://nvd.nist.gov/vuln/detail/CVE-2026-119910)
- [CVE-2026-119912](https://nvd.nist.gov/vuln/detail/CVE-2026-119912)
- [CVE-2026-119913](https://nvd.nist.gov/vuln/detail/CVE-2026-119913)
- [CVE-2026-119914](https://nvd.nist.gov/vuln/detail/CVE-2026-119914)
- [CVE-2026-119916](https://nvd.nist.gov/vuln/detail/CVE-2026-119916)
- [CVE-2026-119917](https://nvd.nist.gov/vuln/detail/CVE-2026-119917)
- [CVE-2026-119918](https://nvd.nist.gov/vuln/detail/CVE-2026-119918)
- [CVE-2026-119919](https://nvd.nist.gov/vuln/detail/CVE-2026-119919)
- [CVE-2026-119921](https://nvd.nist.gov/vuln/detail/CVE-2026-119921)
- [CVE-2026-119925](https://nvd.nist.gov/vuln/detail/CVE-2026-119925)
- [CVE-2026-119928](https://nvd.nist.gov/vuln/detail/CVE-2026-119928)
- [CVE-2026-119929](https://nvd.nist.gov/vuln/detail/CVE-2026-119929)
- [CVE-2026-119931](https://nvd.nist.gov/vuln/detail/CVE-2026-119931)
- [CVE-2026-119932](https://nvd.nist.gov/vuln/detail/CVE-2026-119932)
- [CVE-2026-119933](https://nvd.nist.gov/vuln/detail/CVE-2026-119933)
- [CVE-2026-119934](https://nvd.nist.gov/vuln/detail/CVE-2026-119934)
- [CVE-2026-119935](https://nvd.nist.gov/vuln/detail/CVE-2026-119935)
- [CVE-2026-119936](https://nvd.nist.gov/vuln/detail/CVE-2026-119936)
- [CVE-2026-119937](https://nvd.nist.gov/vuln/detail/CVE-2026-119937)
- [CVE-2026-119938](https://nvd.nist.gov/vuln/detail/CVE-2026-119938)
- [CVE-2026-119939](https://nvd.nist.gov/vuln/detail/CVE-2026-119939)
- [CVE-2026-119940](https://nvd.nist.gov/vuln/detail/CVE-2026-119940)
- [CVE-2026-119941](https://nvd.nist.gov/vuln/detail/CVE-2026-119941)
- [CVE-2026-119942](https://nvd.nist.gov/vuln/detail/CVE-2026-119942)
- [CVE-2026-119943](https://nvd.nist.gov/vuln/detail/CVE-2026-119943)
- [CVE-2026-119944](https://nvd.nist.gov/vuln/detail/CVE-2026-119944)
- [CVE-2026-119945](https://nvd.nist.gov/vuln/detail/CVE-2026-119945)
- [CVE-2026-119946](https://nvd.nist.gov/vuln/detail/CVE-2026-119946)
- [CVE-2026-119947](https://nvd.nist.gov/vuln/detail/CVE-2026-119947)
- [CVE-2026-119948](https://nvd.nist.gov/vuln/detail/CVE-2026-119948)
- [CVE-2026-119950](https://nvd.nist.gov/vuln/detail/CVE-2026-119950)
- [CVE-2026-119951](https://nvd.nist.gov/vuln/detail/CVE-2026-119951)
- [CVE-2026-119952](https://nvd.nist.gov/vuln/detail/CVE-2026-119952)
- [CVE-2026-119953](https://nvd.nist.gov/vuln/detail/CVE-2026-119953)
- [CVE-2026-119954](https://nvd.nist.gov/vuln/detail/CVE-2026-119954)
- [CVE-2026-119955](https://nvd.nist.gov/vuln/detail/CVE-2026-119955)
- [CVE-2026-119957](https://nvd.nist.gov/vuln/detail/CVE-2026-119957)
- [CVE-2026-119958](https://nvd.nist.gov/vuln/detail/CVE-2026-119958)
- [CVE-2026-119959](https://nvd.nist.gov/vuln/detail/CVE-2026-119959)
- [CVE-2026-119960](https://nvd.nist.gov/vuln/detail/CVE-2026-119960)
- [CVE-2026-119961](https://nvd.nist.gov/vuln/detail/CVE-2026-119961)
- [CVE-2026-119962](https://nvd.nist.gov/vuln/detail/CVE-2026-119962)
- [CVE-2026-119963](https://nvd.nist.gov/vuln/detail/CVE-2026-119963)
- [CVE-2026-119964](https://nvd.nist.gov/vuln/detail/CVE-2026-119964)
- [CVE-2026-119965](https://nvd.nist.gov/vuln/detail/CVE-2026-119965)
- [CVE-2026-119966](https://nvd.nist.gov/vuln/detail/CVE-2026-119966)
- [CVE-2026-119967](https://nvd.nist.gov/vuln/detail/CVE-2026-119967)
- [CVE-2026-119969](https://nvd.nist.gov/vuln/detail/CVE-2026-119969)
- [CVE-2026-119970](https://nvd.nist.gov/vuln/detail/CVE-2026-119970)
- [CVE-2026-119971](https://nvd.nist.gov/vuln/detail/CVE-2026-119971)
- [CVE-2026-119972](https://nvd.nist.gov/vuln/detail/CVE-2026-119972)
- [CVE-2026-119974](https://nvd.nist.gov/vuln/detail/CVE-2026-119974)
- [CVE-2026-119975](https://nvd.nist.gov/vuln/detail/CVE-2026-119975)
- [CVE-2026-119976](https://nvd.nist.gov/vuln/detail/CVE-2026-119976)
- [CVE-2026-119981](https://nvd.nist.gov/vuln/detail/CVE-2026-119981)
- [CVE-2026-119982](https://nvd.nist.gov/vuln/detail/CVE-2026-119982)
- [CVE-2026-119983](https://nvd.nist.gov/vuln/detail/CVE-2026-119983)
- [CVE-2026-119985](https://nvd.nist.gov/vuln/detail/CVE-2026-119985)
- [CVE-2026-119986](https://nvd.nist.gov/vuln/detail/CVE-2026-119986)
- [CVE-2026-119987](https://nvd.nist.gov/vuln/detail/CVE-2026-119987)
- [CVE-2026-119988](https://nvd.nist.gov/vuln/detail/CVE-2026-119988)
- [CVE-2026-119989](https://nvd.nist.gov/vuln/detail/CVE-2026-119989)
- [CVE-2026-119990](https://nvd.nist.gov/vuln/detail/CVE-2026-119990)
- [CVE-2026-119991](https://nvd.nist.gov/vuln/detail/CVE-2026-119991)
- [CVE-2026-119992](https://nvd.nist.gov/vuln/detail/CVE-2026-119992)
- [CVE-2026-119993](https://nvd.nist.gov/vuln/detail/CVE-2026-119993)
- [CVE-2026-119995](https://nvd.nist.gov/vuln/detail/CVE-2026-119995)
- [CVE-2026-119996](https://nvd.nist.gov/vuln/detail/CVE-2026-119996)
- [CVE-2026-119997](https://nvd.nist.gov/vuln/detail/CVE-2026-119997)
- [CVE-2026-119998](https://nvd.nist.gov/vuln/detail/CVE-2026-119998)
- [CVE-2026-119999](https://nvd.nist.gov/vuln/detail/CVE-2026-119999)
- [CVE-2026-120000](https://nvd.nist.gov/vuln/detail/CVE-2026-120000)
- [CVE-2026-120001](https://nvd.nist.gov/vuln/detail/CVE-2026-120001)
- [CVE-2026-120002](https://nvd.nist.gov/vuln/detail/CVE-2026-120002)
- [CVE-2026-120003](https://nvd.nist.gov/vuln/detail/CVE-2026-120003)
- [CVE-2026-120005](https://nvd.nist.gov/vuln/detail/CVE-2026-120005)
- [CVE-2026-120006](https://nvd.nist.gov/vuln/detail/CVE-2026-120006)
- [CVE-2026-120778](https://nvd.nist.gov/vuln/detail/CVE-2026-120778)
- [CVE-2026-120779](https://nvd.nist.gov/vuln/detail/CVE-2026-120779)
- [CVE-2026-120780](https://nvd.nist.gov/vuln/detail/CVE-2026-120780)
- [CVE-2026-120782](https://nvd.nist.gov/vuln/detail/CVE-2026-120782)
- [CVE-2026-120783](https://nvd.nist.gov/vuln/detail/CVE-2026-120783)
- [CVE-2026-120785](https://nvd.nist.gov/vuln/detail/CVE-2026-120785)
- [CVE-2026-120786](https://nvd.nist.gov/vuln/detail/CVE-2026-120786)
- [CVE-2026-120788](https://nvd.nist.gov/vuln/detail/CVE-2026-120788)
- [CVE-2026-120789](https://nvd.nist.gov/vuln/detail/CVE-2026-120789)
- [CVE-2026-120790](https://nvd.nist.gov/vuln/detail/CVE-2026-120790)
- [CVE-2026-120791](https://nvd.nist.gov/vuln/detail/CVE-2026-120791)
- [CVE-2026-120792](https://nvd.nist.gov/vuln/detail/CVE-2026-120792)
- [CVE-2026-120796](https://nvd.nist.gov/vuln/detail/CVE-2026-120796)
- [CVE-2026-121660](https://nvd.nist.gov/vuln/detail/CVE-2026-121660)
- [CVE-2026-121661](https://nvd.nist.gov/vuln/detail/CVE-2026-121661)
- [CVE-2026-121662](https://nvd.nist.gov/vuln/detail/CVE-2026-121662)
- [CVE-2026-121663](https://nvd.nist.gov/vuln/detail/CVE-2026-121663)
- [CVE-2026-121664](https://nvd.nist.gov/vuln/detail/CVE-2026-121664)
- [CVE-2026-121665](https://nvd.nist.gov/vuln/detail/CVE-2026-121665)
- [CVE-2026-121668](https://nvd.nist.gov/vuln/detail/CVE-2026-121668)
- [CVE-2026-121669](https://nvd.nist.gov/vuln/detail/CVE-2026-121669)
- [CVE-2026-121670](https://nvd.nist.gov/vuln/detail/CVE-2026-121670)
- [CVE-2026-121671](https://nvd.nist.gov/vuln/detail/CVE-2026-121671)
- [CVE-2026-121673](https://nvd.nist.gov/vuln/detail/CVE-2026-121673)
- [CVE-2026-121674](https://nvd.nist.gov/vuln/detail/CVE-2026-121674)
- [CVE-2026-121675](https://nvd.nist.gov/vuln/detail/CVE-2026-121675)
- [CVE-2026-121677](https://nvd.nist.gov/vuln/detail/CVE-2026-121677)
- [CVE-2026-121678](https://nvd.nist.gov/vuln/detail/CVE-2026-121678)
- [CVE-2026-121680](https://nvd.nist.gov/vuln/detail/CVE-2026-121680)
- [CVE-2026-121681](https://nvd.nist.gov/vuln/detail/CVE-2026-121681)
- [CVE-2026-122162](https://nvd.nist.gov/vuln/detail/CVE-2026-122162)
- [CVE-2026-122163](https://nvd.nist.gov/vuln/detail/CVE-2026-122163)
- [CVE-2026-122164](https://nvd.nist.gov/vuln/detail/CVE-2026-122164)
- [CVE-2026-122165](https://nvd.nist.gov/vuln/detail/CVE-2026-122165)
- [CVE-2026-122166](https://nvd.nist.gov/vuln/detail/CVE-2026-122166)
- [CVE-2026-122167](https://nvd.nist.gov/vuln/detail/CVE-2026-122167)
- [CVE-2026-122168](https://nvd.nist.gov/vuln/detail/CVE-2026-122168)
- [CVE-2026-122169](https://nvd.nist.gov/vuln/detail/CVE-2026-122169)
- [CVE-2026-122170](https://nvd.nist.gov/vuln/detail/CVE-2026-122170)
- [CVE-2026-122171](https://nvd.nist.gov/vuln/detail/CVE-2026-122171)
- [CVE-2026-122172](https://nvd.nist.gov/vuln/detail/CVE-2026-122172)
- [CVE-2026-122173](https://nvd.nist.gov/vuln/detail/CVE-2026-122173)
- [CVE-2026-122174](https://nvd.nist.gov/vuln/detail/CVE-2026-122174)
- [CVE-2026-122175](https://nvd.nist.gov/vuln/detail/CVE-2026-122175)
- [CVE-2026-122176](https://nvd.nist.gov/vuln/detail/CVE-2026-122176)
- [CVE-2026-122177](https://nvd.nist.gov/vuln/detail/CVE-2026-122177)
- [CVE-2026-122179](https://nvd.nist.gov/vuln/detail/CVE-2026-122179)
- [CVE-2026-122182](https://nvd.nist.gov/vuln/detail/CVE-2026-122182)
- [CVE-2026-122183](https://nvd.nist.gov/vuln/detail/CVE-2026-122183)
- [CVE-2026-122194](https://nvd.nist.gov/vuln/detail/CVE-2026-122194)
- [CVE-2026-122196](https://nvd.nist.gov/vuln/detail/CVE-2026-122196)
- [CVE-2026-122198](https://nvd.nist.gov/vuln/detail/CVE-2026-122198)
- [CVE-2026-122297](https://nvd.nist.gov/vuln/detail/CVE-2026-122297)
- [CVE-2026-122474](https://nvd.nist.gov/vuln/detail/CVE-2026-122474)
- [CVE-2026-122475](https://nvd.nist.gov/vuln/detail/CVE-2026-122475)
- [CVE-2026-122979](https://nvd.nist.gov/vuln/detail/CVE-2026-122979)
- [CVE-2026-122984](https://nvd.nist.gov/vuln/detail/CVE-2026-122984)
- [CVE-2026-122985](https://nvd.nist.gov/vuln/detail/CVE-2026-122985)
- [CVE-2026-122986](https://nvd.nist.gov/vuln/detail/CVE-2026-122986)
- [CVE-2026-122987](https://nvd.nist.gov/vuln/detail/CVE-2026-122987)
- [CVE-2026-122988](https://nvd.nist.gov/vuln/detail/CVE-2026-122988)
- [CVE-2026-123375](https://nvd.nist.gov/vuln/detail/CVE-2026-123375)
- [CVE-2026-123376](https://nvd.nist.gov/vuln/detail/CVE-2026-123376)
- [CVE-2026-123377](https://nvd.nist.gov/vuln/detail/CVE-2026-123377)
- [CVE-2026-123378](https://nvd.nist.gov/vuln/detail/CVE-2026-123378)
- [CVE-2026-123379](https://nvd.nist.gov/vuln/detail/CVE-2026-123379)
- [CVE-2026-123380](https://nvd.nist.gov/vuln/detail/CVE-2026-123380)
- [CVE-2026-123381](https://nvd.nist.gov/vuln/detail/CVE-2026-123381)
- [CVE-2026-123382](https://nvd.nist.gov/vuln/detail/CVE-2026-123382)
- [CVE-2026-123383](https://nvd.nist.gov/vuln/detail/CVE-2026-123383)
- [CVE-2026-123384](https://nvd.nist.gov/vuln/detail/CVE-2026-123384)
- [CVE-2026-123385](https://nvd.nist.gov/vuln/detail/CVE-2026-123385)
- [CVE-2026-123387](https://nvd.nist.gov/vuln/detail/CVE-2026-123387)
- [CVE-2026-123388](https://nvd.nist.gov/vuln/detail/CVE-2026-123388)
- [CVE-2026-123389](https://nvd.nist.gov/vuln/detail/CVE-2026-123389)
- [CVE-2026-123390](https://nvd.nist.gov/vuln/detail/CVE-2026-123390)
- [CVE-2026-123391](https://nvd.nist.gov/vuln/detail/CVE-2026-123391)
- [CVE-2026-123394](https://nvd.nist.gov/vuln/detail/CVE-2026-123394)
- [CVE-2026-123395](https://nvd.nist.gov/vuln/detail/CVE-2026-123395)
- [CVE-2026-124170](https://nvd.nist.gov/vuln/detail/CVE-2026-124170)
- [CVE-2026-124174](https://nvd.nist.gov/vuln/detail/CVE-2026-124174)
- [CVE-2026-124176](https://nvd.nist.gov/vuln/detail/CVE-2026-124176)
- [CVE-2026-124178](https://nvd.nist.gov/vuln/detail/CVE-2026-124178)
- [CVE-2026-124179](https://nvd.nist.gov/vuln/detail/CVE-2026-124179)
- [CVE-2026-124183](https://nvd.nist.gov/vuln/detail/CVE-2026-124183)
- [CVE-2026-124185](https://nvd.nist.gov/vuln/detail/CVE-2026-124185)
- [CVE-2026-124187](https://nvd.nist.gov/vuln/detail/CVE-2026-124187)
- [CVE-2026-124210](https://nvd.nist.gov/vuln/detail/CVE-2026-124210)
- [CVE-2026-124224](https://nvd.nist.gov/vuln/detail/CVE-2026-124224)
- [CVE-2026-124225](https://nvd.nist.gov/vuln/detail/CVE-2026-124225)
- [CVE-2026-124226](https://nvd.nist.gov/vuln/detail/CVE-2026-124226)
- [CVE-2026-124227](https://nvd.nist.gov/vuln/detail/CVE-2026-124227)
- [CVE-2026-124228](https://nvd.nist.gov/vuln/detail/CVE-2026-124228)
- [CVE-2026-124229](https://nvd.nist.gov/vuln/detail/CVE-2026-124229)
- [CVE-2026-124233](https://nvd.nist.gov/vuln/detail/CVE-2026-124233)
- [CVE-2026-125134](https://nvd.nist.gov/vuln/detail/CVE-2026-125134)
- [CVE-2026-125135](https://nvd.nist.gov/vuln/detail/CVE-2026-125135)
- [CVE-2026-125136](https://nvd.nist.gov/vuln/detail/CVE-2026-125136)
- [CVE-2026-125137](https://nvd.nist.gov/vuln/detail/CVE-2026-125137)
- [CVE-2026-62903](https://nvd.nist.gov/vuln/detail/CVE-2026-62903)
- [CVE-2026-66801](https://nvd.nist.gov/vuln/detail/CVE-2026-66801)
- [CVE-2026-66813](https://nvd.nist.gov/vuln/detail/CVE-2026-66813)
- [CVE-2026-67372](https://nvd.nist.gov/vuln/detail/CVE-2026-67372)
- [CVE-2026-67374](https://nvd.nist.gov/vuln/detail/CVE-2026-67374)
- [CVE-2026-67375](https://nvd.nist.gov/vuln/detail/CVE-2026-67375)
- [CVE-2026-67382](https://nvd.nist.gov/vuln/detail/CVE-2026-67382)
- [CVE-2026-67387](https://nvd.nist.gov/vuln/detail/CVE-2026-67387)
- [CVE-2026-67391](https://nvd.nist.gov/vuln/detail/CVE-2026-67391)
- [CVE-2026-67632](https://nvd.nist.gov/vuln/detail/CVE-2026-67632)
- [CVE-2026-67637](https://nvd.nist.gov/vuln/detail/CVE-2026-67637)
- [CVE-2026-67646](https://nvd.nist.gov/vuln/detail/CVE-2026-67646)
- [CVE-2026-68783](https://nvd.nist.gov/vuln/detail/CVE-2026-68783)
- [CVE-2026-69327](https://nvd.nist.gov/vuln/detail/CVE-2026-69327)
- [CVE-2026-69565](https://nvd.nist.gov/vuln/detail/CVE-2026-69565)
- [CVE-2026-69901](https://nvd.nist.gov/vuln/detail/CVE-2026-69901)
- [CVE-2026-70003](https://nvd.nist.gov/vuln/detail/CVE-2026-70003)
- [CVE-2026-70094](https://nvd.nist.gov/vuln/detail/CVE-2026-70094)
- [CVE-2026-70120](https://nvd.nist.gov/vuln/detail/CVE-2026-70120)
- [CVE-2026-70182](https://nvd.nist.gov/vuln/detail/CVE-2026-70182)
- [CVE-2026-70231](https://nvd.nist.gov/vuln/detail/CVE-2026-70231)
- [CVE-2026-70240](https://nvd.nist.gov/vuln/detail/CVE-2026-70240)
- [CVE-2026-72998](https://nvd.nist.gov/vuln/detail/CVE-2026-72998)
- [CVE-2026-80094](https://nvd.nist.gov/vuln/detail/CVE-2026-80094)
- [CVE-2026-80095](https://nvd.nist.gov/vuln/detail/CVE-2026-80095)
- [CVE-2026-81384](https://nvd.nist.gov/vuln/detail/CVE-2026-81384)
- [CVE-2026-83563](https://nvd.nist.gov/vuln/detail/CVE-2026-83563)
- [CVE-2026-83684](https://nvd.nist.gov/vuln/detail/CVE-2026-83684)
- [CVE-2026-83894](https://nvd.nist.gov/vuln/detail/CVE-2026-83894)
- [CVE-2026-84010](https://nvd.nist.gov/vuln/detail/CVE-2026-84010)
- [CVE-2026-85801](https://nvd.nist.gov/vuln/detail/CVE-2026-85801)
- [CVE-2026-85838](https://nvd.nist.gov/vuln/detail/CVE-2026-85838)
- [CVE-2026-85839](https://nvd.nist.gov/vuln/detail/CVE-2026-85839)
- [CVE-2026-85844](https://nvd.nist.gov/vuln/detail/CVE-2026-85844)
- [CVE-2026-85862](https://nvd.nist.gov/vuln/detail/CVE-2026-85862)
- [CVE-2026-85907](https://nvd.nist.gov/vuln/detail/CVE-2026-85907)
- [CVE-2026-85923](https://nvd.nist.gov/vuln/detail/CVE-2026-85923)
- [CVE-2026-85929](https://nvd.nist.gov/vuln/detail/CVE-2026-85929)
- [CVE-2026-85942](https://nvd.nist.gov/vuln/detail/CVE-2026-85942)
- [CVE-2026-88111](https://nvd.nist.gov/vuln/detail/CVE-2026-88111)
- [CVE-2026-88176](https://nvd.nist.gov/vuln/detail/CVE-2026-88176)
- [CVE-2026-88187](https://nvd.nist.gov/vuln/detail/CVE-2026-88187)
- [CVE-2026-88211](https://nvd.nist.gov/vuln/detail/CVE-2026-88211)
- [CVE-2026-88212](https://nvd.nist.gov/vuln/detail/CVE-2026-88212)
- [CVE-2026-88213](https://nvd.nist.gov/vuln/detail/CVE-2026-88213)
- [CVE-2026-88215](https://nvd.nist.gov/vuln/detail/CVE-2026-88215)
- [CVE-2026-88216](https://nvd.nist.gov/vuln/detail/CVE-2026-88216)
- [CVE-2026-88217](https://nvd.nist.gov/vuln/detail/CVE-2026-88217)
- [CVE-2026-88218](https://nvd.nist.gov/vuln/detail/CVE-2026-88218)
- [CVE-2026-88220](https://nvd.nist.gov/vuln/detail/CVE-2026-88220)
- [CVE-2026-88221](https://nvd.nist.gov/vuln/detail/CVE-2026-88221)
- [CVE-2026-88222](https://nvd.nist.gov/vuln/detail/CVE-2026-88222)
- [CVE-2026-88224](https://nvd.nist.gov/vuln/detail/CVE-2026-88224)
- [CVE-2026-88227](https://nvd.nist.gov/vuln/detail/CVE-2026-88227)
- [CVE-2026-88228](https://nvd.nist.gov/vuln/detail/CVE-2026-88228)
- [CVE-2026-88229](https://nvd.nist.gov/vuln/detail/CVE-2026-88229)
- [CVE-2026-88230](https://nvd.nist.gov/vuln/detail/CVE-2026-88230)
- [CVE-2026-88231](https://nvd.nist.gov/vuln/detail/CVE-2026-88231)
- [CVE-2026-88232](https://nvd.nist.gov/vuln/detail/CVE-2026-88232)
- [CVE-2026-88233](https://nvd.nist.gov/vuln/detail/CVE-2026-88233)
- [CVE-2026-88234](https://nvd.nist.gov/vuln/detail/CVE-2026-88234)
- [CVE-2026-88235](https://nvd.nist.gov/vuln/detail/CVE-2026-88235)
- [CVE-2026-88236](https://nvd.nist.gov/vuln/detail/CVE-2026-88236)
- [CVE-2026-88237](https://nvd.nist.gov/vuln/detail/CVE-2026-88237)
- [CVE-2026-88238](https://nvd.nist.gov/vuln/detail/CVE-2026-88238)
- [CVE-2026-88239](https://nvd.nist.gov/vuln/detail/CVE-2026-88239)
- [CVE-2026-88240](https://nvd.nist.gov/vuln/detail/CVE-2026-88240)
- [CVE-2026-88241](https://nvd.nist.gov/vuln/detail/CVE-2026-88241)
- [CVE-2026-88242](https://nvd.nist.gov/vuln/detail/CVE-2026-88242)
- [CVE-2026-88243](https://nvd.nist.gov/vuln/detail/CVE-2026-88243)
- [CVE-2026-88244](https://nvd.nist.gov/vuln/detail/CVE-2026-88244)
- [CVE-2026-88245](https://nvd.nist.gov/vuln/detail/CVE-2026-88245)
- [CVE-2026-88247](https://nvd.nist.gov/vuln/detail/CVE-2026-88247)
- [CVE-2026-88249](https://nvd.nist.gov/vuln/detail/CVE-2026-88249)
- [CVE-2026-94507](https://nvd.nist.gov/vuln/detail/CVE-2026-94507)
- [CVE-2026-94511](https://nvd.nist.gov/vuln/detail/CVE-2026-94511)
- [CVE-2026-94513](https://nvd.nist.gov/vuln/detail/CVE-2026-94513)
- [CVE-2026-94514](https://nvd.nist.gov/vuln/detail/CVE-2026-94514)
- [CVE-2026-94515](https://nvd.nist.gov/vuln/detail/CVE-2026-94515)
- [CVE-2026-94517](https://nvd.nist.gov/vuln/detail/CVE-2026-94517)
- [CVE-2026-94519](https://nvd.nist.gov/vuln/detail/CVE-2026-94519)
- [CVE-2026-94522](https://nvd.nist.gov/vuln/detail/CVE-2026-94522)
- [CVE-2026-94525](https://nvd.nist.gov/vuln/detail/CVE-2026-94525)
- [CVE-2026-94527](https://nvd.nist.gov/vuln/detail/CVE-2026-94527)
- [CVE-2026-94529](https://nvd.nist.gov/vuln/detail/CVE-2026-94529)
- [CVE-2026-94531](https://nvd.nist.gov/vuln/detail/CVE-2026-94531)
- [CVE-2026-95871](https://nvd.nist.gov/vuln/detail/CVE-2026-95871)
- [CVE-2026-95872](https://nvd.nist.gov/vuln/detail/CVE-2026-95872)
- [CVE-2026-95874](https://nvd.nist.gov/vuln/detail/CVE-2026-95874)
- [CVE-2026-95876](https://nvd.nist.gov/vuln/detail/CVE-2026-95876)
- [CVE-2026-95877](https://nvd.nist.gov/vuln/detail/CVE-2026-95877)
- [CVE-2026-95879](https://nvd.nist.gov/vuln/detail/CVE-2026-95879)
- [CVE-2026-95881](https://nvd.nist.gov/vuln/detail/CVE-2026-95881)
- [CVE-2026-95882](https://nvd.nist.gov/vuln/detail/CVE-2026-95882)
- [CVE-2026-95884](https://nvd.nist.gov/vuln/detail/CVE-2026-95884)
- [CVE-2026-95885](https://nvd.nist.gov/vuln/detail/CVE-2026-95885)
- [CVE-2026-95888](https://nvd.nist.gov/vuln/detail/CVE-2026-95888)
- [CVE-2026-95889](https://nvd.nist.gov/vuln/detail/CVE-2026-95889)
- [CVE-2026-95891](https://nvd.nist.gov/vuln/detail/CVE-2026-95891)
- [CVE-2026-95893](https://nvd.nist.gov/vuln/detail/CVE-2026-95893)
- [CVE-2026-95894](https://nvd.nist.gov/vuln/detail/CVE-2026-95894)
- [CVE-2026-95895](https://nvd.nist.gov/vuln/detail/CVE-2026-95895)
- [CVE-2026-95896](https://nvd.nist.gov/vuln/detail/CVE-2026-95896)
- [CVE-2026-95898](https://nvd.nist.gov/vuln/detail/CVE-2026-95898)
- [CVE-2026-95901](https://nvd.nist.gov/vuln/detail/CVE-2026-95901)
- [CVE-2026-95902](https://nvd.nist.gov/vuln/detail/CVE-2026-95902)
- [CVE-2026-95905](https://nvd.nist.gov/vuln/detail/CVE-2026-95905)
- [CVE-2026-95906](https://nvd.nist.gov/vuln/detail/CVE-2026-95906)
- [CVE-2026-95908](https://nvd.nist.gov/vuln/detail/CVE-2026-95908)
- [CVE-2026-95909](https://nvd.nist.gov/vuln/detail/CVE-2026-95909)
- [CVE-2026-95910](https://nvd.nist.gov/vuln/detail/CVE-2026-95910)
- [CVE-2026-95913](https://nvd.nist.gov/vuln/detail/CVE-2026-95913)
- [CVE-2026-95920](https://nvd.nist.gov/vuln/detail/CVE-2026-95920)
- [CVE-2026-95922](https://nvd.nist.gov/vuln/detail/CVE-2026-95922)
- [CVE-2026-95923](https://nvd.nist.gov/vuln/detail/CVE-2026-95923)
- [CVE-2026-95932](https://nvd.nist.gov/vuln/detail/CVE-2026-95932)
- [CVE-2026-95933](https://nvd.nist.gov/vuln/detail/CVE-2026-95933)
- [CVE-2026-95934](https://nvd.nist.gov/vuln/detail/CVE-2026-95934)
- [CVE-2026-95935](https://nvd.nist.gov/vuln/detail/CVE-2026-95935)
- [CVE-2026-95938](https://nvd.nist.gov/vuln/detail/CVE-2026-95938)
- [CVE-2026-95942](https://nvd.nist.gov/vuln/detail/CVE-2026-95942)
- [CVE-2026-95944](https://nvd.nist.gov/vuln/detail/CVE-2026-95944)
- [CVE-2026-95946](https://nvd.nist.gov/vuln/detail/CVE-2026-95946)
- [CVE-2026-95947](https://nvd.nist.gov/vuln/detail/CVE-2026-95947)
- [CVE-2026-95948](https://nvd.nist.gov/vuln/detail/CVE-2026-95948)
- [CVE-2026-95950](https://nvd.nist.gov/vuln/detail/CVE-2026-95950)
- [CVE-2026-95951](https://nvd.nist.gov/vuln/detail/CVE-2026-95951)
- [CVE-2026-95953](https://nvd.nist.gov/vuln/detail/CVE-2026-95953)
- [CVE-2026-95956](https://nvd.nist.gov/vuln/detail/CVE-2026-95956)
- [CVE-2026-95960](https://nvd.nist.gov/vuln/detail/CVE-2026-95960)
- [CVE-2026-95961](https://nvd.nist.gov/vuln/detail/CVE-2026-95961)
- [CVE-2026-95962](https://nvd.nist.gov/vuln/detail/CVE-2026-95962)
- [CVE-2026-95963](https://nvd.nist.gov/vuln/detail/CVE-2026-95963)
- [CVE-2026-95964](https://nvd.nist.gov/vuln/detail/CVE-2026-95964)
- [CVE-2026-95965](https://nvd.nist.gov/vuln/detail/CVE-2026-95965)
- [CVE-2026-95966](https://nvd.nist.gov/vuln/detail/CVE-2026-95966)
- [CVE-2026-95968](https://nvd.nist.gov/vuln/detail/CVE-2026-95968)
- [CVE-2026-95971](https://nvd.nist.gov/vuln/detail/CVE-2026-95971)
- [CVE-2026-95973](https://nvd.nist.gov/vuln/detail/CVE-2026-95973)
- [CVE-2026-95974](https://nvd.nist.gov/vuln/detail/CVE-2026-95974)
- [CVE-2026-95975](https://nvd.nist.gov/vuln/detail/CVE-2026-95975)
- [CVE-2026-95976](https://nvd.nist.gov/vuln/detail/CVE-2026-95976)
- [CVE-2026-95977](https://nvd.nist.gov/vuln/detail/CVE-2026-95977)
- [CVE-2026-95979](https://nvd.nist.gov/vuln/detail/CVE-2026-95979)
- [CVE-2026-95983](https://nvd.nist.gov/vuln/detail/CVE-2026-95983)
- [CVE-2026-95987](https://nvd.nist.gov/vuln/detail/CVE-2026-95987)
- [CVE-2026-95988](https://nvd.nist.gov/vuln/detail/CVE-2026-95988)
- [CVE-2026-95989](https://nvd.nist.gov/vuln/detail/CVE-2026-95989)
- [CVE-2026-95991](https://nvd.nist.gov/vuln/detail/CVE-2026-95991)
- [CVE-2026-95996](https://nvd.nist.gov/vuln/detail/CVE-2026-95996)
- [CVE-2026-95997](https://nvd.nist.gov/vuln/detail/CVE-2026-95997)
- [CVE-2026-95998](https://nvd.nist.gov/vuln/detail/CVE-2026-95998)
- [CVE-2026-95999](https://nvd.nist.gov/vuln/detail/CVE-2026-95999)
- [CVE-2026-96001](https://nvd.nist.gov/vuln/detail/CVE-2026-96001)
- [CVE-2026-96002](https://nvd.nist.gov/vuln/detail/CVE-2026-96002)
- [CVE-2026-96004](https://nvd.nist.gov/vuln/detail/CVE-2026-96004)
- [CVE-2026-96005](https://nvd.nist.gov/vuln/detail/CVE-2026-96005)
- [CVE-2026-96007](https://nvd.nist.gov/vuln/detail/CVE-2026-96007)
- [CVE-2026-96008](https://nvd.nist.gov/vuln/detail/CVE-2026-96008)
- [CVE-2026-96010](https://nvd.nist.gov/vuln/detail/CVE-2026-96010)
- [CVE-2026-96016](https://nvd.nist.gov/vuln/detail/CVE-2026-96016)
- [CVE-2026-96017](https://nvd.nist.gov/vuln/detail/CVE-2026-96017)
- [CVE-2026-96018](https://nvd.nist.gov/vuln/detail/CVE-2026-96018)
- [CVE-2026-96019](https://nvd.nist.gov/vuln/detail/CVE-2026-96019)
- [CVE-2026-96020](https://nvd.nist.gov/vuln/detail/CVE-2026-96020)
- [CVE-2026-96022](https://nvd.nist.gov/vuln/detail/CVE-2026-96022)
- [CVE-2026-96023](https://nvd.nist.gov/vuln/detail/CVE-2026-96023)
- [CVE-2026-96026](https://nvd.nist.gov/vuln/detail/CVE-2026-96026)
- [CVE-2026-96027](https://nvd.nist.gov/vuln/detail/CVE-2026-96027)
- [CVE-2026-96028](https://nvd.nist.gov/vuln/detail/CVE-2026-96028)
- [CVE-2026-96029](https://nvd.nist.gov/vuln/detail/CVE-2026-96029)
- [CVE-2026-96031](https://nvd.nist.gov/vuln/detail/CVE-2026-96031)
- [CVE-2026-96035](https://nvd.nist.gov/vuln/detail/CVE-2026-96035)
- [CVE-2026-96036](https://nvd.nist.gov/vuln/detail/CVE-2026-96036)
- [CVE-2026-96037](https://nvd.nist.gov/vuln/detail/CVE-2026-96037)
- [CVE-2026-96038](https://nvd.nist.gov/vuln/detail/CVE-2026-96038)
- [CVE-2026-96041](https://nvd.nist.gov/vuln/detail/CVE-2026-96041)
- [CVE-2026-96042](https://nvd.nist.gov/vuln/detail/CVE-2026-96042)
- [CVE-2026-96043](https://nvd.nist.gov/vuln/detail/CVE-2026-96043)
- [CVE-2026-96046](https://nvd.nist.gov/vuln/detail/CVE-2026-96046)
- [CVE-2026-96047](https://nvd.nist.gov/vuln/detail/CVE-2026-96047)
- [CVE-2026-96048](https://nvd.nist.gov/vuln/detail/CVE-2026-96048)
- [CVE-2026-96051](https://nvd.nist.gov/vuln/detail/CVE-2026-96051)
- [CVE-2026-96052](https://nvd.nist.gov/vuln/detail/CVE-2026-96052)
- [CVE-2026-96053](https://nvd.nist.gov/vuln/detail/CVE-2026-96053)
- [CVE-2026-96054](https://nvd.nist.gov/vuln/detail/CVE-2026-96054)
- [CVE-2026-96055](https://nvd.nist.gov/vuln/detail/CVE-2026-96055)
- [CVE-2026-96056](https://nvd.nist.gov/vuln/detail/CVE-2026-96056)
- [CVE-2026-96057](https://nvd.nist.gov/vuln/detail/CVE-2026-96057)
- [CVE-2026-96058](https://nvd.nist.gov/vuln/detail/CVE-2026-96058)
- [CVE-2026-96059](https://nvd.nist.gov/vuln/detail/CVE-2026-96059)
- [CVE-2026-96060](https://nvd.nist.gov/vuln/detail/CVE-2026-96060)
- [CVE-2026-96061](https://nvd.nist.gov/vuln/detail/CVE-2026-96061)
- [CVE-2026-96062](https://nvd.nist.gov/vuln/detail/CVE-2026-96062)
- [CVE-2026-96064](https://nvd.nist.gov/vuln/detail/CVE-2026-96064)
- [CVE-2026-96066](https://nvd.nist.gov/vuln/detail/CVE-2026-96066)
- [CVE-2026-96067](https://nvd.nist.gov/vuln/detail/CVE-2026-96067)
- [CVE-2026-96072](https://nvd.nist.gov/vuln/detail/CVE-2026-96072)
- [CVE-2026-96073](https://nvd.nist.gov/vuln/detail/CVE-2026-96073)
- [CVE-2026-96074](https://nvd.nist.gov/vuln/detail/CVE-2026-96074)
- [CVE-2026-96075](https://nvd.nist.gov/vuln/detail/CVE-2026-96075)
- [CVE-2026-96076](https://nvd.nist.gov/vuln/detail/CVE-2026-96076)
- [CVE-2026-96077](https://nvd.nist.gov/vuln/detail/CVE-2026-96077)
- [CVE-2026-96078](https://nvd.nist.gov/vuln/detail/CVE-2026-96078)
- [CVE-2026-96081](https://nvd.nist.gov/vuln/detail/CVE-2026-96081)
- [CVE-2026-96082](https://nvd.nist.gov/vuln/detail/CVE-2026-96082)
- [CVE-2026-96084](https://nvd.nist.gov/vuln/detail/CVE-2026-96084)
- [CVE-2026-96085](https://nvd.nist.gov/vuln/detail/CVE-2026-96085)
- [CVE-2026-96086](https://nvd.nist.gov/vuln/detail/CVE-2026-96086)
- [CVE-2026-96088](https://nvd.nist.gov/vuln/detail/CVE-2026-96088)
- [CVE-2026-96092](https://nvd.nist.gov/vuln/detail/CVE-2026-96092)
- [CVE-2026-96093](https://nvd.nist.gov/vuln/detail/CVE-2026-96093)
- [CVE-2026-96097](https://nvd.nist.gov/vuln/detail/CVE-2026-96097)
- [CVE-2026-96101](https://nvd.nist.gov/vuln/detail/CVE-2026-96101)
- [CVE-2026-96102](https://nvd.nist.gov/vuln/detail/CVE-2026-96102)
- [CVE-2026-96103](https://nvd.nist.gov/vuln/detail/CVE-2026-96103)
- [CVE-2026-96107](https://nvd.nist.gov/vuln/detail/CVE-2026-96107)
- [CVE-2026-96110](https://nvd.nist.gov/vuln/detail/CVE-2026-96110)
- [CVE-2026-96112](https://nvd.nist.gov/vuln/detail/CVE-2026-96112)
- [CVE-2026-96115](https://nvd.nist.gov/vuln/detail/CVE-2026-96115)
- [CVE-2026-96117](https://nvd.nist.gov/vuln/detail/CVE-2026-96117)
- [CVE-2026-96122](https://nvd.nist.gov/vuln/detail/CVE-2026-96122)
- [CVE-2026-96124](https://nvd.nist.gov/vuln/detail/CVE-2026-96124)
- [CVE-2026-96126](https://nvd.nist.gov/vuln/detail/CVE-2026-96126)
- [CVE-2026-96127](https://nvd.nist.gov/vuln/detail/CVE-2026-96127)
- [CVE-2026-96129](https://nvd.nist.gov/vuln/detail/CVE-2026-96129)
- [CVE-2026-96133](https://nvd.nist.gov/vuln/detail/CVE-2026-96133)
- [CVE-2026-96134](https://nvd.nist.gov/vuln/detail/CVE-2026-96134)
- [CVE-2026-96137](https://nvd.nist.gov/vuln/detail/CVE-2026-96137)
- [CVE-2026-96139](https://nvd.nist.gov/vuln/detail/CVE-2026-96139)
- [CVE-2026-96144](https://nvd.nist.gov/vuln/detail/CVE-2026-96144)
- [CVE-2026-96150](https://nvd.nist.gov/vuln/detail/CVE-2026-96150)
- [CVE-2026-96152](https://nvd.nist.gov/vuln/detail/CVE-2026-96152)
- [CVE-2026-96153](https://nvd.nist.gov/vuln/detail/CVE-2026-96153)
- [CVE-2026-96155](https://nvd.nist.gov/vuln/detail/CVE-2026-96155)
- [CVE-2026-96156](https://nvd.nist.gov/vuln/detail/CVE-2026-96156)
- [CVE-2026-96157](https://nvd.nist.gov/vuln/detail/CVE-2026-96157)
- [CVE-2026-96158](https://nvd.nist.gov/vuln/detail/CVE-2026-96158)
- [CVE-2026-96160](https://nvd.nist.gov/vuln/detail/CVE-2026-96160)
- [CVE-2026-96162](https://nvd.nist.gov/vuln/detail/CVE-2026-96162)
- [CVE-2026-96164](https://nvd.nist.gov/vuln/detail/CVE-2026-96164)
- [CVE-2026-96168](https://nvd.nist.gov/vuln/detail/CVE-2026-96168)
- [CVE-2026-96171](https://nvd.nist.gov/vuln/detail/CVE-2026-96171)
- [CVE-2026-96172](https://nvd.nist.gov/vuln/detail/CVE-2026-96172)
- [CVE-2026-96174](https://nvd.nist.gov/vuln/detail/CVE-2026-96174)
- [CVE-2026-96175](https://nvd.nist.gov/vuln/detail/CVE-2026-96175)
- [CVE-2026-96176](https://nvd.nist.gov/vuln/detail/CVE-2026-96176)
- [CVE-2026-96177](https://nvd.nist.gov/vuln/detail/CVE-2026-96177)
- [CVE-2026-96179](https://nvd.nist.gov/vuln/detail/CVE-2026-96179)
- [CVE-2026-96184](https://nvd.nist.gov/vuln/detail/CVE-2026-96184)
- [CVE-2026-96845](https://nvd.nist.gov/vuln/detail/CVE-2026-96845)
- [CVE-2026-96965](https://nvd.nist.gov/vuln/detail/CVE-2026-96965)
- [CVE-2026-96969](https://nvd.nist.gov/vuln/detail/CVE-2026-96969)
- [CVE-2026-96970](https://nvd.nist.gov/vuln/detail/CVE-2026-96970)
- [CVE-2026-96971](https://nvd.nist.gov/vuln/detail/CVE-2026-96971)
- [CVE-2026-96972](https://nvd.nist.gov/vuln/detail/CVE-2026-96972)
- [CVE-2026-96973](https://nvd.nist.gov/vuln/detail/CVE-2026-96973)
- [CVE-2026-96974](https://nvd.nist.gov/vuln/detail/CVE-2026-96974)
- [CVE-2026-96975](https://nvd.nist.gov/vuln/detail/CVE-2026-96975)
- [CVE-2026-96976](https://nvd.nist.gov/vuln/detail/CVE-2026-96976)
- [CVE-2026-96978](https://nvd.nist.gov/vuln/detail/CVE-2026-96978)
- [CVE-2026-96979](https://nvd.nist.gov/vuln/detail/CVE-2026-96979)
- [CVE-2026-96980](https://nvd.nist.gov/vuln/detail/CVE-2026-96980)
- [CVE-2026-96981](https://nvd.nist.gov/vuln/detail/CVE-2026-96981)
- [CVE-2026-96982](https://nvd.nist.gov/vuln/detail/CVE-2026-96982)
- [CVE-2026-96983](https://nvd.nist.gov/vuln/detail/CVE-2026-96983)
- [CVE-2026-96984](https://nvd.nist.gov/vuln/detail/CVE-2026-96984)
- [CVE-2026-96985](https://nvd.nist.gov/vuln/detail/CVE-2026-96985)
- [CVE-2026-96986](https://nvd.nist.gov/vuln/detail/CVE-2026-96986)
- [CVE-2026-96987](https://nvd.nist.gov/vuln/detail/CVE-2026-96987)
- [CVE-2026-96988](https://nvd.nist.gov/vuln/detail/CVE-2026-96988)
- [CVE-2026-96989](https://nvd.nist.gov/vuln/detail/CVE-2026-96989)
- [CVE-2026-96992](https://nvd.nist.gov/vuln/detail/CVE-2026-96992)
- [CVE-2026-96993](https://nvd.nist.gov/vuln/detail/CVE-2026-96993)
- [CVE-2026-96994](https://nvd.nist.gov/vuln/detail/CVE-2026-96994)
- [CVE-2026-97000](https://nvd.nist.gov/vuln/detail/CVE-2026-97000)
- [CVE-2026-97002](https://nvd.nist.gov/vuln/detail/CVE-2026-97002)
- [CVE-2026-97006](https://nvd.nist.gov/vuln/detail/CVE-2026-97006)
- [CVE-2026-97013](https://nvd.nist.gov/vuln/detail/CVE-2026-97013)
- [CVE-2026-97015](https://nvd.nist.gov/vuln/detail/CVE-2026-97015)

## Recommendation

Review the [Microsoft Security Update Guide](https://msrc.microsoft.com/update-guide) and apply the updates relevant to your environment.
