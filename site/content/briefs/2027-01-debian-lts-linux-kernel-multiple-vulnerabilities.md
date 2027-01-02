---
brief_id: brief-2027-01-02-debian-lts-linux-kernel-multiple-vulnerabilities
event_id: brief-2027-01-02-debian-lts-linux-kernel-multiple-vulnerabilities
revision: 2
activity_at: "2027-01-02T06:30:54Z"
revision_history:
  - revision: 2
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:0882f474b2180f9201a762e6c75ac811dfda34cf7dd6fef25c726fe99fb4faca
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Debian: Multiple vulnerabilities in the Linux kernel of Debian LTS'
slug: 2027-01-debian-lts-linux-kernel-multiple-vulnerabilities
description: Multiple vulnerabilities have been discovered in the Linux kernel of Debian LTS affecting Debian 12 bookworm versions prior to 6.1.192-2, allowing an attacker to cause elevation of privileges, data confidentiality breaches, and denial of service conditions.
date: "2027-01-02T06:30:54Z"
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
  validation_status: Verified against CERT-FR advisory text and references.
cpes:
  - cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:2.6.12:-:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:2.6.12:rc2:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:2.6.12:rc3:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:2.6.12:rc4:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:2.6.12:rc5:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:2.6.39:-:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:4.19:-:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:4.1:-:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:4.1:rc2:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:4.1:rc3:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:4.1:rc4:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:4.1:rc5:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:4.1:rc6:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:4.1:rc7:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:4.1:rc8:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:5.10:-:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:6.5:-:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:6.5:rc3:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:6.5:rc4:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:6.5:rc5:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:6.5:rc6:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:6.5:rc7:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:6.9:rc1:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:6.9:rc2:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:7.0:rc1:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:7.0:rc2:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:7.0:rc3:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:7.0:rc4:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:7.0:rc5:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:7.0:rc6:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:7.0:rc7:*:*:*:*:*:*
tags:
  - debian
  - linux-kernel
  - vulnerability
  - elevation-of-privileges
  - denial-of-service
vendors:
  - Debian
  - Linux
products:
  - Linux kernel (Debian 12 bookworm versions prior to 6.1.192-2)
affected_os:
  - Debian GNU/Linux 12
cves:
  - id: CVE-2023-52452
    cvss: 7.8
    epss: 0.00242
    kev_status: "false"
  - id: CVE-2023-52490
    cvss: 5.5
    epss: 0.00279
    kev_status: "false"
  - id: CVE-2023-52586
    cvss: 7.8
    epss: 0.00232
    kev_status: "false"
  - id: CVE-2023-52590
    kev_status: "false"
  - id: CVE-2023-52591
    kev_status: "false"
  - id: CVE-2023-52653
    kev_status: "false"
  - id: CVE-2023-52671
    kev_status: "false"
  - id: CVE-2023-52751
    kev_status: "false"
  - id: CVE-2023-52770
    kev_status: "false"
  - id: CVE-2023-52771
    kev_status: "false"
  - id: CVE-2023-52888
    kev_status: "false"
  - id: CVE-2023-53149
    kev_status: "false"
  - id: CVE-2023-53261
    kev_status: "false"
  - id: CVE-2023-53394
    kev_status: "false"
  - id: CVE-2023-53447
    kev_status: "false"
  - id: CVE-2023-53523
    kev_status: "false"
  - id: CVE-2023-53781
    kev_status: "false"
  - id: CVE-2023-53823
    kev_status: "false"
  - id: CVE-2023-53846
    kev_status: "false"
  - id: CVE-2023-54013
    kev_status: "false"
  - id: CVE-2023-54107
    kev_status: "false"
  - id: CVE-2024-14040
    kev_status: "false"
  - id: CVE-2024-26661
    kev_status: "false"
  - id: CVE-2024-26662
    kev_status: "false"
  - id: CVE-2024-26669
    kev_status: "false"
  - id: CVE-2024-26670
    kev_status: "false"
  - id: CVE-2024-26677
    kev_status: "false"
  - id: CVE-2024-26690
    kev_status: "false"
  - id: CVE-2024-26740
    kev_status: "false"
  - id: CVE-2024-26799
    kev_status: "false"
  - id: CVE-2024-26841
    kev_status: "false"
  - id: CVE-2024-26866
    kev_status: "false"
  - id: CVE-2024-26869
    kev_status: "false"
  - id: CVE-2024-26876
    kev_status: "false"
  - id: CVE-2024-26886
    kev_status: "false"
  - id: CVE-2024-26889
    kev_status: "false"
  - id: CVE-2024-26947
    kev_status: "false"
  - id: CVE-2024-26948
    kev_status: "false"
  - id: CVE-2024-26953
    kev_status: "false"
  - id: CVE-2024-27010
    kev_status: "false"
  - id: CVE-2024-27011
    kev_status: "false"
  - id: CVE-2024-27022
    kev_status: "false"
  - id: CVE-2024-27041
    kev_status: "false"
  - id: CVE-2024-27057
    kev_status: "false"
  - id: CVE-2024-27062
    kev_status: "false"
  - id: CVE-2024-27408
    kev_status: "false"
  - id: CVE-2024-35784
    kev_status: "false"
  - id: CVE-2024-35799
    kev_status: "false"
  - id: CVE-2024-35860
    kev_status: "false"
  - id: CVE-2024-35904
    cvss: 5.5
    epss: 0.00229
    kev_status: "false"
  - id: CVE-2024-35924
    kev_status: "false"
  - id: CVE-2024-35942
    kev_status: "false"
  - id: CVE-2024-35945
    kev_status: "false"
  - id: CVE-2024-35946
    kev_status: "false"
  - id: CVE-2024-35951
    kev_status: "false"
  - id: CVE-2024-36881
    kev_status: "false"
  - id: CVE-2024-36911
    kev_status: "false"
  - id: CVE-2024-36968
    kev_status: "false"
  - id: CVE-2024-38557
    kev_status: "false"
  - id: CVE-2024-38570
    kev_status: "false"
  - id: CVE-2024-38594
    kev_status: "false"
  - id: CVE-2024-38608
    kev_status: "false"
  - id: CVE-2024-38622
    kev_status: "false"
  - id: CVE-2024-38625
    kev_status: "false"
  - id: CVE-2024-38630
    kev_status: "false"
  - id: CVE-2024-40975
    kev_status: "false"
  - id: CVE-2024-40998
    kev_status: "false"
  - id: CVE-2024-40999
    kev_status: "false"
  - id: CVE-2024-41008
    kev_status: "false"
  - id: CVE-2024-41023
    kev_status: "false"
  - id: CVE-2024-41031
    kev_status: "false"
  - id: CVE-2024-41045
    kev_status: "false"
  - id: CVE-2024-41082
    kev_status: "false"
  - id: CVE-2024-41935
    kev_status: "false"
  - id: CVE-2024-42107
    kev_status: "false"
  - id: CVE-2024-42123
    kev_status: "false"
  - id: CVE-2024-42128
    kev_status: "false"
  - id: CVE-2024-42139
    kev_status: "false"
  - id: CVE-2024-42239
    kev_status: "false"
  - id: CVE-2024-42241
    kev_status: "false"
  - id: CVE-2024-42243
    kev_status: "false"
  - id: CVE-2024-42279
    kev_status: "false"
  - id: CVE-2024-43824
    kev_status: "false"
  - id: CVE-2024-43850
    kev_status: "false"
  - id: CVE-2024-43872
    kev_status: "false"
  - id: CVE-2024-43899
    kev_status: "false"
  - id: CVE-2024-43913
    kev_status: "false"
  - id: CVE-2024-44941
    kev_status: "false"
  - id: CVE-2024-44942
    kev_status: "false"
  - id: CVE-2024-44951
    kev_status: "false"
  - id: CVE-2024-44963
    kev_status: "false"
  - id: CVE-2024-46681
    kev_status: "false"
  - id: CVE-2024-46728
    kev_status: "false"
  - id: CVE-2024-46730
    kev_status: "false"
  - id: CVE-2024-46765
    kev_status: "false"
  - id: CVE-2024-46775
    kev_status: "false"
  - id: CVE-2024-46787
    kev_status: "false"
  - id: CVE-2024-46808
    kev_status: "false"
  - id: CVE-2024-46811
    kev_status: "false"
  - id: CVE-2024-46813
    cvss: 7.8
    epss: 0.00295
    kev_status: "false"
  - id: CVE-2024-46834
    cvss: 7.8
    epss: 0.00293
    kev_status: "false"
  - id: CVE-2024-46860
    kev_status: "false"
  - id: CVE-2024-47141
    kev_status: "false"
  - id: CVE-2024-47658
    kev_status: "false"
  - id: CVE-2024-47661
    kev_status: "false"
  - id: CVE-2024-47664
    kev_status: "false"
  - id: CVE-2024-47752
    kev_status: "false"
  - id: CVE-2024-47794
    kev_status: "false"
  - id: CVE-2024-49569
    kev_status: "false"
  - id: CVE-2024-49901
    kev_status: "false"
  - id: CVE-2024-49906
    kev_status: "false"
  - id: CVE-2024-49914
    kev_status: "false"
  - id: CVE-2024-49918
    kev_status: "false"
  - id: CVE-2024-49919
    kev_status: "false"
  - id: CVE-2024-49920
    kev_status: "false"
  - id: CVE-2024-49921
    kev_status: "false"
  - id: CVE-2024-49922
    kev_status: "false"
  - id: CVE-2024-49923
    kev_status: "false"
  - id: CVE-2024-49926
    kev_status: "false"
  - id: CVE-2024-49940
    kev_status: "false"
  - id: CVE-2024-49945
    kev_status: "false"
  - id: CVE-2024-49970
    kev_status: "false"
  - id: CVE-2024-50009
    kev_status: "false"
  - id: CVE-2024-50135
    kev_status: "false"
  - id: CVE-2024-50226
    kev_status: "false"
  - id: CVE-2024-50285
    kev_status: "false"
  - id: CVE-2024-50289
    kev_status: "false"
  - id: CVE-2024-52559
    kev_status: "false"
  - id: CVE-2024-52560
    kev_status: "false"
  - id: CVE-2024-53051
    kev_status: "false"
  - id: CVE-2024-53056
    kev_status: "false"
  - id: CVE-2024-53068
    kev_status: "false"
  - id: CVE-2024-53090
    kev_status: "false"
  - id: CVE-2024-53091
    kev_status: "false"
  - id: CVE-2024-53094
    kev_status: "false"
  - id: CVE-2024-53095
    kev_status: "false"
  - id: CVE-2024-53114
    kev_status: "false"
  - id: CVE-2024-53134
    kev_status: "false"
  - id: CVE-2024-53147
    kev_status: "false"
  - id: CVE-2024-53168
    kev_status: "false"
  - id: CVE-2024-53178
    kev_status: "false"
  - id: CVE-2024-53179
    kev_status: "false"
  - id: CVE-2024-53187
    kev_status: "false"
  - id: CVE-2024-53195
    kev_status: "false"
  - id: CVE-2024-53216
    kev_status: "false"
  - id: CVE-2024-53224
    kev_status: "false"
  - id: CVE-2024-54683
    kev_status: "false"
  - id: CVE-2024-56538
    kev_status: "false"
  - id: CVE-2024-56565
    kev_status: "false"
  - id: CVE-2024-56566
    kev_status: "false"
  - id: CVE-2024-56583
    kev_status: "false"
  - id: CVE-2024-56588
    kev_status: "false"
  - id: CVE-2024-56592
    kev_status: "false"
  - id: CVE-2024-56611
    kev_status: "false"
  - id: CVE-2024-56641
    kev_status: "false"
  - id: CVE-2024-56692
    kev_status: "false"
  - id: CVE-2024-56712
    kev_status: "false"
  - id: CVE-2024-56729
    kev_status: "false"
  - id: CVE-2024-56742
    kev_status: "false"
  - id: CVE-2024-57804
    kev_status: "false"
  - id: CVE-2024-57888
    kev_status: "false"
  - id: CVE-2024-57974
    kev_status: "false"
  - id: CVE-2024-57976
    kev_status: "false"
  - id: CVE-2024-57982
    kev_status: "false"
  - id: CVE-2024-57999
    kev_status: "false"
  - id: CVE-2024-58006
    kev_status: "false"
  - id: CVE-2024-58012
    kev_status: "false"
  - id: CVE-2024-58096
    kev_status: "false"
  - id: CVE-2025-21635
    kev_status: "false"
  - id: CVE-2025-21656
    kev_status: "false"
  - id: CVE-2025-21658
    kev_status: "false"
  - id: CVE-2025-21673
    kev_status: "false"
  - id: CVE-2025-21696
    kev_status: "false"
  - id: CVE-2025-21714
    kev_status: "false"
  - id: CVE-2025-21723
    kev_status: "false"
  - id: CVE-2025-21729
    kev_status: "false"
  - id: CVE-2025-21732
    kev_status: "false"
  - id: CVE-2025-21768
    kev_status: "false"
  - id: CVE-2025-21801
    epss: 0.00252
    kev_status: "false"
  - id: CVE-2025-21831
    kev_status: "false"
  - id: CVE-2025-21870
    kev_status: "false"
  - id: CVE-2025-21872
    kev_status: "false"
  - id: CVE-2025-21885
    kev_status: "false"
  - id: CVE-2025-21888
    kev_status: "false"
  - id: CVE-2025-21892
    kev_status: "false"
  - id: CVE-2025-21894
    kev_status: "false"
  - id: CVE-2025-21927
    kev_status: "false"
  - id: CVE-2025-21955
    kev_status: "false"
  - id: CVE-2025-21961
    kev_status: "false"
  - id: CVE-2025-21967
    kev_status: "false"
  - id: CVE-2025-21969
    kev_status: "false"
  - id: CVE-2025-21972
    kev_status: "false"
  - id: CVE-2025-22037
    epss: 0.70825
    kev_status: "false"
  - id: CVE-2025-22048
    kev_status: "false"
  - id: CVE-2025-22053
    kev_status: "false"
  - id: CVE-2025-22057
    kev_status: "false"
  - id: CVE-2025-22070
    kev_status: "false"
  - id: CVE-2025-22109
    cvss: 7.8
    epss: 0.00257
    kev_status: "false"
  - id: CVE-2025-22115
    cvss: 7.8
    epss: 0.00181
    kev_status: "false"
  - id: CVE-2025-22127
    kev_status: "false"
  - id: CVE-2025-37747
    kev_status: "false"
  - id: CVE-2025-37750
    epss: 0.00551
    kev_status: "false"
  - id: CVE-2025-37806
    kev_status: "false"
  - id: CVE-2025-37807
    kev_status: "false"
  - id: CVE-2025-37842
    kev_status: "false"
  - id: CVE-2025-37853
    kev_status: "false"
  - id: CVE-2025-37856
    kev_status: "false"
  - id: CVE-2025-37860
    kev_status: "false"
  - id: CVE-2025-37861
    kev_status: "false"
  - id: CVE-2025-37952
    kev_status: "false"
  - id: CVE-2025-37956
    kev_status: "false"
  - id: CVE-2025-37957
    kev_status: "false"
  - id: CVE-2025-37977
    kev_status: "false"
  - id: CVE-2025-38006
    kev_status: "false"
  - id: CVE-2025-38029
    kev_status: "false"
  - id: CVE-2025-38041
    kev_status: "false"
  - id: CVE-2025-38042
    kev_status: "false"
  - id: CVE-2025-38045
    kev_status: "false"
  - id: CVE-2025-38059
    kev_status: "false"
  - id: CVE-2025-38064
    kev_status: "false"
  - id: CVE-2025-38069
    kev_status: "false"
  - id: CVE-2025-38081
    kev_status: "false"
  - id: CVE-2025-38096
    kev_status: "false"
  - id: CVE-2025-38127
    kev_status: "false"
  - id: CVE-2025-38132
    kev_status: "false"
  - id: CVE-2025-38182
    kev_status: "false"
  - id: CVE-2025-38195
    kev_status: "false"
  - id: CVE-2025-38204
    kev_status: "false"
  - id: CVE-2025-38234
    kev_status: "false"
  - id: CVE-2025-38244
    kev_status: "false"
  - id: CVE-2025-38246
    kev_status: "false"
  - id: CVE-2025-38248
    kev_status: "false"
  - id: CVE-2025-38272
    kev_status: "false"
  - id: CVE-2025-38283
    kev_status: "false"
  - id: CVE-2025-38429
    kev_status: "false"
  - id: CVE-2025-38507
    kev_status: "false"
  - id: CVE-2025-38524
    kev_status: "false"
  - id: CVE-2025-38531
    kev_status: "false"
  - id: CVE-2025-38544
    kev_status: "false"
  - id: CVE-2025-38582
    kev_status: "false"
  - id: CVE-2025-38590
    kev_status: "false"
  - id: CVE-2025-38595
    kev_status: "false"
  - id: CVE-2025-38597
    kev_status: "false"
  - id: CVE-2025-38615
    kev_status: "false"
  - id: CVE-2025-38636
    kev_status: "false"
  - id: CVE-2025-38692
    kev_status: "false"
  - id: CVE-2025-38705
    kev_status: "false"
  - id: CVE-2025-38709
    kev_status: "false"
  - id: CVE-2025-38722
    kev_status: "false"
  - id: CVE-2025-38734
    kev_status: "false"
  - id: CVE-2025-39677
    kev_status: "false"
  - id: CVE-2025-39705
    kev_status: "false"
  - id: CVE-2025-39720
    kev_status: "false"
  - id: CVE-2025-39744
    kev_status: "false"
  - id: CVE-2025-39754
    kev_status: "false"
  - id: CVE-2025-39767
    kev_status: "false"
  - id: CVE-2025-39797
    kev_status: "false"
  - id: CVE-2025-39810
    kev_status: "false"
  - id: CVE-2025-39829
    kev_status: "false"
  - id: CVE-2025-39850
    kev_status: "false"
  - id: CVE-2025-39851
    kev_status: "false"
  - id: CVE-2025-39859
    kev_status: "false"
  - id: CVE-2025-39886
    kev_status: "false"
  - id: CVE-2025-39910
    kev_status: "false"
  - id: CVE-2025-39932
    kev_status: "false"
  - id: CVE-2025-39933
    kev_status: "false"
  - id: CVE-2025-39952
    kev_status: "false"
  - id: CVE-2025-39989
    kev_status: "false"
  - id: CVE-2025-40003
    kev_status: "false"
  - id: CVE-2025-40057
    kev_status: "false"
  - id: CVE-2025-40065
    kev_status: "false"
  - id: CVE-2025-40071
    kev_status: "false"
  - id: CVE-2025-40075
    epss: 0.00574
    kev_status: "false"
  - id: CVE-2025-40077
    epss: 0.00217
    kev_status: "false"
  - id: CVE-2025-40136
    kev_status: "false"
  - id: CVE-2025-40137
    kev_status: "false"
  - id: CVE-2025-40158
    kev_status: "false"
  - id: CVE-2025-40160
    epss: 0.00201
    kev_status: "false"
  - id: CVE-2025-40170
    cvss: 7.8
    epss: 0.00198
    kev_status: "false"
  - id: CVE-2025-40180
    kev_status: "false"
  - id: CVE-2025-40268
    kev_status: "false"
  - id: CVE-2025-40289
    kev_status: "false"
  - id: CVE-2025-40311
    kev_status: "false"
  - id: CVE-2025-40325
    kev_status: "false"
  - id: CVE-2025-40328
    kev_status: "false"
  - id: CVE-2025-40337
    kev_status: "false"
  - id: CVE-2025-40338
    kev_status: "false"
  - id: CVE-2025-68183
    kev_status: "false"
  - id: CVE-2025-68188
    kev_status: "false"
  - id: CVE-2025-68209
    kev_status: "false"
  - id: CVE-2025-68219
    kev_status: "false"
  - id: CVE-2025-68236
    kev_status: "false"
  - id: CVE-2025-68320
    kev_status: "false"
  - id: CVE-2025-68324
    kev_status: "false"
  - id: CVE-2025-68342
    kev_status: "false"
  - id: CVE-2025-68378
    kev_status: "false"
  - id: CVE-2025-68379
    kev_status: "false"
  - id: CVE-2025-68745
    kev_status: "false"
  - id: CVE-2025-68755
    kev_status: "false"
  - id: CVE-2025-68809
    kev_status: "false"
  - id: CVE-2025-68822
    kev_status: "false"
  - id: CVE-2025-71068
    kev_status: "false"
  - id: CVE-2025-71073
    kev_status: "false"
  - id: CVE-2025-71074
    kev_status: "false"
  - id: CVE-2025-71138
    kev_status: "false"
  - id: CVE-2025-71152
    kev_status: "false"
  - id: CVE-2025-71184
    kev_status: "false"
  - id: CVE-2025-71193
    kev_status: "false"
  - id: CVE-2025-71198
    kev_status: "false"
  - id: CVE-2025-71227
    kev_status: "false"
  - id: CVE-2025-71273
    kev_status: "false"
  - id: CVE-2025-71285
    kev_status: "false"
  - id: CVE-2025-71289
    kev_status: "false"
  - id: CVE-2025-71313
    kev_status: "false"
  - id: CVE-2026-100076
    kev_status: "false"
  - id: CVE-2026-100077
    kev_status: "false"
  - id: CVE-2026-100080
    epss: 0.00273
    kev_status: "false"
  - id: CVE-2026-100081
    epss: 0.00173
    kev_status: "false"
  - id: CVE-2026-100082
    epss: 0.0025
    kev_status: "false"
  - id: CVE-2026-23004
    kev_status: "false"
  - id: CVE-2026-23050
    kev_status: "false"
  - id: CVE-2026-23118
    kev_status: "false"
  - id: CVE-2026-23137
    kev_status: "false"
  - id: CVE-2026-23138
    kev_status: "false"
  - id: CVE-2026-23171
    kev_status: "false"
  - id: CVE-2026-23207
    kev_status: "false"
  - id: CVE-2026-23208
    kev_status: "false"
  - id: CVE-2026-23213
    kev_status: "false"
  - id: CVE-2026-23214
    kev_status: "false"
  - id: CVE-2026-23226
    kev_status: "false"
  - id: CVE-2026-23247
    kev_status: "false"
  - id: CVE-2026-23327
    kev_status: "false"
  - id: CVE-2026-23330
    kev_status: "false"
  - id: CVE-2026-23361
    cvss: 7.8
    epss: 0.00183
    kev_status: "false"
  - id: CVE-2026-23371
    cvss: 5.5
    epss: 0.00182
    kev_status: "false"
  - id: CVE-2026-23374
    kev_status: "false"
  - id: CVE-2026-23383
    kev_status: "false"
  - id: CVE-2026-23385
    kev_status: "false"
  - id: CVE-2026-23419
    kev_status: "false"
  - id: CVE-2026-23465
    kev_status: "false"
  - id: CVE-2026-23472
    kev_status: "false"
  - id: CVE-2026-31410
    kev_status: "false"
  - id: CVE-2026-31432
    kev_status: "false"
  - id: CVE-2026-31462
    kev_status: "false"
  - id: CVE-2026-31486
    kev_status: "false"
  - id: CVE-2026-31502
    kev_status: "false"
  - id: CVE-2026-31505
    kev_status: "false"
  - id: CVE-2026-31531
    kev_status: "false"
  - id: CVE-2026-31557
    kev_status: "false"
  - id: CVE-2026-31560
    kev_status: "false"
  - id: CVE-2026-31592
    kev_status: "false"
  - id: CVE-2026-31606
    kev_status: "false"
  - id: CVE-2026-31655
    kev_status: "false"
  - id: CVE-2026-31663
    kev_status: "false"
  - id: CVE-2026-31675
    kev_status: "false"
  - id: CVE-2026-31677
    kev_status: "false"
  - id: CVE-2026-31706
    kev_status: "false"
  - id: CVE-2026-31707
    kev_status: "false"
  - id: CVE-2026-31722
    kev_status: "false"
  - id: CVE-2026-31723
    kev_status: "false"
  - id: CVE-2026-31724
    kev_status: "false"
  - id: CVE-2026-31725
    cvss: 5.5
    epss: 0.00177
    kev_status: "false"
  - id: CVE-2026-31767
    cvss: 5.5
    epss: 0.00183
    kev_status: "false"
  - id: CVE-2026-31771
    kev_status: "false"
  - id: CVE-2026-43009
    kev_status: "false"
  - id: CVE-2026-43010
    kev_status: "false"
  - id: CVE-2026-43016
    kev_status: "false"
  - id: CVE-2026-43022
    kev_status: "false"
  - id: CVE-2026-43036
    kev_status: "false"
  - id: CVE-2026-43042
    epss: 0.0015
    kev_status: "false"
  - id: CVE-2026-43048
    kev_status: "false"
  - id: CVE-2026-43049
    kev_status: "false"
  - id: CVE-2026-43083
    kev_status: "false"
  - id: CVE-2026-43091
    kev_status: "false"
  - id: CVE-2026-43101
    kev_status: "false"
  - id: CVE-2026-43107
    kev_status: "false"
  - id: CVE-2026-43118
    kev_status: "false"
  - id: CVE-2026-43119
    kev_status: "false"
  - id: CVE-2026-43125
    kev_status: "false"
  - id: CVE-2026-43126
    kev_status: "false"
  - id: CVE-2026-43129
    kev_status: "false"
  - id: CVE-2026-43153
    kev_status: "false"
  - id: CVE-2026-43167
    kev_status: "false"
  - id: CVE-2026-43170
    kev_status: "false"
  - id: CVE-2026-43185
    kev_status: "false"
  - id: CVE-2026-43204
    kev_status: "false"
  - id: CVE-2026-43213
    kev_status: "false"
  - id: CVE-2026-43215
    kev_status: "false"
  - id: CVE-2026-43234
    kev_status: "false"
  - id: CVE-2026-43239
    kev_status: "false"
  - id: CVE-2026-43244
    kev_status: "false"
  - id: CVE-2026-43248
    kev_status: "false"
  - id: CVE-2026-43249
    kev_status: "false"
  - id: CVE-2026-43250
    kev_status: "false"
  - id: CVE-2026-43253
    kev_status: "false"
  - id: CVE-2026-43258
    kev_status: "false"
  - id: CVE-2026-43271
    kev_status: "false"
  - id: CVE-2026-43299
    kev_status: "false"
  - id: CVE-2026-43308
    kev_status: "false"
  - id: CVE-2026-43310
    kev_status: "false"
  - id: CVE-2026-43338
    kev_status: "false"
  - id: CVE-2026-43344
    kev_status: "false"
  - id: CVE-2026-43352
    kev_status: "false"
  - id: CVE-2026-43353
    kev_status: "false"
  - id: CVE-2026-43413
    kev_status: "false"
  - id: CVE-2026-43414
    kev_status: "false"
  - id: CVE-2026-43419
    kev_status: "false"
  - id: CVE-2026-43443
    kev_status: "false"
  - id: CVE-2026-43456
    kev_status: "false"
  - id: CVE-2026-43490
    epss: 0.00462
    kev_status: "false"
  - id: CVE-2026-45855
    kev_status: "false"
  - id: CVE-2026-45859
    kev_status: "false"
  - id: CVE-2026-45877
    kev_status: "false"
  - id: CVE-2026-45893
    kev_status: "false"
  - id: CVE-2026-45894
    kev_status: "false"
  - id: CVE-2026-45899
    kev_status: "false"
  - id: CVE-2026-45917
    cvss: 5.5
    epss: 0.00162
    kev_status: "false"
  - id: CVE-2026-45934
    cvss: 5.5
    epss: 0.00162
    kev_status: "false"
  - id: CVE-2026-45940
    cvss: 5.5
    epss: 0.0019
    kev_status: "false"
  - id: CVE-2026-45942
    kev_status: "false"
  - id: CVE-2026-45943
    kev_status: "false"
  - id: CVE-2026-45944
    kev_status: "false"
  - id: CVE-2026-45949
    kev_status: "false"
  - id: CVE-2026-45957
    kev_status: "false"
  - id: CVE-2026-45961
    kev_status: "false"
  - id: CVE-2026-45985
    kev_status: "false"
  - id: CVE-2026-46012
    kev_status: "false"
  - id: CVE-2026-46032
    kev_status: "false"
  - id: CVE-2026-46059
    kev_status: "false"
  - id: CVE-2026-46071
    kev_status: "false"
  - id: CVE-2026-46148
    kev_status: "false"
  - id: CVE-2026-46157
    kev_status: "false"
  - id: CVE-2026-46175
    kev_status: "false"
  - id: CVE-2026-46181
    kev_status: "false"
  - id: CVE-2026-46200
    kev_status: "false"
  - id: CVE-2026-46204
    kev_status: "false"
  - id: CVE-2026-46225
    kev_status: "false"
  - id: CVE-2026-46226
    kev_status: "false"
  - id: CVE-2026-46229
    kev_status: "false"
  - id: CVE-2026-46241
    kev_status: "false"
  - id: CVE-2026-46254
    kev_status: "false"
  - id: CVE-2026-46302
    kev_status: "false"
  - id: CVE-2026-46312
    kev_status: "false"
  - id: CVE-2026-46324
    kev_status: "false"
  - id: CVE-2026-46330
    kev_status: "false"
  - id: CVE-2026-52936
    kev_status: "false"
  - id: CVE-2026-52937
    kev_status: "false"
  - id: CVE-2026-52956
    kev_status: "false"
  - id: CVE-2026-52961
    kev_status: "false"
  - id: CVE-2026-52990
    kev_status: "false"
  - id: CVE-2026-52991
    kev_status: "false"
  - id: CVE-2026-53000
    kev_status: "false"
  - id: CVE-2026-53009
    kev_status: "false"
  - id: CVE-2026-53015
    kev_status: "false"
  - id: CVE-2026-53017
    kev_status: "false"
  - id: CVE-2026-53018
    kev_status: "false"
  - id: CVE-2026-53024
    kev_status: "false"
  - id: CVE-2026-53025
    kev_status: "false"
  - id: CVE-2026-53027
    kev_status: "false"
  - id: CVE-2026-53053
    kev_status: "false"
  - id: CVE-2026-53070
    kev_status: "false"
  - id: CVE-2026-53076
    kev_status: "false"
  - id: CVE-2026-53083
    kev_status: "false"
  - id: CVE-2026-53102
    kev_status: "false"
  - id: CVE-2026-53108
    kev_status: "false"
  - id: CVE-2026-53122
    kev_status: "false"
  - id: CVE-2026-53129
    kev_status: "false"
  - id: CVE-2026-53220
    kev_status: "false"
  - id: CVE-2026-53224
    kev_status: "false"
  - id: CVE-2026-53229
    kev_status: "false"
  - id: CVE-2026-53230
    kev_status: "false"
  - id: CVE-2026-53232
    kev_status: "false"
  - id: CVE-2026-53237
    kev_status: "false"
  - id: CVE-2026-53258
    kev_status: "false"
references:
  - https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1595/
  - https://lists.debian.org/debian-lts-announce/2026/11/msg00032.html
  - https://lists.debian.org/debian-lts-announce/2026/11/msg00034.html
  - https://cveawg.mitre.org/api/cve/CVE-2023-52452
  - https://cveawg.mitre.org/api/cve/CVE-2023-52490
  - https://cveawg.mitre.org/api/cve/CVE-2023-52586
  - https://www.cve.org/CVERecord?id=CVE-2023-52590
  - https://www.cve.org/CVERecord?id=CVE-2023-52591
  - https://www.cve.org/CVERecord?id=CVE-2023-52653
  - https://www.cve.org/CVERecord?id=CVE-2023-52671
  - https://www.cve.org/CVERecord?id=CVE-2023-52751
  - https://www.cve.org/CVERecord?id=CVE-2023-52770
  - https://www.cve.org/CVERecord?id=CVE-2023-52771
  - https://www.cve.org/CVERecord?id=CVE-2023-52888
  - https://www.cve.org/CVERecord?id=CVE-2023-53149
  - https://www.cve.org/CVERecord?id=CVE-2023-53261
  - https://www.cve.org/CVERecord?id=CVE-2023-53394
  - https://www.cve.org/CVERecord?id=CVE-2023-53447
  - https://www.cve.org/CVERecord?id=CVE-2023-53523
  - https://www.cve.org/CVERecord?id=CVE-2023-53781
  - https://www.cve.org/CVERecord?id=CVE-2023-53823
  - https://www.cve.org/CVERecord?id=CVE-2023-53846
  - https://www.cve.org/CVERecord?id=CVE-2023-54013
  - https://www.cve.org/CVERecord?id=CVE-2023-54107
  - https://www.cve.org/CVERecord?id=CVE-2024-14040
  - https://www.cve.org/CVERecord?id=CVE-2024-26661
  - https://www.cve.org/CVERecord?id=CVE-2024-26662
  - https://www.cve.org/CVERecord?id=CVE-2024-26669
  - https://www.cve.org/CVERecord?id=CVE-2024-26670
  - https://www.cve.org/CVERecord?id=CVE-2024-26677
  - https://www.cve.org/CVERecord?id=CVE-2024-26690
  - https://www.cve.org/CVERecord?id=CVE-2024-26740
  - https://www.cve.org/CVERecord?id=CVE-2024-26799
  - https://www.cve.org/CVERecord?id=CVE-2024-26841
  - https://www.cve.org/CVERecord?id=CVE-2024-26866
  - https://www.cve.org/CVERecord?id=CVE-2024-26869
  - https://www.cve.org/CVERecord?id=CVE-2024-26876
  - https://www.cve.org/CVERecord?id=CVE-2024-26886
  - https://www.cve.org/CVERecord?id=CVE-2024-26889
  - https://www.cve.org/CVERecord?id=CVE-2024-26947
  - https://www.cve.org/CVERecord?id=CVE-2024-26948
  - https://www.cve.org/CVERecord?id=CVE-2024-26953
  - https://www.cve.org/CVERecord?id=CVE-2024-27010
  - https://www.cve.org/CVERecord?id=CVE-2024-27011
  - https://www.cve.org/CVERecord?id=CVE-2024-27022
  - https://www.cve.org/CVERecord?id=CVE-2024-27041
  - https://www.cve.org/CVERecord?id=CVE-2024-27057
  - https://www.cve.org/CVERecord?id=CVE-2024-27062
  - https://www.cve.org/CVERecord?id=CVE-2024-27408
  - https://www.cve.org/CVERecord?id=CVE-2024-35784
  - https://www.cve.org/CVERecord?id=CVE-2024-35799
  - https://www.cve.org/CVERecord?id=CVE-2024-35860
  - https://www.cve.org/CVERecord?id=CVE-2024-35904
  - https://www.cve.org/CVERecord?id=CVE-2024-35924
  - https://www.cve.org/CVERecord?id=CVE-2024-35942
  - https://www.cve.org/CVERecord?id=CVE-2024-35945
  - https://www.cve.org/CVERecord?id=CVE-2024-35946
  - https://www.cve.org/CVERecord?id=CVE-2024-35951
  - https://www.cve.org/CVERecord?id=CVE-2024-36881
  - https://www.cve.org/CVERecord?id=CVE-2024-36911
  - https://www.cve.org/CVERecord?id=CVE-2024-36968
  - https://www.cve.org/CVERecord?id=CVE-2024-38557
  - https://www.cve.org/CVERecord?id=CVE-2024-38570
  - https://www.cve.org/CVERecord?id=CVE-2024-38594
  - https://www.cve.org/CVERecord?id=CVE-2024-38608
  - https://www.cve.org/CVERecord?id=CVE-2024-38622
  - https://www.cve.org/CVERecord?id=CVE-2024-38625
  - https://www.cve.org/CVERecord?id=CVE-2024-38630
  - https://www.cve.org/CVERecord?id=CVE-2024-40975
  - https://www.cve.org/CVERecord?id=CVE-2024-40998
  - https://www.cve.org/CVERecord?id=CVE-2024-40999
  - https://www.cve.org/CVERecord?id=CVE-2024-41008
  - https://www.cve.org/CVERecord?id=CVE-2024-41023
  - https://www.cve.org/CVERecord?id=CVE-2024-41031
  - https://www.cve.org/CVERecord?id=CVE-2024-41045
  - https://www.cve.org/CVERecord?id=CVE-2024-41082
  - https://www.cve.org/CVERecord?id=CVE-2024-41935
  - https://www.cve.org/CVERecord?id=CVE-2024-42107
  - https://www.cve.org/CVERecord?id=CVE-2024-42123
  - https://www.cve.org/CVERecord?id=CVE-2024-42128
  - https://www.cve.org/CVERecord?id=CVE-2024-42139
  - https://www.cve.org/CVERecord?id=CVE-2024-42239
  - https://www.cve.org/CVERecord?id=CVE-2024-42241
  - https://www.cve.org/CVERecord?id=CVE-2024-42243
  - https://www.cve.org/CVERecord?id=CVE-2024-42279
  - https://www.cve.org/CVERecord?id=CVE-2024-43824
  - https://www.cve.org/CVERecord?id=CVE-2024-43850
  - https://www.cve.org/CVERecord?id=CVE-2024-43872
  - https://www.cve.org/CVERecord?id=CVE-2024-43899
  - https://www.cve.org/CVERecord?id=CVE-2024-43913
  - https://www.cve.org/CVERecord?id=CVE-2024-44941
  - https://www.cve.org/CVERecord?id=CVE-2024-44942
  - https://www.cve.org/CVERecord?id=CVE-2024-44951
  - https://www.cve.org/CVERecord?id=CVE-2024-44963
  - https://www.cve.org/CVERecord?id=CVE-2024-46681
  - https://www.cve.org/CVERecord?id=CVE-2024-46728
  - https://www.cve.org/CVERecord?id=CVE-2024-46730
  - https://www.cve.org/CVERecord?id=CVE-2024-46765
  - https://www.cve.org/CVERecord?id=CVE-2024-46775
  - https://www.cve.org/CVERecord?id=CVE-2024-46787
  - https://www.cve.org/CVERecord?id=CVE-2024-46808
  - https://www.cve.org/CVERecord?id=CVE-2024-46811
  - https://www.cve.org/CVERecord?id=CVE-2024-46813
  - https://www.cve.org/CVERecord?id=CVE-2024-46834
  - https://www.cve.org/CVERecord?id=CVE-2024-46860
  - https://www.cve.org/CVERecord?id=CVE-2024-47141
  - https://www.cve.org/CVERecord?id=CVE-2024-47658
  - https://www.cve.org/CVERecord?id=CVE-2024-47661
  - https://www.cve.org/CVERecord?id=CVE-2024-47664
  - https://www.cve.org/CVERecord?id=CVE-2024-47752
  - https://www.cve.org/CVERecord?id=CVE-2024-47794
  - https://www.cve.org/CVERecord?id=CVE-2024-49569
  - https://www.cve.org/CVERecord?id=CVE-2024-49901
  - https://www.cve.org/CVERecord?id=CVE-2024-49906
  - https://www.cve.org/CVERecord?id=CVE-2024-49914
  - https://www.cve.org/CVERecord?id=CVE-2024-49918
  - https://www.cve.org/CVERecord?id=CVE-2024-49919
  - https://www.cve.org/CVERecord?id=CVE-2024-49920
  - https://www.cve.org/CVERecord?id=CVE-2024-49921
  - https://www.cve.org/CVERecord?id=CVE-2024-49922
  - https://www.cve.org/CVERecord?id=CVE-2024-49923
  - https://www.cve.org/CVERecord?id=CVE-2024-49926
  - https://www.cve.org/CVERecord?id=CVE-2024-49940
  - https://www.cve.org/CVERecord?id=CVE-2024-49945
  - https://www.cve.org/CVERecord?id=CVE-2024-49970
  - https://www.cve.org/CVERecord?id=CVE-2024-50009
  - https://www.cve.org/CVERecord?id=CVE-2024-50135
  - https://www.cve.org/CVERecord?id=CVE-2024-50226
  - https://www.cve.org/CVERecord?id=CVE-2024-50285
  - https://www.cve.org/CVERecord?id=CVE-2024-50289
  - https://www.cve.org/CVERecord?id=CVE-2024-52559
  - https://www.cve.org/CVERecord?id=CVE-2024-52560
  - https://www.cve.org/CVERecord?id=CVE-2024-53051
  - https://www.cve.org/CVERecord?id=CVE-2024-53056
  - https://www.cve.org/CVERecord?id=CVE-2024-53068
  - https://www.cve.org/CVERecord?id=CVE-2024-53090
  - https://www.cve.org/CVERecord?id=CVE-2024-53091
  - https://www.cve.org/CVERecord?id=CVE-2024-53094
  - https://www.cve.org/CVERecord?id=CVE-2024-53095
  - https://www.cve.org/CVERecord?id=CVE-2024-53114
  - https://www.cve.org/CVERecord?id=CVE-2024-53134
  - https://www.cve.org/CVERecord?id=CVE-2024-53147
  - https://www.cve.org/CVERecord?id=CVE-2024-53168
  - https://www.cve.org/CVERecord?id=CVE-2024-53178
  - https://www.cve.org/CVERecord?id=CVE-2024-53179
  - https://www.cve.org/CVERecord?id=CVE-2024-53187
  - https://www.cve.org/CVERecord?id=CVE-2024-53195
  - https://www.cve.org/CVERecord?id=CVE-2024-53216
  - https://www.cve.org/CVERecord?id=CVE-2024-53224
  - https://www.cve.org/CVERecord?id=CVE-2024-54683
  - https://www.cve.org/CVERecord?id=CVE-2024-56538
  - https://www.cve.org/CVERecord?id=CVE-2024-56565
  - https://www.cve.org/CVERecord?id=CVE-2024-56566
  - https://www.cve.org/CVERecord?id=CVE-2024-56583
  - https://www.cve.org/CVERecord?id=CVE-2024-56588
  - https://www.cve.org/CVERecord?id=CVE-2024-56592
  - https://www.cve.org/CVERecord?id=CVE-2024-56611
  - https://www.cve.org/CVERecord?id=CVE-2024-56641
  - https://www.cve.org/CVERecord?id=CVE-2024-56692
  - https://www.cve.org/CVERecord?id=CVE-2024-56712
  - https://www.cve.org/CVERecord?id=CVE-2024-56729
  - https://www.cve.org/CVERecord?id=CVE-2024-56742
  - https://www.cve.org/CVERecord?id=CVE-2024-57804
  - https://www.cve.org/CVERecord?id=CVE-2024-57888
  - https://www.cve.org/CVERecord?id=CVE-2024-57974
  - https://www.cve.org/CVERecord?id=CVE-2024-57976
  - https://www.cve.org/CVERecord?id=CVE-2024-57982
  - https://www.cve.org/CVERecord?id=CVE-2024-57999
  - https://www.cve.org/CVERecord?id=CVE-2024-58006
  - https://www.cve.org/CVERecord?id=CVE-2024-58012
  - https://www.cve.org/CVERecord?id=CVE-2024-58096
  - https://www.cve.org/CVERecord?id=CVE-2025-21635
  - https://www.cve.org/CVERecord?id=CVE-2025-21656
  - https://www.cve.org/CVERecord?id=CVE-2025-21658
  - https://www.cve.org/CVERecord?id=CVE-2025-21673
  - https://www.cve.org/CVERecord?id=CVE-2025-21696
  - https://www.cve.org/CVERecord?id=CVE-2025-21714
  - https://www.cve.org/CVERecord?id=CVE-2025-21723
  - https://www.cve.org/CVERecord?id=CVE-2025-21729
  - https://www.cve.org/CVERecord?id=CVE-2025-21732
  - https://www.cve.org/CVERecord?id=CVE-2025-21768
  - https://www.cve.org/CVERecord?id=CVE-2025-21801
  - https://www.cve.org/CVERecord?id=CVE-2025-21831
  - https://www.cve.org/CVERecord?id=CVE-2025-21870
  - https://www.cve.org/CVERecord?id=CVE-2025-21872
  - https://www.cve.org/CVERecord?id=CVE-2025-21885
  - https://www.cve.org/CVERecord?id=CVE-2025-21888
  - https://www.cve.org/CVERecord?id=CVE-2025-21892
  - https://www.cve.org/CVERecord?id=CVE-2025-21894
  - https://www.cve.org/CVERecord?id=CVE-2025-21927
  - https://www.cve.org/CVERecord?id=CVE-2025-21955
  - https://www.cve.org/CVERecord?id=CVE-2025-21961
  - https://www.cve.org/CVERecord?id=CVE-2025-21967
  - https://www.cve.org/CVERecord?id=CVE-2025-21969
  - https://www.cve.org/CVERecord?id=CVE-2025-21972
  - https://www.cve.org/CVERecord?id=CVE-2025-22037
  - https://www.cve.org/CVERecord?id=CVE-2025-22048
  - https://www.cve.org/CVERecord?id=CVE-2025-22053
  - https://www.cve.org/CVERecord?id=CVE-2025-22057
  - https://www.cve.org/CVERecord?id=CVE-2025-22070
  - https://www.cve.org/CVERecord?id=CVE-2025-22109
  - https://www.cve.org/CVERecord?id=CVE-2025-22115
  - https://www.cve.org/CVERecord?id=CVE-2025-22127
  - https://www.cve.org/CVERecord?id=CVE-2025-37747
  - https://www.cve.org/CVERecord?id=CVE-2025-37750
  - https://www.cve.org/CVERecord?id=CVE-2025-37806
  - https://www.cve.org/CVERecord?id=CVE-2025-37807
  - https://www.cve.org/CVERecord?id=CVE-2025-37842
  - https://www.cve.org/CVERecord?id=CVE-2025-37853
  - https://www.cve.org/CVERecord?id=CVE-2025-37856
  - https://www.cve.org/CVERecord?id=CVE-2025-37860
  - https://www.cve.org/CVERecord?id=CVE-2025-37861
  - https://www.cve.org/CVERecord?id=CVE-2025-37952
  - https://www.cve.org/CVERecord?id=CVE-2025-37956
  - https://www.cve.org/CVERecord?id=CVE-2025-37957
  - https://www.cve.org/CVERecord?id=CVE-2025-37977
  - https://www.cve.org/CVERecord?id=CVE-2025-38006
  - https://www.cve.org/CVERecord?id=CVE-2025-38029
  - https://www.cve.org/CVERecord?id=CVE-2025-38041
  - https://www.cve.org/CVERecord?id=CVE-2025-38042
  - https://www.cve.org/CVERecord?id=CVE-2025-38045
  - https://www.cve.org/CVERecord?id=CVE-2025-38059
  - https://www.cve.org/CVERecord?id=CVE-2025-38064
  - https://www.cve.org/CVERecord?id=CVE-2025-38069
  - https://www.cve.org/CVERecord?id=CVE-2025-38081
  - https://www.cve.org/CVERecord?id=CVE-2025-38096
  - https://www.cve.org/CVERecord?id=CVE-2025-38127
  - https://www.cve.org/CVERecord?id=CVE-2025-38132
  - https://www.cve.org/CVERecord?id=CVE-2025-38182
  - https://www.cve.org/CVERecord?id=CVE-2025-38195
  - https://www.cve.org/CVERecord?id=CVE-2025-38204
  - https://www.cve.org/CVERecord?id=CVE-2025-38234
  - https://www.cve.org/CVERecord?id=CVE-2025-38244
  - https://www.cve.org/CVERecord?id=CVE-2025-38246
  - https://www.cve.org/CVERecord?id=CVE-2025-38248
  - https://www.cve.org/CVERecord?id=CVE-2025-38272
  - https://www.cve.org/CVERecord?id=CVE-2025-38283
  - https://www.cve.org/CVERecord?id=CVE-2025-38429
  - https://www.cve.org/CVERecord?id=CVE-2025-38507
  - https://www.cve.org/CVERecord?id=CVE-2025-38524
  - https://www.cve.org/CVERecord?id=CVE-2025-38531
  - https://www.cve.org/CVERecord?id=CVE-2025-38544
  - https://www.cve.org/CVERecord?id=CVE-2025-38582
  - https://www.cve.org/CVERecord?id=CVE-2025-38590
  - https://www.cve.org/CVERecord?id=CVE-2025-38595
  - https://www.cve.org/CVERecord?id=CVE-2025-38597
  - https://www.cve.org/CVERecord?id=CVE-2025-38615
  - https://www.cve.org/CVERecord?id=CVE-2025-38636
  - https://www.cve.org/CVERecord?id=CVE-2025-38692
  - https://www.cve.org/CVERecord?id=CVE-2025-38705
  - https://www.cve.org/CVERecord?id=CVE-2025-38709
  - https://www.cve.org/CVERecord?id=CVE-2025-38722
  - https://www.cve.org/CVERecord?id=CVE-2025-38734
  - https://www.cve.org/CVERecord?id=CVE-2025-39677
  - https://www.cve.org/CVERecord?id=CVE-2025-39705
  - https://www.cve.org/CVERecord?id=CVE-2025-39720
  - https://www.cve.org/CVERecord?id=CVE-2025-39744
  - https://www.cve.org/CVERecord?id=CVE-2025-39754
  - https://www.cve.org/CVERecord?id=CVE-2025-39767
  - https://www.cve.org/CVERecord?id=CVE-2025-39797
  - https://www.cve.org/CVERecord?id=CVE-2025-39810
  - https://www.cve.org/CVERecord?id=CVE-2025-39829
  - https://www.cve.org/CVERecord?id=CVE-2025-39850
  - https://www.cve.org/CVERecord?id=CVE-2025-39851
  - https://www.cve.org/CVERecord?id=CVE-2025-39859
  - https://www.cve.org/CVERecord?id=CVE-2025-39886
  - https://www.cve.org/CVERecord?id=CVE-2025-39910
  - https://www.cve.org/CVERecord?id=CVE-2025-39932
  - https://www.cve.org/CVERecord?id=CVE-2025-39933
  - https://www.cve.org/CVERecord?id=CVE-2025-39952
  - https://www.cve.org/CVERecord?id=CVE-2025-39989
  - https://www.cve.org/CVERecord?id=CVE-2025-40003
  - https://www.cve.org/CVERecord?id=CVE-2025-40057
  - https://www.cve.org/CVERecord?id=CVE-2025-40065
  - https://www.cve.org/CVERecord?id=CVE-2025-40071
  - https://www.cve.org/CVERecord?id=CVE-2025-40075
  - https://www.cve.org/CVERecord?id=CVE-2025-40077
  - https://www.cve.org/CVERecord?id=CVE-2025-40136
  - https://www.cve.org/CVERecord?id=CVE-2025-40137
  - https://www.cve.org/CVERecord?id=CVE-2025-40158
  - https://www.cve.org/CVERecord?id=CVE-2025-40160
  - https://www.cve.org/CVERecord?id=CVE-2025-40170
  - https://www.cve.org/CVERecord?id=CVE-2025-40180
  - https://www.cve.org/CVERecord?id=CVE-2025-40268
  - https://www.cve.org/CVERecord?id=CVE-2025-40289
  - https://www.cve.org/CVERecord?id=CVE-2025-40311
  - https://www.cve.org/CVERecord?id=CVE-2025-40325
  - https://www.cve.org/CVERecord?id=CVE-2025-40328
  - https://www.cve.org/CVERecord?id=CVE-2025-40337
  - https://www.cve.org/CVERecord?id=CVE-2025-40338
  - https://www.cve.org/CVERecord?id=CVE-2025-68183
  - https://www.cve.org/CVERecord?id=CVE-2025-68188
  - https://www.cve.org/CVERecord?id=CVE-2025-68209
  - https://www.cve.org/CVERecord?id=CVE-2025-68219
  - https://www.cve.org/CVERecord?id=CVE-2025-68236
  - https://www.cve.org/CVERecord?id=CVE-2025-68320
  - https://www.cve.org/CVERecord?id=CVE-2025-68324
  - https://www.cve.org/CVERecord?id=CVE-2025-68342
  - https://www.cve.org/CVERecord?id=CVE-2025-68378
  - https://www.cve.org/CVERecord?id=CVE-2025-68379
  - https://www.cve.org/CVERecord?id=CVE-2025-68745
  - https://www.cve.org/CVERecord?id=CVE-2025-68755
  - https://www.cve.org/CVERecord?id=CVE-2025-68809
  - https://www.cve.org/CVERecord?id=CVE-2025-68822
  - https://www.cve.org/CVERecord?id=CVE-2025-71068
  - https://www.cve.org/CVERecord?id=CVE-2025-71073
  - https://www.cve.org/CVERecord?id=CVE-2025-71074
  - https://www.cve.org/CVERecord?id=CVE-2025-71138
  - https://www.cve.org/CVERecord?id=CVE-2025-71152
  - https://www.cve.org/CVERecord?id=CVE-2025-71184
  - https://www.cve.org/CVERecord?id=CVE-2025-71193
  - https://www.cve.org/CVERecord?id=CVE-2025-71198
  - https://www.cve.org/CVERecord?id=CVE-2025-71227
  - https://www.cve.org/CVERecord?id=CVE-2025-71273
  - https://www.cve.org/CVERecord?id=CVE-2025-71285
  - https://www.cve.org/CVERecord?id=CVE-2025-71289
  - https://www.cve.org/CVERecord?id=CVE-2025-71313
  - https://www.cve.org/CVERecord?id=CVE-2026-100076
  - https://www.cve.org/CVERecord?id=CVE-2026-100077
  - https://www.cve.org/CVERecord?id=CVE-2026-100080
  - https://www.cve.org/CVERecord?id=CVE-2026-100081
  - https://www.cve.org/CVERecord?id=CVE-2026-100082
  - https://www.cve.org/CVERecord?id=CVE-2026-23004
  - https://www.cve.org/CVERecord?id=CVE-2026-23050
  - https://www.cve.org/CVERecord?id=CVE-2026-23118
  - https://www.cve.org/CVERecord?id=CVE-2026-23137
  - https://www.cve.org/CVERecord?id=CVE-2026-23138
  - https://www.cve.org/CVERecord?id=CVE-2026-23171
  - https://www.cve.org/CVERecord?id=CVE-2026-23207
  - https://www.cve.org/CVERecord?id=CVE-2026-23208
  - https://www.cve.org/CVERecord?id=CVE-2026-23213
  - https://www.cve.org/CVERecord?id=CVE-2026-23214
  - https://www.cve.org/CVERecord?id=CVE-2026-23226
  - https://www.cve.org/CVERecord?id=CVE-2026-23247
  - https://www.cve.org/CVERecord?id=CVE-2026-23327
  - https://www.cve.org/CVERecord?id=CVE-2026-23330
  - https://www.cve.org/CVERecord?id=CVE-2026-23361
  - https://www.cve.org/CVERecord?id=CVE-2026-23371
  - https://www.cve.org/CVERecord?id=CVE-2026-23374
  - https://www.cve.org/CVERecord?id=CVE-2026-23383
  - https://www.cve.org/CVERecord?id=CVE-2026-23385
  - https://www.cve.org/CVERecord?id=CVE-2026-23419
  - https://www.cve.org/CVERecord?id=CVE-2026-23465
  - https://www.cve.org/CVERecord?id=CVE-2026-23472
  - https://www.cve.org/CVERecord?id=CVE-2026-31410
  - https://www.cve.org/CVERecord?id=CVE-2026-31432
  - https://www.cve.org/CVERecord?id=CVE-2026-31462
  - https://www.cve.org/CVERecord?id=CVE-2026-31486
  - https://www.cve.org/CVERecord?id=CVE-2026-31502
  - https://www.cve.org/CVERecord?id=CVE-2026-31505
  - https://www.cve.org/CVERecord?id=CVE-2026-31531
  - https://www.cve.org/CVERecord?id=CVE-2026-31557
  - https://www.cve.org/CVERecord?id=CVE-2026-31560
  - https://www.cve.org/CVERecord?id=CVE-2026-31592
  - https://www.cve.org/CVERecord?id=CVE-2026-31606
  - https://www.cve.org/CVERecord?id=CVE-2026-31655
  - https://www.cve.org/CVERecord?id=CVE-2026-31663
  - https://www.cve.org/CVERecord?id=CVE-2026-31675
  - https://www.cve.org/CVERecord?id=CVE-2026-31677
  - https://www.cve.org/CVERecord?id=CVE-2026-31706
  - https://www.cve.org/CVERecord?id=CVE-2026-31707
  - https://www.cve.org/CVERecord?id=CVE-2026-31722
  - https://www.cve.org/CVERecord?id=CVE-2026-31723
  - https://www.cve.org/CVERecord?id=CVE-2026-31724
  - https://www.cve.org/CVERecord?id=CVE-2026-31725
  - https://www.cve.org/CVERecord?id=CVE-2026-31767
  - https://www.cve.org/CVERecord?id=CVE-2026-31771
  - https://www.cve.org/CVERecord?id=CVE-2026-43009
  - https://www.cve.org/CVERecord?id=CVE-2026-43010
  - https://www.cve.org/CVERecord?id=CVE-2026-43016
  - https://www.cve.org/CVERecord?id=CVE-2026-43022
  - https://www.cve.org/CVERecord?id=CVE-2026-43036
  - https://www.cve.org/CVERecord?id=CVE-2026-43042
  - https://www.cve.org/CVERecord?id=CVE-2026-43048
  - https://www.cve.org/CVERecord?id=CVE-2026-43049
  - https://www.cve.org/CVERecord?id=CVE-2026-43083
  - https://www.cve.org/CVERecord?id=CVE-2026-43091
  - https://www.cve.org/CVERecord?id=CVE-2026-43101
  - https://www.cve.org/CVERecord?id=CVE-2026-43107
  - https://www.cve.org/CVERecord?id=CVE-2026-43118
  - https://www.cve.org/CVERecord?id=CVE-2026-43119
  - https://www.cve.org/CVERecord?id=CVE-2026-43125
  - https://www.cve.org/CVERecord?id=CVE-2026-43126
  - https://www.cve.org/CVERecord?id=CVE-2026-43129
  - https://www.cve.org/CVERecord?id=CVE-2026-43153
  - https://www.cve.org/CVERecord?id=CVE-2026-43167
  - https://www.cve.org/CVERecord?id=CVE-2026-43170
  - https://www.cve.org/CVERecord?id=CVE-2026-43185
  - https://www.cve.org/CVERecord?id=CVE-2026-43204
  - https://www.cve.org/CVERecord?id=CVE-2026-43213
  - https://www.cve.org/CVERecord?id=CVE-2026-43215
  - https://www.cve.org/CVERecord?id=CVE-2026-43234
  - https://www.cve.org/CVERecord?id=CVE-2026-43239
  - https://www.cve.org/CVERecord?id=CVE-2026-43244
  - https://www.cve.org/CVERecord?id=CVE-2026-43248
  - https://www.cve.org/CVERecord?id=CVE-2026-43249
  - https://www.cve.org/CVERecord?id=CVE-2026-43250
  - https://www.cve.org/CVERecord?id=CVE-2026-43253
  - https://www.cve.org/CVERecord?id=CVE-2026-43258
  - https://www.cve.org/CVERecord?id=CVE-2026-43271
  - https://www.cve.org/CVERecord?id=CVE-2026-43299
  - https://www.cve.org/CVERecord?id=CVE-2026-43308
  - https://www.cve.org/CVERecord?id=CVE-2026-43310
  - https://www.cve.org/CVERecord?id=CVE-2026-43338
  - https://www.cve.org/CVERecord?id=CVE-2026-43344
  - https://www.cve.org/CVERecord?id=CVE-2026-43352
  - https://www.cve.org/CVERecord?id=CVE-2026-43353
  - https://www.cve.org/CVERecord?id=CVE-2026-43413
  - https://www.cve.org/CVERecord?id=CVE-2026-43414
  - https://www.cve.org/CVERecord?id=CVE-2026-43419
  - https://www.cve.org/CVERecord?id=CVE-2026-43443
  - https://www.cve.org/CVERecord?id=CVE-2026-43456
  - https://www.cve.org/CVERecord?id=CVE-2026-43490
  - https://www.cve.org/CVERecord?id=CVE-2026-45855
  - https://www.cve.org/CVERecord?id=CVE-2026-45859
  - https://www.cve.org/CVERecord?id=CVE-2026-45877
  - https://www.cve.org/CVERecord?id=CVE-2026-45893
  - https://www.cve.org/CVERecord?id=CVE-2026-45894
  - https://www.cve.org/CVERecord?id=CVE-2026-45899
  - https://www.cve.org/CVERecord?id=CVE-2026-45917
  - https://www.cve.org/CVERecord?id=CVE-2026-45934
  - https://www.cve.org/CVERecord?id=CVE-2026-45940
  - https://www.cve.org/CVERecord?id=CVE-2026-45942
  - https://www.cve.org/CVERecord?id=CVE-2026-45943
  - https://www.cve.org/CVERecord?id=CVE-2026-45944
  - https://www.cve.org/CVERecord?id=CVE-2026-45949
  - https://www.cve.org/CVERecord?id=CVE-2026-45957
  - https://www.cve.org/CVERecord?id=CVE-2026-45961
  - https://www.cve.org/CVERecord?id=CVE-2026-45985
  - https://www.cve.org/CVERecord?id=CVE-2026-46012
  - https://www.cve.org/CVERecord?id=CVE-2026-46032
  - https://www.cve.org/CVERecord?id=CVE-2026-46059
  - https://www.cve.org/CVERecord?id=CVE-2026-46071
  - https://www.cve.org/CVERecord?id=CVE-2026-46148
  - https://www.cve.org/CVERecord?id=CVE-2026-46157
  - https://www.cve.org/CVERecord?id=CVE-2026-46175
  - https://www.cve.org/CVERecord?id=CVE-2026-46181
  - https://www.cve.org/CVERecord?id=CVE-2026-46200
  - https://www.cve.org/CVERecord?id=CVE-2026-46204
  - https://www.cve.org/CVERecord?id=CVE-2026-46225
  - https://www.cve.org/CVERecord?id=CVE-2026-46226
  - https://www.cve.org/CVERecord?id=CVE-2026-46229
  - https://www.cve.org/CVERecord?id=CVE-2026-46241
  - https://www.cve.org/CVERecord?id=CVE-2026-46254
  - https://www.cve.org/CVERecord?id=CVE-2026-46302
  - https://www.cve.org/CVERecord?id=CVE-2026-46312
  - https://www.cve.org/CVERecord?id=CVE-2026-46324
  - https://www.cve.org/CVERecord?id=CVE-2026-46330
  - https://www.cve.org/CVERecord?id=CVE-2026-52936
  - https://www.cve.org/CVERecord?id=CVE-2026-52937
  - https://www.cve.org/CVERecord?id=CVE-2026-52956
  - https://www.cve.org/CVERecord?id=CVE-2026-52961
  - https://www.cve.org/CVERecord?id=CVE-2026-52990
  - https://www.cve.org/CVERecord?id=CVE-2026-52991
  - https://www.cve.org/CVERecord?id=CVE-2026-53000
  - https://www.cve.org/CVERecord?id=CVE-2026-53009
  - https://www.cve.org/CVERecord?id=CVE-2026-53015
  - https://www.cve.org/CVERecord?id=CVE-2026-53017
  - https://www.cve.org/CVERecord?id=CVE-2026-53018
  - https://www.cve.org/CVERecord?id=CVE-2026-53024
  - https://www.cve.org/CVERecord?id=CVE-2026-53025
  - https://www.cve.org/CVERecord?id=CVE-2026-53027
  - https://www.cve.org/CVERecord?id=CVE-2026-53053
  - https://www.cve.org/CVERecord?id=CVE-2026-53070
  - https://www.cve.org/CVERecord?id=CVE-2026-53076
  - https://www.cve.org/CVERecord?id=CVE-2026-53083
  - https://www.cve.org/CVERecord?id=CVE-2026-53102
  - https://www.cve.org/CVERecord?id=CVE-2026-53108
  - https://www.cve.org/CVERecord?id=CVE-2026-53122
  - https://www.cve.org/CVERecord?id=CVE-2026-53129
  - https://www.cve.org/CVERecord?id=CVE-2026-53220
  - https://www.cve.org/CVERecord?id=CVE-2026-53224
  - https://www.cve.org/CVERecord?id=CVE-2026-53229
  - https://www.cve.org/CVERecord?id=CVE-2026-53230
  - https://www.cve.org/CVERecord?id=CVE-2026-53232
  - https://www.cve.org/CVERecord?id=CVE-2026-53237
  - https://www.cve.org/CVERecord?id=CVE-2026-53258
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Upgrade the Linux kernel on Debian 12 bookworm systems to version 6.1.192-2 or later
      owner: IT Operations
      due: 24h
      evidence: 'Systèmes affectés: Debian 12 bookworm versions antérieures à 6.1.192-2'
  mitigation_plan:
    - priority: immediate
      action: Upgrade Linux kernel on Debian 12 bookworm to 6.1.192-2 or later
      owner: IT Operations
      addresses: Debian 12 bookworm Linux kernel vulnerabilities
      evidence: Debian 12 bookworm versions antérieures à 6.1.192-2
---

## Overview

Multiple vulnerabilities have been discovered in the Linux kernel of Debian LTS, specifically affecting Debian 12 bookworm versions prior to 6.1.192-2. The identified flaws can be leveraged by an attacker to achieve elevation of privileges, compromise data confidentiality, and trigger denial of service conditions.

## Impact

- Elevation of privileges on affected Debian systems.
- Data confidentiality breaches.
- Denial of service (DoS) conditions.

## Recommendation

- Upgrade the Linux kernel on Debian 12 bookworm to version 6.1.192-2 or later as specified in the Debian LTS advisories (msg00032 and msg00034).
- Review security bulletins from Debian LTS for any updated patch instructions.

## Source-listed unaffected kernel releases

- CVE-2023-52452: Linux 6.1.191 through 6.1.* is listed as unaffected.
- CVE-2023-52452: Linux 6.6.14 through 6.6.* is listed as unaffected.
- CVE-2023-52452: Linux 6.7.2 through 6.7.* is listed as unaffected.
- CVE-2023-52490: Linux 6.1.191 through 6.1.* is listed as unaffected.
- CVE-2023-52490: Linux 6.6.15 through 6.6.* is listed as unaffected.
- CVE-2023-52490: Linux 6.7.3 through 6.7.* is listed as unaffected.
