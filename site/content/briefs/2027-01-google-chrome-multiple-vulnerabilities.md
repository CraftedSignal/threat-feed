---
brief_id: brief-2027-01-02-google-chrome-multiple-vulnerabilities
event_id: brief-2027-01-02-google-chrome-multiple-vulnerabilities
revision: 2
activity_at: "2027-01-02T03:52:44Z"
revision_history:
  - revision: 2
    at: "2027-01-02T06:47:53Z"
    checksum: sha256:feda2eefba15e8d641fd719ea49fb001487404a76a47d0a29c4ae2bd000669ad
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Google Chrome: Multiple vulnerabilities'
slug: 2027-01-google-chrome-multiple-vulnerabilities
description: Multiple vulnerabilities have been discovered in Google Chrome Extended Stable versions prior to 156.0.8078.129 for Windows and Mac, potentially allowing an attacker to cause security issues.
date: "2027-01-02T03:52:44Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Checked against CERT-FR bulletin and CVE metadata.
cpes:
  - cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*
tags:
  - vulnerability
  - browser
  - google-chrome
vendors:
  - Google
products:
  - Chrome Extended Stable
product_versions:
  - product: Chrome Extended Stable
    range: < 156.0.8078.129
affected_os:
  - Windows
  - Mac
cves:
  - id: CVE-2026-121048
    cvss: 8.8
    epss: 0.00295
    kev_status: "false"
  - id: CVE-2026-121173
    cvss: 7.4
    epss: 0.0033
    kev_status: "false"
  - id: CVE-2026-121229
    cvss: 9.6
    epss: 0.00575
    kev_status: "false"
  - id: CVE-2026-130979
    cvss: 8.8
    epss: 0.00378
    kev_status: "false"
  - id: CVE-2026-131042
    cvss: 8.8
    epss: 0.0038
    kev_status: "false"
  - id: CVE-2026-141680
    cvss: 8.3
    epss: 0.00691
    kev_status: "false"
  - id: CVE-2026-141681
    cvss: 4.2
    epss: 0.00521
    kev_status: "false"
  - id: CVE-2026-141682
    cvss: 8.8
    epss: 0.008
    kev_status: "false"
  - id: CVE-2026-141684
    cvss: 8.8
    epss: 0.00566
    kev_status: "false"
  - id: CVE-2026-141687
    cvss: 8.8
    epss: 0.00406
    kev_status: "false"
  - id: CVE-2026-141690
    cvss: 8.8
    epss: 0.00417
    kev_status: "false"
  - id: CVE-2026-141693
    kev_status: "false"
  - id: CVE-2026-141694
    kev_status: "false"
  - id: CVE-2026-141695
    epss: 0.00734
    kev_status: "false"
  - id: CVE-2026-141697
    kev_status: "false"
  - id: CVE-2026-141699
    kev_status: "false"
  - id: CVE-2026-141701
    kev_status: "false"
  - id: CVE-2026-141704
    kev_status: "false"
  - id: CVE-2026-141705
    epss: 0.00734
    kev_status: "false"
  - id: CVE-2026-141706
    kev_status: "false"
  - id: CVE-2026-141707
    kev_status: "false"
  - id: CVE-2026-141708
    cvss: 8.8
    epss: 0.00734
    kev_status: "false"
  - id: CVE-2026-141709
    kev_status: "false"
  - id: CVE-2026-141710
    kev_status: "false"
  - id: CVE-2026-141711
    kev_status: "false"
  - id: CVE-2026-141712
    kev_status: "false"
  - id: CVE-2026-141713
    kev_status: "false"
  - id: CVE-2026-141714
    kev_status: "false"
  - id: CVE-2026-141716
    epss: 0.0038
    kev_status: "false"
  - id: CVE-2026-141718
    epss: 0.00433
    kev_status: "false"
  - id: CVE-2026-141719
    kev_status: "false"
  - id: CVE-2026-141720
    kev_status: "false"
  - id: CVE-2026-141721
    kev_status: "false"
  - id: CVE-2026-141722
    epss: 0.0087
    kev_status: "false"
  - id: CVE-2026-141725
    kev_status: "false"
  - id: CVE-2026-141726
    kev_status: "false"
  - id: CVE-2026-141727
    kev_status: "false"
  - id: CVE-2026-141728
    kev_status: "false"
  - id: CVE-2026-141731
    kev_status: "false"
  - id: CVE-2026-141732
    kev_status: "false"
  - id: CVE-2026-141733
    kev_status: "false"
  - id: CVE-2026-141734
    kev_status: "false"
  - id: CVE-2026-141737
    kev_status: "false"
  - id: CVE-2026-141738
    kev_status: "false"
  - id: CVE-2026-141740
    kev_status: "false"
  - id: CVE-2026-141741
    kev_status: "false"
  - id: CVE-2026-141744
    kev_status: "false"
  - id: CVE-2026-141745
    kev_status: "false"
  - id: CVE-2026-141746
    kev_status: "false"
  - id: CVE-2026-141747
    kev_status: "false"
  - id: CVE-2026-141748
    kev_status: "false"
  - id: CVE-2026-141750
    kev_status: "false"
  - id: CVE-2026-141751
    kev_status: "false"
  - id: CVE-2026-141756
    kev_status: "false"
  - id: CVE-2026-141759
    kev_status: "false"
  - id: CVE-2026-141760
    kev_status: "false"
  - id: CVE-2026-141761
    kev_status: "false"
  - id: CVE-2026-141762
    kev_status: "false"
  - id: CVE-2026-141764
    kev_status: "false"
  - id: CVE-2026-141766
    kev_status: "false"
  - id: CVE-2026-141771
    kev_status: "false"
  - id: CVE-2026-141772
    kev_status: "false"
  - id: CVE-2026-141773
    epss: 0.00705
    kev_status: "false"
  - id: CVE-2026-141774
    epss: 0.00734
    kev_status: "false"
  - id: CVE-2026-141775
    kev_status: "false"
  - id: CVE-2026-141776
    epss: 0.00455
    kev_status: "false"
  - id: CVE-2026-141779
    kev_status: "false"
  - id: CVE-2026-141780
    kev_status: "false"
  - id: CVE-2026-141781
    kev_status: "false"
  - id: CVE-2026-141782
    kev_status: "false"
  - id: CVE-2026-141783
    epss: 0.00392
    kev_status: "false"
  - id: CVE-2026-141786
    kev_status: "false"
  - id: CVE-2026-141789
    kev_status: "false"
  - id: CVE-2026-141791
    kev_status: "false"
  - id: CVE-2026-141792
    kev_status: "false"
  - id: CVE-2026-141793
    kev_status: "false"
  - id: CVE-2026-141794
    kev_status: "false"
  - id: CVE-2026-141795
    kev_status: "false"
  - id: CVE-2026-141798
    kev_status: "false"
  - id: CVE-2026-141800
    kev_status: "false"
  - id: CVE-2026-141801
    kev_status: "false"
  - id: CVE-2026-141802
    kev_status: "false"
  - id: CVE-2026-141805
    kev_status: "false"
  - id: CVE-2026-141806
    kev_status: "false"
  - id: CVE-2026-141807
    kev_status: "false"
  - id: CVE-2026-141810
    kev_status: "false"
  - id: CVE-2026-141813
    kev_status: "false"
  - id: CVE-2026-141814
    kev_status: "false"
  - id: CVE-2026-141816
    kev_status: "false"
  - id: CVE-2026-141817
    kev_status: "false"
  - id: CVE-2026-141818
    kev_status: "false"
  - id: CVE-2026-141819
    kev_status: "false"
  - id: CVE-2026-141820
    epss: 0.00904
    kev_status: "false"
  - id: CVE-2026-141823
    epss: 0.0082
    kev_status: "false"
  - id: CVE-2026-141824
    kev_status: "false"
  - id: CVE-2026-141825
    kev_status: "false"
  - id: CVE-2026-141826
    kev_status: "false"
  - id: CVE-2026-141831
    kev_status: "false"
  - id: CVE-2026-141832
    kev_status: "false"
  - id: CVE-2026-141834
    kev_status: "false"
  - id: CVE-2026-141835
    kev_status: "false"
  - id: CVE-2026-141836
    epss: 0.00417
    kev_status: "false"
  - id: CVE-2026-141838
    kev_status: "false"
  - id: CVE-2026-141839
    epss: 0.00417
    kev_status: "false"
  - id: CVE-2026-141840
    cvss: 9.6
    epss: 0.00466
    kev_status: "false"
  - id: CVE-2026-141842
    epss: 0.00758
    kev_status: "false"
  - id: CVE-2026-141843
    epss: 0.00385
    kev_status: "false"
  - id: CVE-2026-141847
    kev_status: "false"
  - id: CVE-2026-141848
    kev_status: "false"
  - id: CVE-2026-141849
    kev_status: "false"
  - id: CVE-2026-141850
    kev_status: "false"
  - id: CVE-2026-141851
    epss: 0.00266
    kev_status: "false"
  - id: CVE-2026-141854
    kev_status: "false"
  - id: CVE-2026-141856
    epss: 0.00473
    kev_status: "false"
  - id: CVE-2026-141857
    kev_status: "false"
  - id: CVE-2026-141858
    epss: 0.00466
    kev_status: "false"
  - id: CVE-2026-141859
    kev_status: "false"
  - id: CVE-2026-141860
    kev_status: "false"
  - id: CVE-2026-141861
    kev_status: "false"
  - id: CVE-2026-141862
    kev_status: "false"
  - id: CVE-2026-141864
    kev_status: "false"
  - id: CVE-2026-141866
    epss: 0.00283
    kev_status: "false"
  - id: CVE-2026-141867
    kev_status: "false"
  - id: CVE-2026-141868
    kev_status: "false"
  - id: CVE-2026-141870
    kev_status: "false"
  - id: CVE-2026-141871
    kev_status: "false"
  - id: CVE-2026-141872
    kev_status: "false"
  - id: CVE-2026-141873
    epss: 0.00734
    kev_status: "false"
  - id: CVE-2026-141874
    epss: 0.00861
    kev_status: "false"
  - id: CVE-2026-141877
    epss: 0.005
    kev_status: "false"
  - id: CVE-2026-141879
    kev_status: "false"
  - id: CVE-2026-141880
    kev_status: "false"
  - id: CVE-2026-141881
    kev_status: "false"
  - id: CVE-2026-141882
    kev_status: "false"
  - id: CVE-2026-141883
    kev_status: "false"
  - id: CVE-2026-141884
    kev_status: "false"
  - id: CVE-2026-141888
    kev_status: "false"
  - id: CVE-2026-141889
    kev_status: "false"
  - id: CVE-2026-141890
    kev_status: "false"
  - id: CVE-2026-141891
    kev_status: "false"
  - id: CVE-2026-141892
    kev_status: "false"
  - id: CVE-2026-141895
    kev_status: "false"
  - id: CVE-2026-141896
    kev_status: "false"
  - id: CVE-2026-141897
    kev_status: "false"
  - id: CVE-2026-141898
    kev_status: "false"
  - id: CVE-2026-141899
    kev_status: "false"
  - id: CVE-2026-141900
    kev_status: "false"
  - id: CVE-2026-141901
    kev_status: "false"
  - id: CVE-2026-141902
    kev_status: "false"
  - id: CVE-2026-141903
    kev_status: "false"
  - id: CVE-2026-141906
    kev_status: "false"
references:
  - https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1653/
  - https://chromereleases.googleblog.com/2026/12/extended-stable-update-for-desktop.html
  - https://www.cve.org/CVERecord?id=CVE-2026-121048
  - https://www.cve.org/CVERecord?id=CVE-2026-121173
  - https://www.cve.org/CVERecord?id=CVE-2026-121229
  - https://www.cve.org/CVERecord?id=CVE-2026-130979
  - https://www.cve.org/CVERecord?id=CVE-2026-131042
  - https://www.cve.org/CVERecord?id=CVE-2026-141680
  - https://www.cve.org/CVERecord?id=CVE-2026-141681
  - https://www.cve.org/CVERecord?id=CVE-2026-141682
  - https://www.cve.org/CVERecord?id=CVE-2026-141684
  - https://www.cve.org/CVERecord?id=CVE-2026-141687
  - https://www.cve.org/CVERecord?id=CVE-2026-141690
  - https://www.cve.org/CVERecord?id=CVE-2026-141693
  - https://www.cve.org/CVERecord?id=CVE-2026-141694
  - https://www.cve.org/CVERecord?id=CVE-2026-141695
  - https://www.cve.org/CVERecord?id=CVE-2026-141697
  - https://www.cve.org/CVERecord?id=CVE-2026-141699
  - https://www.cve.org/CVERecord?id=CVE-2026-141701
  - https://www.cve.org/CVERecord?id=CVE-2026-141704
  - https://www.cve.org/CVERecord?id=CVE-2026-141705
  - https://www.cve.org/CVERecord?id=CVE-2026-141706
  - https://www.cve.org/CVERecord?id=CVE-2026-141707
  - https://www.cve.org/CVERecord?id=CVE-2026-141708
  - https://www.cve.org/CVERecord?id=CVE-2026-141709
  - https://www.cve.org/CVERecord?id=CVE-2026-141710
  - https://www.cve.org/CVERecord?id=CVE-2026-141711
  - https://www.cve.org/CVERecord?id=CVE-2026-141712
  - https://www.cve.org/CVERecord?id=CVE-2026-141713
  - https://www.cve.org/CVERecord?id=CVE-2026-141714
  - https://www.cve.org/CVERecord?id=CVE-2026-141716
  - https://www.cve.org/CVERecord?id=CVE-2026-141718
  - https://www.cve.org/CVERecord?id=CVE-2026-141719
  - https://www.cve.org/CVERecord?id=CVE-2026-141720
  - https://www.cve.org/CVERecord?id=CVE-2026-141721
  - https://www.cve.org/CVERecord?id=CVE-2026-141722
  - https://www.cve.org/CVERecord?id=CVE-2026-141725
  - https://www.cve.org/CVERecord?id=CVE-2026-141726
  - https://www.cve.org/CVERecord?id=CVE-2026-141727
  - https://www.cve.org/CVERecord?id=CVE-2026-141728
  - https://www.cve.org/CVERecord?id=CVE-2026-141731
  - https://www.cve.org/CVERecord?id=CVE-2026-141732
  - https://www.cve.org/CVERecord?id=CVE-2026-141733
  - https://www.cve.org/CVERecord?id=CVE-2026-141734
  - https://www.cve.org/CVERecord?id=CVE-2026-141737
  - https://www.cve.org/CVERecord?id=CVE-2026-141738
  - https://www.cve.org/CVERecord?id=CVE-2026-141740
  - https://www.cve.org/CVERecord?id=CVE-2026-141741
  - https://www.cve.org/CVERecord?id=CVE-2026-141744
  - https://www.cve.org/CVERecord?id=CVE-2026-141745
  - https://www.cve.org/CVERecord?id=CVE-2026-141746
  - https://www.cve.org/CVERecord?id=CVE-2026-141747
  - https://www.cve.org/CVERecord?id=CVE-2026-141748
  - https://www.cve.org/CVERecord?id=CVE-2026-141750
  - https://www.cve.org/CVERecord?id=CVE-2026-141751
  - https://www.cve.org/CVERecord?id=CVE-2026-141756
  - https://www.cve.org/CVERecord?id=CVE-2026-141759
  - https://www.cve.org/CVERecord?id=CVE-2026-141760
  - https://www.cve.org/CVERecord?id=CVE-2026-141761
  - https://www.cve.org/CVERecord?id=CVE-2026-141762
  - https://www.cve.org/CVERecord?id=CVE-2026-141764
  - https://www.cve.org/CVERecord?id=CVE-2026-141766
  - https://www.cve.org/CVERecord?id=CVE-2026-141771
  - https://www.cve.org/CVERecord?id=CVE-2026-141772
  - https://www.cve.org/CVERecord?id=CVE-2026-141773
  - https://www.cve.org/CVERecord?id=CVE-2026-141774
  - https://www.cve.org/CVERecord?id=CVE-2026-141775
  - https://www.cve.org/CVERecord?id=CVE-2026-141776
  - https://www.cve.org/CVERecord?id=CVE-2026-141779
  - https://www.cve.org/CVERecord?id=CVE-2026-141780
  - https://www.cve.org/CVERecord?id=CVE-2026-141781
  - https://www.cve.org/CVERecord?id=CVE-2026-141782
  - https://www.cve.org/CVERecord?id=CVE-2026-141783
  - https://www.cve.org/CVERecord?id=CVE-2026-141786
  - https://www.cve.org/CVERecord?id=CVE-2026-141789
  - https://www.cve.org/CVERecord?id=CVE-2026-141791
  - https://www.cve.org/CVERecord?id=CVE-2026-141792
  - https://www.cve.org/CVERecord?id=CVE-2026-141793
  - https://www.cve.org/CVERecord?id=CVE-2026-141794
  - https://www.cve.org/CVERecord?id=CVE-2026-141795
  - https://www.cve.org/CVERecord?id=CVE-2026-141798
  - https://www.cve.org/CVERecord?id=CVE-2026-141800
  - https://www.cve.org/CVERecord?id=CVE-2026-141801
  - https://www.cve.org/CVERecord?id=CVE-2026-141802
  - https://www.cve.org/CVERecord?id=CVE-2026-141805
  - https://www.cve.org/CVERecord?id=CVE-2026-141806
  - https://www.cve.org/CVERecord?id=CVE-2026-141807
  - https://www.cve.org/CVERecord?id=CVE-2026-141810
  - https://www.cve.org/CVERecord?id=CVE-2026-141813
  - https://www.cve.org/CVERecord?id=CVE-2026-141814
  - https://www.cve.org/CVERecord?id=CVE-2026-141816
  - https://www.cve.org/CVERecord?id=CVE-2026-141817
  - https://www.cve.org/CVERecord?id=CVE-2026-141818
  - https://www.cve.org/CVERecord?id=CVE-2026-141819
  - https://www.cve.org/CVERecord?id=CVE-2026-141820
  - https://www.cve.org/CVERecord?id=CVE-2026-141823
  - https://www.cve.org/CVERecord?id=CVE-2026-141824
  - https://www.cve.org/CVERecord?id=CVE-2026-141825
  - https://www.cve.org/CVERecord?id=CVE-2026-141826
  - https://www.cve.org/CVERecord?id=CVE-2026-141831
  - https://www.cve.org/CVERecord?id=CVE-2026-141832
  - https://www.cve.org/CVERecord?id=CVE-2026-141834
  - https://www.cve.org/CVERecord?id=CVE-2026-141835
  - https://www.cve.org/CVERecord?id=CVE-2026-141836
  - https://www.cve.org/CVERecord?id=CVE-2026-141838
  - https://www.cve.org/CVERecord?id=CVE-2026-141839
  - https://www.cve.org/CVERecord?id=CVE-2026-141840
  - https://www.cve.org/CVERecord?id=CVE-2026-141842
  - https://www.cve.org/CVERecord?id=CVE-2026-141843
  - https://www.cve.org/CVERecord?id=CVE-2026-141847
  - https://www.cve.org/CVERecord?id=CVE-2026-141848
  - https://www.cve.org/CVERecord?id=CVE-2026-141849
  - https://www.cve.org/CVERecord?id=CVE-2026-141850
  - https://www.cve.org/CVERecord?id=CVE-2026-141851
  - https://www.cve.org/CVERecord?id=CVE-2026-141854
  - https://www.cve.org/CVERecord?id=CVE-2026-141856
  - https://www.cve.org/CVERecord?id=CVE-2026-141857
  - https://www.cve.org/CVERecord?id=CVE-2026-141858
  - https://www.cve.org/CVERecord?id=CVE-2026-141859
  - https://www.cve.org/CVERecord?id=CVE-2026-141860
  - https://www.cve.org/CVERecord?id=CVE-2026-141861
  - https://www.cve.org/CVERecord?id=CVE-2026-141862
  - https://www.cve.org/CVERecord?id=CVE-2026-141864
  - https://www.cve.org/CVERecord?id=CVE-2026-141866
  - https://www.cve.org/CVERecord?id=CVE-2026-141867
  - https://www.cve.org/CVERecord?id=CVE-2026-141868
  - https://www.cve.org/CVERecord?id=CVE-2026-141870
  - https://www.cve.org/CVERecord?id=CVE-2026-141871
  - https://www.cve.org/CVERecord?id=CVE-2026-141872
  - https://www.cve.org/CVERecord?id=CVE-2026-141873
  - https://www.cve.org/CVERecord?id=CVE-2026-141874
  - https://www.cve.org/CVERecord?id=CVE-2026-141877
  - https://www.cve.org/CVERecord?id=CVE-2026-141879
  - https://www.cve.org/CVERecord?id=CVE-2026-141880
  - https://www.cve.org/CVERecord?id=CVE-2026-141881
  - https://www.cve.org/CVERecord?id=CVE-2026-141882
  - https://www.cve.org/CVERecord?id=CVE-2026-141883
  - https://www.cve.org/CVERecord?id=CVE-2026-141884
  - https://www.cve.org/CVERecord?id=CVE-2026-141888
  - https://www.cve.org/CVERecord?id=CVE-2026-141889
  - https://www.cve.org/CVERecord?id=CVE-2026-141890
  - https://www.cve.org/CVERecord?id=CVE-2026-141891
  - https://www.cve.org/CVERecord?id=CVE-2026-141892
  - https://www.cve.org/CVERecord?id=CVE-2026-141895
  - https://www.cve.org/CVERecord?id=CVE-2026-141896
  - https://www.cve.org/CVERecord?id=CVE-2026-141897
  - https://www.cve.org/CVERecord?id=CVE-2026-141898
  - https://www.cve.org/CVERecord?id=CVE-2026-141899
  - https://www.cve.org/CVERecord?id=CVE-2026-141900
  - https://www.cve.org/CVERecord?id=CVE-2026-141901
  - https://www.cve.org/CVERecord?id=CVE-2026-141902
  - https://www.cve.org/CVERecord?id=CVE-2026-141903
  - https://www.cve.org/CVERecord?id=CVE-2026-141906
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Upgrade Google Chrome Extended Stable to version 156.0.8078.129 or later on all affected Windows and Mac systems.
      owner: IT Operations
      due: 24h
      evidence: Google Chrome Extended Stable versions antérieures à 156.0.8078.129 pour Windows et Mac
  mitigation_plan:
    - priority: immediate
      action: Upgrade Google Chrome Extended Stable to version 156.0.8078.129 or later
      owner: IT Operations
      addresses: Google Chrome Extended Stable vulnerabilities
      evidence: Google Chrome Extended Stable versions antérieures à 156.0.8078.129 pour Windows et Mac
---

## Overview

Multiple unspecified vulnerabilities have been discovered in Google Chrome Extended Stable versions prior to 156.0.8078.129 for Windows and Mac. According to the advisory, these flaws allow a remote attacker to cause security issues. Refer to the vendor security bulletin and the associated CVE references for specific vulnerability details.

## Recommendation

Update Google Chrome Extended Stable to version 156.0.8078.129 or later for Windows and Mac, as detailed in the vendor advisory.
