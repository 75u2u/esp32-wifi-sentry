# 無線診断: PMFが必須になっていないWPA3 (wifi・上級, 125pt)

配布: `dist/pmf-audit.pcap`(合成ビーコン、6 AP × 4)

SAEのみ(AKM=8)で RSN Capabilities の MFPR(0x0040)が 0 のAPを探す。移行モード
(AKM 2+8, MFPC のみ)は正しい設定なので除外する。Wireshark:
`wlan.rsn.akms.type == 8 && wlan.rsn.akms.count == 1 && wlan.rsn.capabilities.mfpr == 0`。
フラグ `FLAG{corp-lab}`。
