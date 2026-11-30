# WEP: 繰り返すIVを探せ (wifi, 125pt)

配布: `dist/iv-reuse.pcap`

最も多く再利用されているWEP IVを見つける。フラグは `FLAG{0x<hex6>}`。

## 作問メモ(管理者用)
`tools/make_dist.py` の `gen_iv_reuse()` が生成。ホットIV = `0x2a7f1c`(18回、
他は最大2回)。`tools/verify.py` が独立に解いてフラグ一致を確認する。
