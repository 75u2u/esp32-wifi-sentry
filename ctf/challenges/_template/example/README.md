# テンプレート

`challenges/_template/example/` をコピーして新しい問題を作る。

1. `challenge.yml` を編集(name/category/description/flags/files)。
2. 配布物を `dist/` に置く。生成物なら `tools/make_dist.py` に生成関数を足す。
3. 自動採点できるよう、`tests/verify.py` の `SOLVERS` に解答関数を追加する
   (独立に解いて `flags[0]` と一致することをCIで確認する)。
4. `state: visible` にして取り込む(`provision/import_challenges.py` または
   `ctf challenge install <dir>`)。

静的ファイル配布型(pcap/ソース等をDL→解析→フラグ)を基本とする。攻撃コードの
作成や鍵解読は扱わない——解析・検知・セキュアコーディング修正に限る。
