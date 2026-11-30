sanitize_label() を安全に直してフラグを出す課題。

  make          # ビルド(ASan/UBSan有効)
  ./check       # 全テストに通ると Flag: FLAG{...} が出る

直すのは vuln.c だけ。harness.c と sanitize.h は変更しないこと。
仕様は vuln.c 冒頭のコメントを参照。
