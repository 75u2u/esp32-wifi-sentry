check_admin() をレビューして安全に直し、フラグを出す課題。

  make          # ビルド(ASan/UBSan有効)
  ./check       # 全テストに通ると Flag: FLAG{...} が出る

直すのは auth.c だけ。harness.c と auth.h は変更しないこと。
仕様は auth.c 冒頭のコメントを参照。
