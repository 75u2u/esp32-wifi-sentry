# コードレビュー: 管理画面の認証 (secure-coding・上級, 125pt)

配布: `dist/{auth.c,auth.h,harness.c,Makefile,README.txt}`

不備は3つ: 未設定時に許可する(fail-open, CWE-287/CWE-1188)、`strncmp(…, strlen(input))`
で先頭一致・空入力を通す(CWE-187)、input の NULL チェックなし(CERT EXP34-C)。
未設定なら拒否・NULLなら拒否・`strcmp` で完全一致、に直すと harness がフラグを出す。
正解実装は `solution/auth.c`(CI用、配布しない)。Flag `FLAG{fail_closed_exact_match}`。
