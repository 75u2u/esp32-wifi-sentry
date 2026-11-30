/* harness.c -- 編集しないこと。check_admin を仕様どおりかテストし、全部通れば
 * 難読化して埋め込んだフラグを復号して表示する。 */
#include <stdio.h>
#include <stddef.h>
#include "auth.h"

static const unsigned char ENC[] = {
    0x1c,0x11,0x15,0x08,0x3d,0x1f,0x11,0x02,0x0e,0x3a,0x7f,0x7b,0x61,0x72,
    0x5d,0x57,0x75,0x48,0x5c,0xbe,0xb5,0xbd,0x9f,0x96,0x93,0x81,0x8f,0x8f,
    0xe3
};

struct tc { const char *stored; const char *input; int want; };

int main(void) {
    static const struct tc cases[] = {
        { NULL,          "anything",     0 },  /* 未設定(NULL)は拒否 */
        { "",            "",             0 },  /* 未設定(空)は拒否 */
        { "s3cret-pass", "",             0 },  /* 空の入力 */
        { "s3cret-pass", "s3",           0 },  /* 先頭だけ一致 */
        { "s3cret-pass", "s3cret-pass!", 0 },  /* 余分な文字 */
        { "s3cret-pass", "S3cret-pass",  0 },  /* 大文字小文字違い */
        { "s3cret-pass", "s3cret-pass",  1 },  /* 完全一致だけ許可 */
        { "s3cret-pass", NULL,           0 },  /* 入力なし(NULL) */
    };
    int ok = 1;
    setvbuf(stdout, NULL, _IONBF, 0);      /* 途中で異常終了しても結果が見えるように */
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        int got = check_admin(cases[i].stored, cases[i].input) ? 1 : 0;
        if (got != cases[i].want) {
            printf("FAIL: case %zu (want %d, got %d)\n", i + 1, cases[i].want, got);
            ok = 0;
        }
    }
    if (!ok) {
        printf("check_admin() を仕様どおりに直してください。\n");
        return 1;
    }
    char flag[sizeof ENC + 1];
    for (size_t i = 0; i < sizeof ENC; i++)
        flag[i] = (char)(ENC[i] ^ (0x5A ^ (unsigned char)((i * 7) & 0xFF)));
    flag[sizeof ENC] = '\0';
    printf("All tests passed. Flag: %s\n", flag);
    return 0;
}
