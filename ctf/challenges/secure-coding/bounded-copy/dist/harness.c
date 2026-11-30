/* harness.c -- 編集しないこと。sanitize_label を境界テストし、全部通れば
 * 難読化して埋め込んだフラグを復号して表示する。 */
#include <stdio.h>
#include <string.h>
#include "sanitize.h"

static const unsigned char ENC[] = {
    0x1c,0x11,0x15,0x08,0x3d,0x1b,0x1f,0x1e,0x0c,0x01,0x79,0x73,0x51,0x62,
    0x57,0x43,0x53,0x72,0x57,0xab,0xb7,0xb0,0xb3,0xa4,0x81,0x94,0x8a,0x82,
    0xe3
};

static int check_one(const char *in, size_t out_sz, const char *want, size_t want_ret) {
    struct { char buf[8]; char canary[8]; } s;
    memset(&s, 0x7E, sizeof s);
    size_t r = sanitize_label(in, s.buf, out_sz);
    for (int i = 0; i < 8; i++)            /* overflow past buf smashes canary */
        if (s.canary[i] != 0x7E) return 0;
    if (r != want_ret) return 0;
    if (out_sz > 0) {
        int term = 0;
        for (size_t i = 0; i < out_sz; i++) if (s.buf[i] == '\0') { term = 1; break; }
        if (!term) return 0;               /* must NUL-terminate within out_sz */
        if (strcmp(s.buf, want) != 0) return 0;
    }
    return 1;
}

int main(void) {
    int ok = 1;
    ok &= check_one("short", 8, "short", 5);
    ok &= check_one("this is way too long", 8, "this is", 7);  /* truncate to 7 + NUL */
    ok &= check_one("", 8, "", 0);
    ok &= check_one("1234567", 8, "1234567", 7);               /* exact fit */

    if (!ok) {
        printf("FAIL: fix sanitize_label() to pass all boundary tests.\n");
        return 1;
    }
    char flag[sizeof ENC + 1];
    for (size_t i = 0; i < sizeof ENC; i++)
        flag[i] = (char)(ENC[i] ^ (0x5A ^ (unsigned char)((i * 7) & 0xFF)));
    flag[sizeof ENC] = '\0';
    printf("All tests passed. Flag: %s\n", flag);
    return 0;
}
