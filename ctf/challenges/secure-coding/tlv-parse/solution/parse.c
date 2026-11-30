/* solution/parse.c -- 修正版。big-endian・符号なし・境界チェック付き。 */
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s records.bin\n", argv[0]); return 2; }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("fopen"); return 2; }
    unsigned char buf[4096];
    size_t n = fread(buf, 1, sizeof buf, f);
    fclose(f);

    size_t i = 0;
    while (i + 3 <= n) {                      /* type+length を読めるか (ARR30-C) */
        unsigned char type = buf[i];
        unsigned int len = ((unsigned int)buf[i + 1] << 8) | buf[i + 2];  /* BE, unsigned */
        i += 3;
        if (i + len > n) break;               /* value が収まるか (ARR30-C) */
        if (type == 0x2A) {
            for (unsigned int k = 0; k < len; k++) putchar(buf[i + k]);
        }
        i += len;
    }
    putchar('\n');
    return 0;
}
