/* parse.c -- records.bin を読む……はずが、バグがある。
 *
 * レコード形式(仕様): [u8 type][u16 BIG-ENDIAN length][value length バイト]
 * type == 0x2A の value を連結すると目的の文字列になる。
 *
 * このコードには意図的に脆弱性/バグがある。直してフラグを取り出すこと:
 *   - length の読み方(エンディアンと符号)
 *   - 範囲外アクセス(CERT ARR30-C / CWE-125)
 *
 * ビルド: cc -o parse parse.c   実行: ./parse records.bin
 */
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
    while (i < n) {
        unsigned char type = buf[i];
        /* BUG: little-endian で、しかも符号付き short として読んでいる。
         *      仕様は big-endian・符号なし。さらに境界チェックが無い。 */
        short len = (short)(buf[i + 1] | (buf[i + 2] << 8));
        i += 3;
        if (type == 0x2A) {
            for (short k = 0; k < len; k++) putchar(buf[i + k]); /* 範囲外の恐れ */
        }
        i += (size_t)len;
    }
    putchar('\n');
    return 0;
}
