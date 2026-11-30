/* vuln.c -- これを安全に直す。harness.c は編集しないこと。
 *
 * 仕様 (sanitize_label):
 *   in を out(サイズ out_sz)へコピーする。
 *   - out_sz バイトを超えて書かない (CERT ARR30-C / STR31-C)
 *   - 必ずNUL終端する。収まらなければ切り詰める。
 *   - 戻り値 = 書き込んだ文字数(NULを除く)。out_sz==0 なら何も書かず 0。
 */
#include <string.h>
#include "sanitize.h"

size_t sanitize_label(const char *in, char *out, size_t out_sz) {
    /* BUG: strcpy は out_sz を無視して溢れる。戻り値も切り詰めを考慮していない。 */
    strcpy(out, in);
    return strlen(in);
}
