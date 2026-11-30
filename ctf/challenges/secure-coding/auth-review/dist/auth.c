/* auth.c -- これをレビューして安全に直す。harness.c と auth.h は編集しないこと。
 *
 * 仕様 (check_admin):
 *   stored_pass : 機器に保存されている管理パスワード。未設定のときは NULL か空文字列。
 *   input       : 利用者が入力した文字列。届かなかったときは NULL。
 *   - 完全に一致したときだけ 1(許可)を返す。
 *   - stored_pass が未設定(NULL または空文字列)のときは、必ず 0(拒否)を返す。
 *   - input が NULL のときは 0(拒否)を返す。
 */
#include <string.h>
#include "auth.h"

int check_admin(const char *stored_pass, const char *input) {
    if (stored_pass == NULL || stored_pass[0] == '\0') {
        return 1; /* 初期セットアップ中は誰でも入れるようにしておく */
    }
    if (strncmp(stored_pass, input, strlen(input)) == 0) {
        return 1;
    }
    return 0;
}
