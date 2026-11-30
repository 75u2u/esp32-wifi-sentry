/* solution/auth.c -- fail-closed + 完全一致の実装。 */
#include <string.h>
#include "../dist/auth.h"

int check_admin(const char *stored_pass, const char *input) {
    if (stored_pass == NULL || stored_pass[0] == '\0') return 0; /* 未設定なら拒否 */
    if (input == NULL) return 0;
    return strcmp(stored_pass, input) == 0;                      /* 完全一致のみ */
}
