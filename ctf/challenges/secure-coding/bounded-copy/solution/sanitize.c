/* solution/sanitize.c -- STR31-C に沿った安全な実装。 */
#include <string.h>
#include "../dist/sanitize.h"

size_t sanitize_label(const char *in, char *out, size_t out_sz) {
    if (out_sz == 0) return 0;
    size_t i = 0;
    for (; in[i] != '\0' && i < out_sz - 1; i++) out[i] = in[i];
    out[i] = '\0';
    return i;
}
