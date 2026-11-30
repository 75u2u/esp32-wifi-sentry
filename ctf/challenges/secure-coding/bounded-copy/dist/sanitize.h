#ifndef SANITIZE_H
#define SANITIZE_H
#include <stddef.h>
size_t sanitize_label(const char *in, char *out, size_t out_sz);
#endif
