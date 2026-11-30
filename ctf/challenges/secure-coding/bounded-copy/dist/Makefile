# Build your fixed vuln.c together with the (fixed) harness.
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -fsanitize=address,undefined -g
check: vuln.c harness.c sanitize.h
	cc $(CFLAGS) -o check vuln.c harness.c
clean:
	rm -f check
.PHONY: clean
