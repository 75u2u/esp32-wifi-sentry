# Build your fixed auth.c together with the (fixed) harness.
CFLAGS ?= -O1 -std=c11 -Wall -Wextra -fsanitize=address,undefined -g
check: auth.c harness.c auth.h
	cc $(CFLAGS) -o check auth.c harness.c
clean:
	rm -f check
.PHONY: clean
