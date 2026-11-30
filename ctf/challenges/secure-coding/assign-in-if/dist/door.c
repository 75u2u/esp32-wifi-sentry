/* door.c -- 暗証番号で開く電子錠の判定(練習用のプログラム) */
#include <stdio.h>
#include <string.h>

static int pin_ok(const char *pin) {
    return strcmp(pin, "4126") == 0;
}

int main(int argc, char **argv) {
    int unlocked = 0;

    if (argc > 1 && pin_ok(argv[1])) {
        unlocked = 1;
    }

    if (unlocked = 1) {
        puts("OPEN");
    } else {
        puts("LOCKED");
    }
    return 0;
}
