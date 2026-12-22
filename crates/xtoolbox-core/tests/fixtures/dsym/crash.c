// Test program for `xtoolbox symbolicate`. Every function is found by its line number.
__attribute__((noreturn)) void stop(int code);

static inline __attribute__((always_inline)) int checked(int value) {
    if (value > 41) {
        stop(value);
    }
    return value + 1;
}

__attribute__((noinline)) int load(int value) {
    return checked(value) * 2;
}

__attribute__((noinline, noreturn)) void fail(int code) {
    stop(code);
}

__attribute__((noinline, noreturn)) void stop(int code) {
    for (;;) {
        *(volatile int *)0 = code;
    }
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc > 9) {
        fail(argc);
    }
    return load(argc);
}
