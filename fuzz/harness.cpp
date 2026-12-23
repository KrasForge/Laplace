// Runs any libFuzzer-style target (LLVMFuzzerTestOneInput) inside Laplace
// (#286): it warms the target up on an empty input, pins the machine, and then
// takes one input per iteration; the kernel puts every dirtied page back in
// between. Build with fuzz/build.
//
// With files on the command line it runs those once each instead, on any
// Linux: how a minimized input is tried outside Laplace.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <vector>
#include <unistd.h>

#include "../include/laplace/fuzz.h"
#include "../user/fuzzcov/laplace_cov.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size);

static std::uint8_t g_input[FUZZ_INPUT_MAX];

int main(int argc, char** argv) {
    for (int i = 1; i < argc; i++) {
        std::FILE* f = std::fopen(argv[i], "rb");
        if (!f) { std::perror(argv[i]); return 2; }
        std::vector<std::uint8_t> d;
        for (int c; (c = std::fgetc(f)) != EOF;) d.push_back(static_cast<std::uint8_t>(c));
        std::fclose(f);
        LLVMFuzzerTestOneInput(d.data(), d.size());
        std::printf("%s: ok\n", argv[i]);
    }
    if (argc > 1) return 0;
    LLVMFuzzerTestOneInput(g_input, 0);
    // The warm-up's coverage would be in every input's map.
    unsigned char* map = laplace_cov_map();
    for (unsigned i = 0; i < LAPLACE_COV_SIZE; i++) map[i] = 0;
    for (;;) {
        long n = syscall(LP_NR_FUZZ_SNAPSHOT, g_input, sizeof(g_input), map);
        if (n < 0) {
            std::fprintf(stderr, "not in Laplace with fuzzing on; name files to run them\n");
            return 3;
        }
        LLVMFuzzerTestOneInput(g_input, static_cast<std::size_t>(n));
        syscall(LP_NR_FUZZ_DONE, FUZZ_OK);
    }
}
