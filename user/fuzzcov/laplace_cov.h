/* Laplace: guest coverage for fuzz targets (#269).
 *
 * Build the target with -fsanitize-coverage=trace-pc (GCC or Clang) or
 * -fsanitize-coverage=trace-pc-guard (Clang), and link laplace_cov.c built
 * without it. Every edge lands in laplace_cov_map(), a 64 KiB map in the
 * target's own memory; pass it as fuzz_snapshot's third argument and the
 * kernel adds it into the shared coverage map when each iteration ends
 * (include/fuzz_proto.h). The map is zero when the machine is pinned, so the
 * in-RAM reset clears it with everything else.
 */

#ifndef LAPLACE_COV_H
#define LAPLACE_COV_H

#define LAPLACE_COV_SIZE 65536

#ifdef __cplusplus
extern "C"
#endif
unsigned char* laplace_cov_map(void);

#endif
