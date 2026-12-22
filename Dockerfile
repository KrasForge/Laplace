# Two images for the cluster, both amd64:
#   runner: `make selftest` and the tools, with QEMU; the kernel is already built
#   disk:   a KubeVirt containerDisk with the bootable ISO (attach it as a SATA cdrom)
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
      gcc libc6-dev make nasm musl-tools python3 grub-pc-bin grub-common xorriso mtools \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /laplace
COPY . .
RUN make && make iso

FROM scratch AS disk
COPY --from=build --chown=107:107 /laplace/build/laplace.iso /disk/laplace.iso

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS runner
RUN apt-get update && apt-get install -y --no-install-recommends make python3 qemu-system-x86 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 laplace && useradd --uid 1000 --gid 1000 --home-dir /tmp --no-create-home laplace
# Copied with its timestamps, so make finds everything up to date and needs no compiler.
COPY --from=build /laplace /laplace
WORKDIR /laplace
USER 1000:1000
CMD ["make", "selftest"]
