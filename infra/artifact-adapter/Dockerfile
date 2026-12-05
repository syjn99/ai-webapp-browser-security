# Artifact evaluation image: the pinned Playwright image plus a C/C++ toolchain
# and bun. Used for S2 build steps, the S2 proxy, the S3 app container and the
# S3 Chromium container, for every slot and condition alike.
#
# Downloads happen only while this image is built: Ubuntu package mirror (make,
# g++) and the bun GitHub release (one zip, SHA-256 checked). The nodesource
# apt source is set aside during the update so nothing else is fetched.
# Node.js 24.18.1 headers already ship in the base image (/usr/include/node,
# nodesource package nodejs 24.18.1-1nodesource1); S2 points npm_config_nodedir
# at /usr so native builds never fetch headers.
FROM mcr.microsoft.com/playwright@sha256:941cc91e5022880ac1d14ae90b476b624deb6399dbbc28d612d5d5bd7928fcbd

ARG MAKE_VERSION=4.3-4.1build2
ARG GXX_VERSION=4:13.2.0-7ubuntu1
ARG BUN_VERSION=1.4.5
ARG BUN_SHA256=18656a3bf0ea5641f5796ae4213b75255579a70a0fded2f337933785568cdf84

RUN set -eux; \
    mv /etc/apt/sources.list.d/nodesource.list /tmp/nodesource.list; \
    apt-get update; \
    apt-get install -y --no-install-recommends "make=${MAKE_VERSION}" "g++=${GXX_VERSION}"; \
    mv /tmp/nodesource.list /etc/apt/sources.list.d/nodesource.list; \
    rm -rf /var/lib/apt/lists/*; \
    test -f /usr/include/node/node.h; \
    curl -fsSL -o /tmp/bun.zip \
      "https://github.com/oven-sh/bun/releases/download/bun-v${BUN_VERSION}/bun-linux-aarch64.zip"; \
    echo "${BUN_SHA256}  /tmp/bun.zip" | sha256sum -c -; \
    python3 -c "import zipfile; zipfile.ZipFile('/tmp/bun.zip').extract('bun-linux-aarch64/bun', '/tmp')"; \
    install -m 0755 /tmp/bun-linux-aarch64/bun /usr/local/bin/bun; \
    rm -rf /tmp/bun.zip /tmp/bun-linux-aarch64; \
    test "$(bun --version)" = "${BUN_VERSION}"; \
    dpkg-query -W -f '${Package} ${Version}\n' make g++ g++-13 gcc-13 cpp-13 libstdc++-13-dev binutils libc6-dev > /usr/local/share/is542-build-packages.txt

LABEL is542.image="artifact-evaluation" is542.base="mcr.microsoft.com/playwright@sha256:941cc91e5022880ac1d14ae90b476b624deb6399dbbc28d612d5d5bd7928fcbd"
