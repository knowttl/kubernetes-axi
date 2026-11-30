FROM ubuntu:24.04@sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852
RUN apt-get update \
  && apt-get install --yes --no-install-recommends ca-certificates curl iproute2 openssl python3 xz-utils \
  && rm -rf /var/lib/apt/lists/*
RUN curl --fail --silent --show-error --location --output /tmp/node.tar.xz https://nodejs.org/dist/v24.14.0/node-v24.14.0-linux-x64.tar.xz \
  && echo '41cd79bb7877c81605a9e68ec4c91547774f46a40c67a17e34d7179ef11729df  /tmp/node.tar.xz' | sha256sum --check --strict \
  && tar --extract --xz --file /tmp/node.tar.xz --directory /usr/local --strip-components 1 --no-same-owner \
  && rm /tmp/node.tar.xz
