FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends debconf-utils \
 && echo "wireshark-common wireshark-common/install-setuid boolean false" | debconf-set-selections \
 && apt-get install -y --no-install-recommends \
      bash ca-certificates coreutils findutils grep sed gawk less \
      file xxd unzip tar gzip bzip2 xz-utils \
      python3 python3-pip python3-venv \
      git jq ripgrep binutils \
      tshark wireshark-common \
 && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 1000 -s /bin/bash sandbox
WORKDIR /workspace
USER sandbox
