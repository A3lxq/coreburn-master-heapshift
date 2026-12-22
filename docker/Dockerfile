FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
        libc6-dev \
        libssl-dev \
        python3 \
        sudo \
        findutils \
    && rm -rf /var/lib/apt/lists/*

COPY docker/coreburnd.c /opt/coreburnd.c
# Master tier: NX + canary + PIE (same as veteran -- this bug is a
# heap bug, none of these three are stack mitigations).
RUN gcc -O0 -fstack-protector-all -pie -fPIE \
        -o /opt/coreburnd /opt/coreburnd.c -lssl -lcrypto \
    && rm /opt/coreburnd.c

COPY docker/generate_flags.py /opt/generate_flags.py
COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

EXPOSE 7605 7705

ENTRYPOINT ["/opt/entrypoint.sh"]
