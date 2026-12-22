# Fenwick Systems -- coreburnd (master/heapshift build)

![banner](banner.jpeg)

**Difficulty: Master tier.** The fifth box of **Coreburn**, an
8-tier binary-exploitation/pwn ladder -- a separate ladder from
[The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, auditing "Fenwick Systems," a legacy C-services vendor that
never modernized, one network service per tier, mitigations toggled
on deliberately as the ladder climbs.

This box: a completely different bug class from everything before
it. `WRITE <count> <size>` is meant to store `count` records of
`size` bytes each. The size check computes `total = count * size` as
a plain 32-bit unsigned multiply and validates *that* -- never the
actual 64-byte heap buffer the data gets copied into. Pick `count`
and `size` so their true mathematical product genuinely exceeds
2^32 but wraps around to something small and "safe-looking": the
check passes, and the write overflows straight into whatever `malloc`
handed back right after that buffer. 10 real scoring flags, no
decoys.

**Mitigations compiled into this build:** NX, canary, PIE -- the same
set as the veteran tier. None of the three are stack mitigations, and
this isn't a stack bug, so none of them apply here either. The heap
layout itself is this tier's whole surface.

**How the "corrupt adjacent chunk metadata" lesson pays off here.**
Three buffers get allocated back-to-back, with nothing else on the
heap in between, in a freshly forked connection: the vulnerable
64-byte `note` buffer, then a `checkpoint` flag, then an `unlock`
flag. A long enough overflow from `note` necessarily writes *through*
`checkpoint`'s own chunk on its way to `unlock`'s -- the same
checkpoint-before-exploit pacing every tier in this ladder uses, this
time driven by heap layout instead of a stack offset.

> "The WRITE command's size check validates count*size, not the
> actual heap buffer. Nobody ran this past a 32-bit integer overflow
> before signing off on it." — see [`STORY.md`](STORY.md) for the
> full case file.

## The service

Connect with `nc <host> <port>`. Commands:

- `HELP` -- usage text.
- `WRITE <count> <size>\n<(count*size mod 2^32) raw bytes>` -- the
  vulnerable command. The outer bound only checks the wrapped
  product against this connection's own 8192-byte read buffer, never
  against the 64-byte heap buffer it actually copies into.

The compiled service binary (with your deployment's own flag 2 already
patched in) is downloadable read-only from the second exposed port,
e.g. `GET /coreburnd`.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/coreburnd.c`, `docker/entrypoint.sh`,
the per-team `CTF_SECRET`/HMAC flag scheme) which the orchestrator
pulls in as a git submodule under its own
`boxes-src/coreburn-master-heapshift/`.

To build and run it standalone for testing (from this repo's root):
```bash
docker build -t ctf-boxes/coreburn-master-heapshift:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 7605:7605 -p 7705:7705 \
    ctf-boxes/coreburn-master-heapshift:latest
```

`docker/exploit_test.py <port>` is a reference solve script: it
searches for a genuinely overflowing `(count, size)` pair itself
(never a hand-picked constant), then drives the full intended path
(heap overflow → checkpoint → unlock → spawned shell → OS-foothold
chain) end to end against a running instance.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
