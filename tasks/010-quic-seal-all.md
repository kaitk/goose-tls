# 010: A flush's QUIC packets sealed in one call

Status: cancelled (2026-12-12). Built, tested, and measured on branch `quic-seal-all`,
which is kept but not merged: static-h3's −6.5% user cycles a request and +3.4%
requests a second, with baseline-h3 flat, don't justify a second public sealing API on
their own. Revisit only if header protection is still a visible share of h3's cycles
after goose-http's h3 profiles (its task 067) are acted on.

Task 009 found that the fixed cost of sealing is libcrypto's per-call path, and named
sealing a flush's packets in one call as what would cut it. `tls::quic_seal_all(c, buf,
pkts)` seals each `QuicPacket` in place in `buf`, as `quic_seal` seals one. It makes
the AES header protection masks for a run of up to 64 packets under one key in a single
AES-ECB call. The AEAD still takes its calls a packet, since EVP has no multi-packet GCM,
and ChaCha20's masks keep a call a packet. goose-http's `h3.goose` queues a flush's
datagrams unsealed and seals them with one call before anything is sent (its branch
`quic-seal-all`, `2a7b49b6`, task 067's "Round 5").

## Measured (2026-12-12)

Plod's HttpArena entry (Plod `v0.5.18`) against the same entry with goose-http
`2a7b49b6` and this package at `9e88ffc`. The baseline is goose-http `v0.6.3` and
goose-tls `v0.0.8`. Tiamat: AMD Ryzen 7 5800X3D, WSL2 kernel 6.18.58.1, Ubuntu 26.04,
OpenSSL 3.5.5. Plod's `bench/httparena.sh` ran on HttpArena `98399a03`, with the server
on CPUs 0-3 (4 workers on io_uring) and h2load-h3 on CPUs 4-15 with 4 threads. The
harness used its default cooldowns: 30 s before a profile, 15 s between runs. Each run
was one harness run of 5 s at 64 connections, and the builds were alternated over 5
rounds. `perf stat -a -C 0-3` counted the server's CPUs for 2 s, starting 2 s into the
load, and each count is divided by twice that run's rate.

| static-h3 | `v0.0.8` | `quic_seal_all` |
|---|---:|---:|
| Requests a second | 141.2-142.8 K (median 142.5 K) | 126.6-150.7 K (median 147.4 K, +3.4%) |
| User cycles a request | 81.8-82.8 K | 75.8-79.8 K (median −6.5%) |
| User instructions a request | 120.7-121.3 K | 108.9-124.0 K (median 118.8 K, −1.8%) |
| Kernel cycles a request | 26.0-26.4 K | 25.8-27.4 K |

- User cycles a request don't overlap. The rate overlaps only through one run, 126.6
  K, in whose window the server's CPUs ran 13% fewer user cycles than in the others:
  the load, not the server, held it back. The other four runs are 142.9-150.7 K.
- The user cycles fell more than task 009's profile predicted, about 1%, while the
  instructions fell less than their spread. User IPC rose from 1.46-1.48 to 1.54-1.57. So
  most of the cycles come from how the code now runs, not from the calls removed.
- baseline-h3 doesn't change beyond its spread: 1.35-1.50 M requests a second against
  1.38-1.52 M, and 9.9-10.3 K user cycles a request against 9.8-10.6 K.

## Acceptance criteria

- [x] `quic_seal_all` with RFC 9001's vectors: `test/run_tests.py` 15/15 at -O0 and
      -O2; goose-http's `scripts/test.sh` with `H3=1` passes on its branch
- [x] Measured against `v0.0.8` on static-h3 and baseline-h3, alternated, with
      `perf stat`
- [x] The new API decided, then merged and released, or dropped: not merged
      (2026-12-12)
