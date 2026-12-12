# 010: A flush's QUIC packets sealed in one call

Status: done (2026-12-12), released in `v0.0.9`. Cancelled earlier the same day, when
the gain alone didn't justify a second public sealing API; reopened once that API was
approved (2026-12-12) if it beat the spread, which it did
([decision](../../docs/decisions.md#quic)).

Task 009 found that the fixed cost of sealing is libcrypto's per-call path, and named
sealing a flush's packets in one call as what would cut it. `tls::quic_seal_all(c, buf,
pkts)` seals each `QuicPacket` in place in `buf`, as `quic_seal` seals one. It makes
the AES header protection masks for a run of up to 64 packets under one key in a single
AES-ECB call. The AEAD still takes its calls a packet, since EVP has no multi-packet GCM,
and ChaCha20's masks keep a call a packet. goose-http's `h3.goose` queues a flush's
datagrams unsealed and seals them with one call before anything is sent (its task 067,
Rounds 5 and 11).

## Sealing from another buffer, tried and dropped (2026-12-12)

The reopened task also tried letting a packet's payload come in pieces from a second
buffer, so that goose-http could seal a stream's bytes from where they lie instead of
copying them into the datagram: a `QuicPiece { at, from, len }` list beside the
packets, each packet taking the next of them, and the AEAD run over the buffer's bytes
and the pieces in order. It sealed RFC 9001's vectors in place and from pieces, at -O0
and -O2. In the A/B below, run as a third build, it ran 122.4-122.6 K user instructions
a request on static-h3 against 118.1-123.8 K (median 118.4 K) for the same server
copying, and the same cycles (76.7-79.1 K against 76.0-80.0 K) and rate (146.6-151.2 K
against 148.2-150.1 K): the AEAD's extra update calls a packet cost more than the copy.
So the released call seals in place only.

## Measured (2026-12-12)

Plod's HttpArena entry (Plod `v0.5.19`) built twice: goose-http at `fef9b8bb` (its main)
with this package at `v0.0.8`, and goose-http with the change (`671be0d`) with this
package at the release's code (`fd0ed03`). Tiamat: AMD Ryzen 7 5800X3D, WSL2 kernel
6.18.58.1, Ubuntu 26.04. The server ran on CPUs 0-3 (4 workers, io_uring) and h2load-h3
directly on CPUs 4-15 with HttpArena's arguments (64 connections, `-m 64`, 64 threads).
Each run was 5 s of warm-up and then 10 s of load, which `perf stat -a -C 0-3` spanned;
counts are divided by the run's requests. The builds alternated over 5 rounds:

| | `v0.0.8` | `quic_seal_all` |
|---|---:|---:|
| static-h3 requests a second | 139.3-144.4 K (median 141.0 K) | 147.5-153.3 K (median 149.7 K, +6.2%) |
| static-h3 user cycles a request | 81.2-84.4 K (median 83.5 K) | 75.0-78.0 K (median 76.6 K, −8.2%) |
| static-h3 user instructions a request | 119.2-119.6 K (median 119.5 K) | 117.4-117.7 K (median 117.6 K, −1.6%) |
| baseline-h3 requests a second | 1.38-1.61 M (median 1.48 M) | 1.36-1.63 M (median 1.54 M) |
| baseline-h3 user cycles a request | 7.9-11.1 K (median 8.2 K) | 7.9-8.5 K (median 8.3 K) |

static-h3's rate, user cycles, and user instructions don't overlap. The cycles fall
more than the instructions, as in the first measurement on branch `quic-seal-all`
(−6.5% cycles, −1.8% instructions). baseline-h3 stays within its spread. Every request
succeeded; a compiler of other work ran beside rounds 2 and 5. The three-build run
before it, with the same server's copying build at a goose-tls commit that also took
pieces, gave static-h3 141.5 K against 148.9 K requests a second, and 84.2 K against
77.1 K user cycles a request.

## Acceptance criteria

- [x] `quic_seal_all` with RFC 9001's vectors: `test/run_tests.py` 15/15 at -O0 and
      -O2; goose-http's `test/run_tests.py`, `scripts/test-h3.sh` on both loops, and
      runs under `tc netem` loss pass on its branch
- [x] Measured against `v0.0.8` on static-h3 and baseline-h3, alternated, with
      `perf stat`
- [x] The new API decided, then merged and released: `v0.0.9` (2026-12-12)
