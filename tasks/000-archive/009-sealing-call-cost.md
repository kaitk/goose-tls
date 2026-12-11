# 009: The per-call cost of sealing records and QUIC packets

Status: done (2026-12-11). Nothing landed: neither change below cut instructions or
cycles per request beyond the runs' spread, so both were dropped, and so was a third
idea before measuring.

On HttpArena's static-h3, `tlsg_quic_seal` takes about 12.5% of the server's CPU
beside the bulk AES-GCM, and the 8gbit and json-tls profiles seal and open a record
per request. The question was whether the shim calls libcrypto more expensively than
it has to.

## Profile

Plod's HttpArena entry (Plod `d318840d`, goose-http `v0.6.1`, goose-tls `v0.0.8`),
built as its image builds it, plus `-g -fno-omit-frame-pointer`; the server on CPUs
0-3 with 4 workers, the load on CPUs 4-15, `perf record -g` (frame pointers) for 5 s.
Tiamat: AMD Ryzen 7 5800X3D, WSL2 kernel 6.18.58.1, Ubuntu 26.04's OpenSSL 3.5.5.

- static-h3's shape (h2load with HTTP/3, the 20 static URIs, `-c 64 -m 64 -t 4`):
  `tlsg_quic_seal` 12.5% inclusive, within it `EVP_EncryptUpdate` 6.3%,
  `EVP_EncryptFinal_ex` 2.2%, `EVP_CIPHER_CTX_ctrl` 1.9% (1.2% its own), and
  `EVP_CipherInit_ex2` 1.0%. libcrypto is 28% of samples in all.
- 8gbit's shape (wrk, `POST /echo` with 10 KB bodies, `-c 64`): libcrypto 27%, nearly
  all of it the bulk AES-GCM; `realloc` 0.4% and `malloc` 0.4%, so the queues' growth
  to the exact size costs little; `tlsg_clear_errors` 0.7%.
- json-tls's shape (wrk, json-tls's Lua script, `-c 256`): `tlsg_rec_seal` 2.9% and
  `tlsg_rec_open` 2.7% inclusive, `EVP_CIPHER_CTX_ctrl` 0.8%, `tlsg_clear_errors`
  0.7%.

The shim already keeps one keyed cipher context per direction and key, and changes
only the nonce per packet or record, so no key schedule is redone per call.
goose-http seals each flush with one `tls::write`, one record up to 16 KiB, so a
response isn't split into more records or sends than its size needs.

A microbenchmark of the per-packet calls (AES-128-GCM, 20-byte header, one core) put
the fixed cost at about 135 ns a packet beside the bulk: 350 ns for a 1,200-byte
packet, 145 ns for a 60-byte one. Taking the tag through `EVP_CIPHER_CTX_get_params`
and masking through `EVP_Cipher` cut that by 14 ns, 4%; `EVP_Cipher` for the AEAD as
well cut less, 9 ns.

## Tried and dropped

1. **A record's tag as a parameter**: `EVP_CIPHER_CTX_get_params` and `set_params` with
   `OSSL_CIPHER_PARAM_AEAD_TAG` in `tlsg_rec_seal` and `tlsg_rec_open`, in place of
   `EVP_CIPHER_CTX_ctrl`'s `GET_TAG` and `SET_TAG`. 15 lines of C.
2. **A QUIC packet's tag as a parameter, and the AES header protection mask through
   `EVP_Cipher`** in place of `EVP_EncryptUpdate`, in `tlsg_quic_seal`,
   `tlsg_quic_open`, and `hp_mask`. 6 lines on top of the first.
3. **Skipping `ERR_peek_error` in `tlsg_clear_errors`** on the read and write path,
   clearing the queue only where the server fails instead: rejected before
   measuring, since `tls::error_text` would then lose libcrypto's own reasons queued
   before the server's, a change in what it reports, for 0.7%.

Both builds passed `scripts/test.sh`, the RFC 9001 vectors among it. Per-request
figures from `perf stat` on the server, 5 s after a 3 s warm-up, the same load as the
profile, builds alternated, 3 passes each:

| Shape | Build | Instructions per request | Cycles per request |
| --- | --- | --- | --- |
| json-tls | `v0.0.8` | 63,554 / 63,476 / 63,409 | 55,769 / 51,156 / 50,553 |
| json-tls | change 1 | 63,554 / 63,345 / 63,579 | 53,905 / 51,469 / 51,296 |
| 8gbit | `v0.0.8` | 102,050 / 101,025 / 101,249 | 79,606 / 79,858 / 79,554 |
| 8gbit | change 1 | 102,083 / 102,058 / 101,541 | 80,513 / 79,351 / 79,527 |
| static-h3 | `v0.0.8` | 145,046 / 145,734 / 145,391 | 98,865 / 99,029 / 97,702 |
| static-h3 | change 1 | 145,441 / 144,706 / 145,662 | 97,626 / 97,798 / 98,823 |
| static-h3 | changes 1 and 2 | 145,702 / 144,665 / 145,591 | 98,652 / 99,656 / 99,176 |

No change moves instructions per request beyond the passes' spread, about 1%, and
cycles don't move either. HttpArena's runs weren't made, since their spread is wider
than this. What the profile charges to `EVP_CIPHER_CTX_ctrl` is the provider's
parameter call, which `get_params` makes too.

## What would cut it

The fixed cost is libcrypto's per-call path through EVP and the provider, which
these calls can't avoid. What remains:

- Sealing a flush's packets in one call, with their header protection masks in one
  AES-ECB call. This changes the API and goose-http's `h3_seal`, and task 008 chose one
  packet a call.
- An AES-GCM of the shim's own, which the [decisions](../../docs/decisions.md#quic) reject
  until a measurement shows libcrypto's is the cost.

## Acceptance criteria

- [x] Profile static-h3, json-tls, and 8gbit's shapes
- [x] Try the cheaper per-call uses of libcrypto, with tests passing
- [x] Measure each against `v0.0.8`, and keep only what beats the spread: none did
