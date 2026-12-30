# goose-tls

TLS for [Goose](https://github.com/aardappel/goose), on OpenSSL 3.0 or later. The
server's TLS 1.3 protocol and record layer are this package's own, written in Goose,
and call OpenSSL's libcrypto for every cryptographic primitive; this README calls it
the Goose server. The client is OpenSSL's libssl. Both use opaque handles, and a
connection takes bytes in and gives bytes out, so the program's event loop moves the
bytes. Its first user is
[goose-http](https://github.com/kaitk/goose-http), which serves HTTPS with it from its
`http.tls` module.

A server built on goose-tls is meant to be its own reverse proxy: one binary that gets
its certificates, terminates TLS, and serves, as well as running behind Caddy or nginx.
ACME itself, which gets and renews the certificates, is a package of its own on top of
goose-tls; the last four features below are what it needs from this one.

How it works is in [architecture](docs/architecture.md), the choices behind it in
[decisions](docs/decisions.md), and the plan in [tasks](tasks/README.md).

## Features

- **TLS 1.3 server**, the Goose server: EC P-256 or RSA keys, ALPN, and
  X25519MLKEM768, X25519, P-256, and P-384. libssl's server replaces it at build time
  with `GOOSE_TLS_SERVER=openssl`.
- **Session tickets**: stateless, with keys turned every two hours.
- **A context per connection**, chosen at the ClientHello, as for ACME's TLS-ALPN-01, or
  the connection refused there.
- **A table of contexts by name**, shared by a program's threads.
- **Certificates replaced while running**; open connections keep theirs.
- **QUIC** (RFC 9001): the server's handshake and packet protection, with key updates,
  for a QUIC written in the program, as goose-http's HTTP/3 is.
- **TLS 1.3 client** over libssl, which verifies the server, and takes TLS 1.2 only when
  the program asks.
- **Keys, signatures, and certificates for ACME.**

Tested against `openssl s_client`, curl, RFC 8448's traces, RFC 9001's packets, and
tlsfuzzer on Linux (OpenSSL 3.5.5) and macOS (3.6.5 and 4.0.3); the golden tests also
pass on Windows (3.6.5).

## Performance

goose-tls's two servers, per server connection, with session tickets on: the Goose
server, the default, and libssl's, the build option:

| | Goose server | libssl's server |
|---|---:|---:|
| Idle, 4,000 held | 2,917 B | 28,528 B |
| Handshake in flight, flight drained, 4,000 held | 3,806 B | 58,626 B |
| Server CPU, full handshake, two tickets sent | 632.3 µs | 723.7 µs |
| Server CPU, resumed handshake | 131.9 µs | 206.5 µs |
| Server CPU, json-like request | 2.23 µs | 3.35 µs |

Measured 2026-10-22 on a Ryzen 7 5800X3D, Ubuntu 26.04 in WSL2, OpenSSL 3.5.5, Goose
v2026.3, goose-tls `36b4b9b`: one process with in-memory OpenSSL clients,
X25519MLKEM768, RSA-2048, each figure the median of 5 interleaved runs pinned to one
CPU ([details](tasks/007-goose-server/README.md#the-servers-overhead-cut)). The RSA
signature is most of a full handshake on either server. Not yet measured: a server
under load over the network.

## Quick start

A program declares the package in its root file at a tag, and builds with CMake and
OpenSSL's headers and libraries installed ([development](docs/development.md#openssl)):

```goose
import std;
import tls from "github.com/kaitk/goose-tls@v0.0.13";

fn main() {
    let ctx, ok = tls::server_files("server.crt", "server.key", ["h2", "http/1.1"]);
    guard ok else { print("no context: ", tls::error_text()); exit(1); }
    // For each accepted socket: a connection, fed what the socket receives.
    let c = tls::accept(ctx);
    var buf: u8[16384] = [0; 16384];
    let n = recv_from_socket(buf);       // the program's own I/O
    tls::feed(c, buf[..n]);
    let r = tls::read(c, buf);           // plaintext, or a status
    if r > 0 { tls::write(c, buf[..r]); }
    var out: u8[16384] = [0; 16384];
    loop {
        let m = tls::drain(c, out);      // what to send back
        guard m > 0 else { break; }
        send_to_socket(out[..m]);
    }
    tls::free(c);
}
```

```sh
goose build server.goose
```

The tag `v0.0.13` has every feature above and the performance figures, and builds with
Goose `v2026.6`; QUIC's mode came in `v0.0.6`, `v0.0.8` fixes its key update and its
calls on a failed `quic_accept`'s connection, `v0.0.9` adds `quic_seal_all`, which
seals a flush's packets in one call, `v0.0.10` adds `seal`, which seals records
straight into the caller's buffer, `v0.0.11` adds `covers` and `not_after`, which
read a server certificate's names and expiry, `v0.0.12` adds the table of contexts,
`refuse`, and the tags for QUIC's Retry, and no longer cleans up OpenSSL at exit, and
`v0.0.13` adds `allow_tls12`, a client's TLS 1.2.
`v0.0.4` replaced libssl's server with the Goose server and removed kTLS's calls;
`v0.0.3` is the last release with both.

`test/tools/echo_server.goose` is a whole server, and `test/tools/client.goose` a whole
client, over blocking sockets of their own.

## API

All of it is in `tls.goose`, in the `tls` namespace.

| Function | Does |
|---|---|
| `server(chain, key, protocols) -> Context, bool` | A server context from PEM text: the leaf and any intermediates, its key, and the ALPN protocols in the server's order of preference |
| `server_files(chain_path, key_path, protocols) -> Context, bool` | The same, from PEM files |
| `client(protocols) -> Context, bool` | A client context that trusts OpenSSL's store of certificate authorities |
| `client_trusting(ca, protocols) -> Context, bool` | A client context that trusts only the certificates in `ca`, PEM text |
| `covers(ctx, host) -> bool` | Whether a server context's leaf certificate names `host`, a DNS name or an IP address, never by its subject's common name |
| `not_after(ctx) -> i64` | The leaf certificate's expiry, in Unix seconds; 0 for a client context or one it can't read |
| `share(ctx) -> Context` | Another reference to the context, for a thread that frees its own |
| `accept(ctx) -> Conn` | A server connection, before its handshake |
| `connect(ctx, host) -> Conn` | A client connection to `host`, which the server's certificate must name |
| `ok(ctx)`, `ok(c)`, `ok(k)`, `ok(t)` | Whether a context, a connection, a key, or a table was made |
| `free(ctx)`, `free(c)`, `free(k)`, `free(t)` | Frees one, once; connections keep their context alive |
| `feed(c, bytes) -> i64` | Takes bytes the socket received: all of them, or `FAILED` |
| `handshake(c) -> i64` | Advances the handshake: 0 once done, or `WANT_INPUT`, `HELLO`, `FAILED` |
| `read(c, buf) -> i64` | Plaintext into `buf`: its length, or `WANT_INPUT`, `CLOSED`, `FAILED` |
| `write(c, data) -> i64` | Encrypts all of `data`: its length, or `WANT_INPUT` before the handshake, `FAILED` |
| `drain(c, buf) -> i64` | Copies bytes to send into `buf`, and returns how many; 0 when none wait |
| `seal(c, data, out) -> i64` | `write` and `drain` in one: appends to `out` the bytes waiting, then `data` encrypted, and returns as `write` does; the Goose server encrypts straight into `out` |
| `pending(c) -> i64` | How many bytes wait for `drain` |
| `shutdown(c) -> i64` | Queues close_notify for `drain`: 0, or `FAILED` |
| `alpn(c)`, `version(c)`, `cipher(c)`, `group(c)` | The negotiated protocol, version, suite, and key exchange group; "" before the handshake |
| `use_groups(ctx, names) -> bool` | Sets the key exchange groups, such as `"X25519:P-256:P-384"`, before the context's first connection. Otherwise a server takes X25519MLKEM768 where libcrypto has it (3.5 or later), X25519, and P-256, and a client OpenSSL's default, X25519MLKEM768 first from 3.5 |
| `allow_tls12(ctx) -> bool` | Lets a client context also take TLS 1.2, with ephemeral ECDH and AEAD suites only, before its first connection; false for a server context |
| `peer_certificate(c)` | The peer's certificate as PEM; "" for none |
| `error_text()` | Why the last call on this thread failed, in OpenSSL's words |
| `library()` | The OpenSSL the program runs with |
| `choose_context(ctx) -> bool` | Makes the context's handshakes pause at the ClientHello, with `HELLO` |
| `server_name(c)` | The SNI name the client sent; "" for none |
| `offers(c, protocol) -> bool`, `protocols_offered(c)` | Whether the client offered a protocol in ALPN; the whole list, in its wire format |
| `use_context(c, ctx) -> bool` | Moves a connection paused at `HELLO` to another server context |
| `refuse(c)` | Ends a connection paused at `HELLO` with an `unrecognized_name` alert |
| `table() -> Table` | A table of server contexts by DNS name, which threads share |
| `set_certificate(t, name, ctx) -> bool`, `set_challenge(t, name, ctx) -> bool` | Sets a name's certificate or its TLS-ALPN-01 challenge, or clears it with a context that isn't ok; the table takes a reference of its own |
| `choose(t, c) -> bool` | Moves a connection paused at `HELLO` to the table's context for its SNI name: the challenge's if the client offers `acme-tls/1`, else the certificate's; false when there is none. `choose(t, c, name)` goes by `name` instead, as for a client that sent none |
| `run() { ... } -> Error[]` | Runs the key and certificate calls below: no error, or the `Error` one left with, OpenSSL's reason in its `message` |
| `key_generate(P256) -> Key`, `key_from_pem(pem) -> Key` | An EC P-256 key, new or from PEM |
| `key_pem(k)`, `public_xy(k)` | The key as PKCS#8 PEM; its public point, x then y, 32 bytes each |
| `sign_es256(k, data)` | An ES256 signature, the 64 bytes `r \|\| s` JWS takes |
| `csr(k, names)` | A certificate signing request for DNS names, as DER |
| `self_signed(k, names, days)` | A self-signed certificate, as PEM |
| `challenge_certificate(k, name, digest)` | TLS-ALPN-01's certificate, whose `acmeIdentifier` extension holds `digest`, the key authorization's SHA-256, as PEM |

The statuses are negative, so a count is never mistaken for one: `WANT_INPUT` (feed
more of what the socket gives), `CLOSED` (the peer sent close_notify), and `FAILED`
(drain any alert, close the socket, and free the connection). A context that chooses
per connection adds `HELLO` (read the ClientHello and choose); its steps are in
[architecture](docs/architecture.md#a-context-per-connection).

The key and certificate calls have no statuses: one that fails leaves through `return
... from tls::run`, so they run inside `tls::run`, or the program doesn't compile
([architecture](docs/architecture.md#keys-and-certificates)). SHA-256, for the key
authorization's digest, is [goose-hash](https://github.com/kaitk/goose-hash)'s.

A context speaks TLS 1.3 only, with `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`,
and `TLS_CHACHA20_POLY1305_SHA256`, chosen by the server in that order; a client's also
takes TLS 1.2 after `allow_tls12`. A server passes HttpArena's TLS checks: its served certificate, TLS 1.3 with an AEAD suite, ALPN, and no
obsolete protocol or weak cipher.

## Layout

```text
tls.goose            the package: namespace tls, the API over the shim
server.goose         the TLS 1.3 server: handshake, key schedule, records, tickets
hello.goose          the ClientHello's parser
wire.goose           TLS's wire format: a checked reader, and writers
tls.build            the sidecar: the shim is the CMake target goose_tls
CMakeLists.txt       builds the shim; GOOSE_TLS_SERVER=openssl picks libssl's server
cmake/openssl.cmake  finds OpenSSL
shim/server.c        the C under the Goose server: libcrypto's primitives, and memory
shim/tls.c           the C: libssl's API as handles, bytes, and status codes
shim/crypto.c        keys, signatures, and certificates for ACME
shim/table.c         the table of contexts by name that threads share
shim/tls.h           what the four share
fuzz/                libFuzzer targets for the server
test/                the tests by area, each a program with a golden file in
                     test/expected/, and check.goose, what they share
test/certs/          a self-signed RSA-2048 pair for the tests, valid until 2125, and a
                     key that matches no certificate (other.key)
test/hellos/         ClientHellos recorded from openssl s_client 4.0.3, offering TLS 1.2
                     only and TLS 1.3, each with ALPN h2 and http/1.1
test/tools/          the scripts' programs: a server and a client with sockets of their
                     own (net.c); crypto_files, which writes keys and certificates;
                     and covers, which reads a certificate's names and expiry
scripts/             goose.sh, and the test scripts
spikes/              the measurements behind the server's design
docs/                architecture, decisions, development setup, Goose findings
tasks/               task tracking (tasks/README.md)
```

## Pins

| What | Pin | Why |
|---|---|---|
| Goose compiler | `aardappel/goose` release `v2026.6` (`052dc6f`), which the scripts fetch ([setup](docs/development.md#set-up-the-goose-compiler)) | An official release builds the same on every platform; a commit is pinned only for a fix not yet released |
| OpenSSL | 3.0 or later: the system's on Linux, Homebrew's `openssl@3` on macOS ([development](docs/development.md#openssl)) | 3.0 is what HttpArena's base images ship ([decisions](docs/decisions.md)) |

Move the pin in its own commit, with the tests that still hold
([development](docs/development.md#move-the-pin)).

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the
[MIT license](LICENSE-MIT), at your option. Unless you state otherwise, any
contribution you submit for inclusion, as defined in the Apache-2.0 license, is
licensed the same way, without any additional terms or conditions.
