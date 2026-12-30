// TLS for a server and a client, and the keys and certificates an ACME client
// needs (shim/crypto.c). A server's connections run the TLS 1.3 server in
// server.goose, over libcrypto (shim/server.c), or, when the package's C was
// configured for it, libssl's (shim/tls.c), as a client's always do. The
// package does no I/O: the program reads from its socket and feeds the bytes
// to a connection, and sends what it drains from it. The byte flow and its
// states are in docs/architecture.md.
//
//   let ctx, ok = tls::server_files("server.crt", "server.key", ["http/1.1"]);
//   let c = tls::accept(ctx);                 // for each accepted socket
//   tls::feed(c, received);                   // bytes the socket gave
//   let n = tls::read(c, plain);              // plaintext, or a status
//   tls::write(c, response);
//   let m = tls::drain(c, out);               // bytes for the socket
//
// A Context, a Conn, a Key, and a Table are handles to objects in C: flat, so
// they cross queues and thread_spawn, and freed only by tls::free. Free each
// once and don't use it after: the handle is the object's address, with bit 0
// set for the Goose server's. A Context or a Table is safe to use from several
// threads at once, and share gives each thread a reference of its own to a
// Context to free; a Conn or a Key is used from one thread at a time.
namespace tls;

import std;
import os;
import .wire;
import .hello;
import .server;

// Whether a handle is the Goose server's rather than libssl's.
fn ours(id: i64) -> bool { (id & 1) != 0 }

// A server's or a client's configuration: for a server, the certificate chain
// and key; for a client, the certificates it trusts; and the protocol
// versions and suites, and the ALPN protocols. Connections take a reference
// to it, so freeing it, or replacing it with a new one for new connections,
// leaves open connections as they are.
struct Context { id: i64 = 0 }

// One TLS connection's state, over the bytes of one socket.
struct Conn { id: i64 = 0 }

// An EC P-256 private key, for ACME: an account key that signs JWS, or a
// certificate's key.
struct Key { id: i64 = 0 }

// Server contexts by DNS name, for choose, shared by every thread that has
// the handle: any may set and choose at once. Each name has two slots, a
// certificate's and a TLS-ALPN-01 challenge's.
struct Table { id: i64 = 0 }

// What read, write, handshake, and feed return in place of a count.
//
// WANT_INPUT: the connection needs more bytes from the peer. Send what drain
// gives, feed what the socket gives next, and call again.
let WANT_INPUT = -1;
// CLOSED: the peer sent close_notify. Drain, then close the socket.
let CLOSED = -2;
// FAILED: a protocol error, or the peer broke off. Drain (an alert may be
// waiting), close the socket, and free the connection; error_text says why.
let FAILED = -3;
// HELLO, from handshake or read on a connection whose context was given to
// choose_context: the ClientHello came, and the handshake waits for the
// program. Read server_name and offers, call use_context to move the
// connection to another context, or choose to move it to a Table's, or
// neither, to keep this one, and call handshake again; or end it with refuse.
let HELLO = -6;

extern fn server_new_c(chain: const u8[:], key: const u8[:], alpn: const u8[:]) -> i64 = "tls_server_new";
extern fn context_free_c(id: i64) = "tls_context_free";
extern fn accept_c(ctx: i64) -> i64 = "tls_accept";
extern fn conn_free_c(id: i64) = "tls_conn_free";
extern fn feed_c(id: i64, data: const u8[:]) -> i64 = "tls_feed";
extern fn pending_c(id: i64) -> i64 = "tls_pending";
extern fn drain_c(id: i64, buf: u8[:]) -> i64 = "tls_drain";
extern fn handshake_c(id: i64) -> i64 = "tls_handshake";
extern fn read_c(id: i64, buf: u8[:]) -> i64 = "tls_read";
extern fn write_c(id: i64, data: const u8[:]) -> i64 = "tls_write";
extern fn shutdown_c(id: i64) -> i64 = "tls_shutdown";
extern fn alpn_c(id: i64, out: u8[>..]&) = "tls_alpn_selected";
extern fn version_c(id: i64, out: u8[>..]&) = "tls_version";
extern fn cipher_c(id: i64, out: u8[>..]&) = "tls_cipher";
extern fn group_c(id: i64, out: u8[>..]&) = "tls_group";
extern fn use_groups_c(ctx: i64, names: const u8[:]) -> bool = "tls_use_groups";
extern fn allow_tls12_c(ctx: i64) -> bool = "tls_allow_tls12";
extern fn error_text_c(out: u8[>..]&) = "tls_error_text";
extern fn library_c(out: u8[>..]&) = "tls_library";
extern fn client_new_c(ca: const u8[:], system: bool, alpn: const u8[:]) -> i64 = "tls_client_new";
extern fn share_c(ctx: i64) -> i64 = "tls_context_share";
extern fn connect_c(ctx: i64, host: const u8[:]) -> i64 = "tls_connect";
extern fn choose_enable_c(ctx: i64) -> bool = "tls_choose_enable";
extern fn use_context_c(id: i64, ctx: i64) -> bool = "tls_use_context";
extern fn refuse_c(id: i64) = "tls_refuse";
extern fn table_new_c() -> i64 = "tls_table_new";
extern fn table_free_c(id: i64) = "tls_table_free";
extern fn table_set_c(id: i64, slot: i64, name: const u8[:], ctx: i64) -> bool = "tls_table_set";
extern fn table_get_c(id: i64, slot: i64, name: const u8[:]) -> i64 = "tls_table_get";
extern fn server_name_c(id: i64, out: u8[>..]&) = "tls_server_name";
extern fn offered_c(id: i64, out: u8[>..]&) = "tls_offered";
extern fn peer_certificate_c(id: i64, out: u8[>..]&) = "tls_peer_certificate";
extern fn ctx_leaf_c(ctx: i64, out: u8[>..]&) = "tls_ctx_leaf";
extern fn cert_covers_c(der: const u8[:], host: const u8[:]) -> bool = "tls_cert_covers";
extern fn cert_not_after_c(der: const u8[:]) -> i64 = "tls_cert_not_after";
extern fn key_generate_c() -> i64 = "tls_key_generate";
extern fn key_from_pem_c(pem: const u8[:]) -> i64 = "tls_key_from_pem";
extern fn key_free_c(id: i64) = "tls_key_free";
extern fn key_pem_c(id: i64, out: u8[>..]&) -> bool = "tls_key_pem";
extern fn key_public_c(id: i64, out: u8[>..]&) -> bool = "tls_key_public";
extern fn sign_es256_c(id: i64, data: const u8[:], out: u8[>..]&) -> bool = "tls_sign_es256";
extern fn csr_c(id: i64, names: const u8[:], out: u8[>..]&) -> bool = "tls_csr";
extern fn self_signed_c(id: i64, names: const u8[:], days: i64, acme: const u8[:], out: u8[>..]&) -> bool = "tls_self_signed";

// Appends each of items to out as a length byte and the item, the wire format
// of an ALPN list: false when one is empty or longer than max bytes.
fn wire(items: const u8[:][:], max: i64, out: u8[>..]&) -> bool {
    for p in items {
        guard p.len > 0 && p.len <= max else { return false; }
        out.push(p.len as u8);
        out.append(p);
    }
    return true;
}

// A server context from PEM text: chain holds the leaf certificate, then any
// intermediates; key the leaf's private key. protocols are the ALPN names the
// server speaks, in its order of preference; a client that offers ALPN but
// none of them fails with no_application_protocol (RFC 7301, section 3.2),
// and one that offers no ALPN still connects. "h3" is for QUIC (quic_accept):
// a TCP client that offers it gets the next it shares. TLS 1.3 only, with
// TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, and
// TLS_CHACHA20_POLY1305_SHA256, chosen in that order. False when the PEM
// doesn't parse, the key doesn't match the leaf, the key is neither EC P-256
// nor RSA of 2048 bits or more, or a protocol name is empty or longer than
// 255 bytes; error_text says which.
fn server(chain: const u8[:], key: const u8[:], protocols: const u8[:][:]) -> Context, bool {
    var alpn: u8[>..] = [];
    guard wire(protocols, 255, alpn) else { return Context { .. }, false; }
    if g_backend() == 1 {
        // libssl's server has no QUIC, whose alone h3 is (negotiate). A list
        // of nothing else stays, since an empty one would take any client.
        var tcp: u8[>..] = [];
        for p in protocols { if p != "h3" { wire([p], 255, tcp); } }
        let id = server_new_c(chain, key, if tcp.len > 0 { tcp[..] } else { alpn[..] });
        return Context { id: id }, id != 0;
    }
    let id = g_ctx_new(chain, key);
    guard id != 0 && g_ctx_set_alpn(id, alpn) else {
        g_ctx_free(id);
        return Context { .. }, false;
    }
    return Context { id: id }, true;
}

// A client context that trusts the system's certificate authorities:
// OpenSSL's default store, which SSL_CERT_FILE and SSL_CERT_DIR override
// (docs/architecture.md, "Client TLS"). protocols are the ALPN names it
// offers, in its order of preference. TLS 1.3 only, with the same suites as
// a server, unless allow_tls12 is called on it. False when a protocol name is
// empty or longer than 255 bytes.
fn client(protocols: const u8[:][:]) -> Context, bool {
    var alpn: u8[>..] = [];
    guard wire(protocols, 255, alpn) else { return Context { .. }, false; }
    let id = client_new_c("", true, alpn);
    return Context { id: id }, id != 0;
}

// client, trusting only the certificates in ca, PEM text: a CA bundle, or a
// server's own self-signed certificate. False also when ca holds none.
fn client_trusting(ca: const u8[:], protocols: const u8[:][:]) -> Context, bool {
    var alpn: u8[>..] = [];
    guard wire(protocols, 255, alpn) else { return Context { .. }, false; }
    let id = client_new_c(ca, false, alpn);
    return Context { id: id }, id != 0;
}

// Another reference to ctx, the same context, which its holder frees with
// free(ctx) on its own: for each thread that keeps the context, so that
// whichever frees last frees it. Atomic, so any thread can share or free while
// others accept from it. Not ok when ctx isn't.
fn share(ctx: Context) -> Context {
    Context { id: if ours(ctx.id) { g_ctx_share(ctx.id) } else { share_c(ctx.id) } }
}

// Sets the key exchange groups the connections of ctx offer or accept, in
// order of preference: OpenSSL's names joined by ':', such as
// "X25519:P-256:P-384". Without it a server context takes X25519MLKEM768
// where libcrypto has it (OpenSSL 3.5 or later), X25519, and P-256, and a
// client context, or libssl's server, OpenSSL's default, which from 3.5 puts
// X25519MLKEM768 first too: a hybrid that also protects the keys against a
// later quantum computer. False, with ctx unchanged, when a name is unknown.
// Call it before ctx accepts or connects.
fn use_groups(ctx: Context, names: const u8[:]) -> bool {
    if ours(ctx.id) { return s_use_groups(ctx.id, names); }
    return use_groups_c(ctx.id, names);
}

// Lets the connections of ctx, a client context, take TLS 1.2 from a server
// without 1.3, which they still prefer: for servers a program can't choose,
// such as mail servers. Only with ephemeral ECDH and AES-GCM or
// ChaCha20-Poly1305, and without renegotiation; the certificate is verified
// as in 1.3. False for a server context, which stays at 1.3. Call it before
// ctx connects.
fn allow_tls12(ctx: Context) -> bool { !ours(ctx.id) && allow_tls12_c(ctx.id) }

// server, with the chain and key read from PEM files. False also when a file
// can't be read.
fn server_files(chain_path: const u8[:], key_path: const u8[:], protocols: const u8[:][:]) -> Context, bool {
    var chain: u8[>..] = [];
    guard read_file(chain_path, chain) else { return Context { .. }, false; }
    var key: u8[>..] = [];
    guard read_file(key_path, key) else { return Context { .. }, false; }
    return server(chain, key, protocols);
}

// A server context's leaf certificate, as DER; empty for a client context.
fn leaf(ctx: Context) -> u8[>..] {
    var der: u8[>..] = [];
    if !ours(ctx.id) {
        ctx_leaf_c(ctx.id, der);
        return der;
    }
    var chain: u8[>..] = [];
    g_ctx_chain(ctx.id, chain);
    var r = reader(chain);
    der.append(vec24(chain, r));
    return der;
}

// Whether the leaf certificate of ctx, a server context, names host, with one
// trailing dot or none: an IPv4 address in dotted decimal or an IPv6 address,
// written without brackets, must be one of its IP addresses, byte for byte
// (127.1 and ::ffff:127.0.0.1 aren't 127.0.0.1, though a browser may read
// them so); a DNS name, without case, one of its DNS names, where a wildcard
// is a whole left-most label that covers one label, as in *.example.com, and
// needs two labels after it. The subject's common name never counts, as
// browsers have it. Stricter than connect, which takes no trailing dot and
// falls back to the common name when the certificate has no DNS name. False
// for a client context, and for a host that is empty, longer than 255 bytes,
// starts with a dot, or holds a NUL. It parses the certificate each call: for
// a program's checks of a context it made, not per connection.
fn covers(ctx: Context, host: const u8[:]) -> bool { cert_covers_c(leaf(ctx), host) }

// The leaf certificate's notAfter, the last second it is valid, in Unix
// seconds; 0 for a client context or a time that can't be read, and also for
// a notAfter of the epoch itself, 1970-01-01T00:00:00Z, long passed anyway.
fn not_after(ctx: Context) -> i64 { cert_not_after_c(leaf(ctx)) }

// A new server connection, before its handshake; check ok(c).
fn accept(ctx: Context) -> Conn {
    Conn { id: if ours(ctx.id) { s_accept(ctx.id) } else { accept_c(ctx.id) } }
}

// A new client connection from a client context to host, a DNS name or an IP
// address, before its handshake; check ok(c). The server's certificate must
// name host, and a DNS name is sent in SNI. The client speaks first: call
// handshake and drain before feeding anything.
fn connect(ctx: Context, host: const u8[:]) -> Conn {
    guard !ours(ctx.id) else { return Conn { .. }; }
    return Conn { id: connect_c(ctx.id, host) };
}

fn ok(ctx: Context) -> bool { ctx.id != 0 }
fn ok(c: Conn) -> bool { c.id != 0 }

fn free(ctx: Context) {
    if ours(ctx.id) { g_ctx_free(ctx.id); } else { context_free_c(ctx.id); }
}

fn free(c: Conn) {
    if ours(c.id) { g_conn_free(c.id); } else { conn_free_c(c.id); }
}

// A context chosen per connection (docs/architecture.md, "A context per
// connection").

// Makes each handshake of the connections ctx accepts from now on pause after
// the ClientHello, where handshake and read return HELLO. Call it before ctx
// accepts its first connection. False when ctx isn't.
fn choose_context(ctx: Context) -> bool {
    guard ours(ctx.id) else { return choose_enable_c(ctx.id); }
    g_ctx_set_choose(ctx.id);
    return true;
}

// Moves a connection paused at HELLO to ctx, another server context, whose
// certificate, key, and ALPN protocols it then answers with; the next
// handshake call goes on from there. The connection holds its own reference
// to ctx. False when the connection isn't paused at HELLO.
fn use_context(c: Conn, ctx: Context) -> bool {
    guard ours(c.id) == ours(ctx.id) else { return false; }
    if ours(c.id) { return s_use_context(c.id, ctx.id); }
    return use_context_c(c.id, ctx.id);
}

// Ends a connection paused at HELLO with a fatal unrecognized_name alert, such
// as when choose finds nothing for it: drain gives the alert, or over QUIC
// quic_alert does, 112; and the next handshake, read, or quic_crypto returns
// FAILED, with the reason in error_text. Does nothing to any other
// connection.
fn refuse(c: Conn) {
    if ours(c.id) { s_refuse(c.id); } else { refuse_c(c.id); }
}

// A table of contexts by name (docs/architecture.md, "A table of names").

// A Table's slots, as C is given them.
let SLOT_CERTIFICATE = 0;
let SLOT_CHALLENGE = 1;

// A new, empty table; check ok(t).
fn table() -> Table { Table { id: table_new_c() } }

fn ok(t: Table) -> bool { t.id != 0 }

// Frees the table and its references to contexts, once no thread uses it;
// connections keep theirs.
fn free(t: Table) { table_free_c(t.id); }

// Sets the context choose gives a client that sends name in SNI, matched
// without ASCII case and without one trailing dot. The table takes a
// reference of its own to ctx, a server context, and releases that of the
// one it replaces, which open connections keep. A ctx that isn't ok clears
// the slot. A wildcard has no meaning here: set each name. False, with the
// slot as it was, when the name is empty or longer than 255 bytes without
// its dot, ctx is a client's, or memory runs out; error_text says which.
fn set_certificate(t: Table, name: const u8[:], ctx: Context) -> bool {
    table_set_c(t.id, SLOT_CERTIFICATE, name, ctx.id)
}

// set_certificate, for the context that answers name's TLS-ALPN-01 challenge
// (challenge_certificate): the one choose gives a client that offers
// "acme-tls/1".
fn set_challenge(t: Table, name: const u8[:], ctx: Context) -> bool {
    table_set_c(t.id, SLOT_CHALLENGE, name, ctx.id)
}

// Moves a connection paused at HELLO, as use_context does, to the context t
// has for its SNI name: the challenge's if the client offers "acme-tls/1",
// else the certificate's, and never one in place of the other. False, with
// the connection as it was, when the client sent no name, that slot isn't
// set, or the connection isn't paused.
fn choose(t: Table, c: Conn) -> bool { choose(t, c, server_name(c)) }

// choose, for name in place of the client's, as for a client that sent none.
fn choose(t: Table, c: Conn, name: const u8[:]) -> bool {
    let slot = if offers(c, "acme-tls/1") { SLOT_CHALLENGE } else { SLOT_CERTIFICATE };
    let ctx = Context { id: table_get_c(t.id, slot, name) };
    guard ok(ctx) else { return false; }
    let moved = use_context(c, ctx);
    free(ctx);
    return moved;
}

// The host name the client sent in SNI, or "" for none.
fn server_name(c: Conn) -> u8[>..] {
    var s: u8[>..] = [];
    if ours(c.id) { g_sni(c.id, s); } else { server_name_c(c.id, s); }
    return s;
}

// The ALPN protocols the client offered, in its wire format: each a length
// byte and the name, in the client's order. Empty when it offered none, or
// when the connection's context isn't one choose_context was given.
fn protocols_offered(c: Conn) -> u8[>..] {
    var s: u8[>..] = [];
    if ours(c.id) { s_offered(c.id, s); } else { offered_c(c.id, s); }
    return s;
}

// Whether the client offered protocol in ALPN, as protocols_offered gives the
// list.
fn offers(c: Conn, protocol: const u8[:]) -> bool {
    let list = protocols_offered(c);
    var i = 0;
    while i < list.len {
        let n = list[i] as i64;
        guard i + 1 + n <= list.len else { return false; }
        if list[i + 1..i + 1 + n] == protocol { return true; }
        i += 1 + n;
    }
    return false;
}

// The peer's certificate, its leaf, as PEM once the handshake has it; "" when
// there is none, such as from a client that sent none.
fn peer_certificate(c: Conn) -> u8[>..] {
    var s: u8[>..] = [];
    if !ours(c.id) { peer_certificate_c(c.id, s); }
    return s;
}

// Hands the connection bytes the socket received. Takes all of them: returns
// data.len, or FAILED.
fn feed(c: Conn, data: const u8[:]) -> i64 {
    if ours(c.id) { return s_feed(c.id, data); }
    return feed_c(c.id, data);
}

// How many bytes wait for drain.
fn pending(c: Conn) -> i64 {
    if ours(c.id) { return g_pending(c.id); }
    return pending_c(c.id);
}

// Moves up to buf.len of the bytes waiting to be sent into buf, and returns
// how many. A handshake, a write, a shutdown, or a failure can leave bytes
// waiting; drain until it returns 0.
fn drain(c: Conn, buf: u8[:]) -> i64 {
    if ours(c.id) { return g_drain(c.id, buf); }
    return drain_c(c.id, buf);
}

// Advances the handshake with what was fed: 0 once it is done, else
// WANT_INPUT, HELLO, or FAILED. A read finishes the handshake too; this is
// for a program that wants the ALPN protocol before the first byte of
// plaintext. A client calls it first, to make its ClientHello.
fn handshake(c: Conn) -> i64 {
    if ours(c.id) { return s_handshake(c.id); }
    return handshake_c(c.id);
}

// Decrypts what was fed into buf: the count, more than 0, or WANT_INPUT,
// CLOSED, or FAILED. Call it until it returns WANT_INPUT: one call reads at
// most one record.
fn read(c: Conn, buf: u8[:]) -> i64 {
    if ours(c.id) { return s_read(c.id, buf); }
    return read_c(c.id, buf);
}

// Encrypts all of data into bytes waiting for drain: data.len, or WANT_INPUT
// before the handshake is done, or FAILED.
fn write(c: Conn, data: const u8[:]) -> i64 {
    if ours(c.id) { return s_write(c.id, data); }
    return write_c(c.id, data);
}

// write and drain in one: appends to out the bytes waiting to be sent, then
// data encrypted, as write returns, so that out ends with every byte waiting.
// The Goose server encrypts the records straight into out, where write and
// drain would copy them through the connection; with no data, it's a drain
// of everything into out.
fn seal(c: Conn, data: const u8[:], out: u8[>..]&) -> i64 {
    if ours(c.id) { return s_seal(c.id, data, out); }
    let r = if data.len > 0 { write_c(c.id, data) } else { 0 };
    loop {
        let p = pending_c(c.id);
        guard p > 0 else { break; }
        let end = out.len;
        out.resize(end + p, 0);
        let n = drain_c(c.id, out[end..]);
        out.resize(end + max(n, 0), 0);
        guard n > 0 else { break; }
    }
    return r;
}

// Queues close_notify for drain: 0, or FAILED.
fn shutdown(c: Conn) -> i64 {
    if ours(c.id) { return s_shutdown(c.id); }
    return shutdown_c(c.id);
}

// The protocol ALPN chose, or "" for none.
fn alpn(c: Conn) -> u8[>..] {
    var s: u8[>..] = [];
    if ours(c.id) { s_alpn(c.id, s); } else { alpn_c(c.id, s); }
    return s;
}

// QUIC (RFC 9001, docs/architecture.md, "QUIC"): the handshake of a QUIC
// connection, whose messages travel in CRYPTO frames at an encryption level,
// and the protection of its packets. The program parses and builds the
// packets; this package keeps the keys and seals, opens, and masks packets
// in place. The Goose server only: with libssl's server, quic_accept fails.

// Encryption levels, and the keys each names: the 1-RTT keys of the current
// phase, the next (made by quic_next, for a key update), and the previous
// (after quic_rotate, for late packets).
let QUIC_INITIAL = 0;
let QUIC_HANDSHAKE = 2;
let QUIC_APP = 3;
let QUIC_NEXT = 4;
let QUIC_PREV = 5;

// A new QUIC server connection for a client's first Initial packet: dcid is
// that packet's Destination Connection ID, from which the Initial keys come,
// and params the server's transport parameters, encoded (RFC 9000, section
// 18), which EncryptedExtensions carries. Check ok(c). ctx's ALPN protocols
// must hold the one the client offers.
fn quic_accept(ctx: Context, dcid: const u8[:], params: const u8[:]) -> Conn {
    guard ours(ctx.id) else { return Conn { .. }; }
    return Conn { id: s_quic_accept(ctx.id, dcid, params) };
}

// Hands the handshake CRYPTO data that arrived at level, in order and once,
// and advances it: 0 once it is done, WANT_INPUT, HELLO (as handshake
// returns it), or FAILED, when quic_alert gives the alert for the
// CONNECTION_CLOSE, 0x100 plus it. After HELLO, call it again with no data.
fn quic_crypto(c: Conn, level: i64, data: const u8[:]) -> i64 {
    guard ours(c.id) else { return FAILED; }
    return s_quic_crypto(c.id, level, data);
}

// Moves the next handshake message the server sends onto out, for CRYPTO
// frames: its level, or -1 when none waits. Take until -1 after each
// quic_crypto.
fn quic_take(c: Conn, out: u8[>..]&) -> i64 {
    guard ours(c.id) else { return -1; }
    return g_quic_take(c.id, out);
}

// The alert a FAILED handshake ended with.
fn quic_alert(c: Conn) -> i64 {
    guard ours(c.id) else { return 0; }
    return s_quic_alert(c.id);
}

// The client's transport parameters, encoded, once its ClientHello is in.
fn quic_peer_params(c: Conn) -> u8[>..] {
    var s: u8[>..] = [];
    if ours(c.id) { g_quic_params(c.id, 1, s); }
    return s;
}

// Whether there are keys to read packets of key with: Initial's until
// quic_drop, Handshake's and 1-RTT's once the handshake has made them.
fn quic_has(c: Conn, key: i64) -> bool { ours(c.id) && g_quic_has(c.id, key, false) }

// Whether there are keys to seal packets of key with: 1-RTT's come once the
// server's flight is out, before the client's Finished gives those to read.
fn quic_can_seal(c: Conn, key: i64) -> bool { ours(c.id) && g_quic_has(c.id, key, true) }

// Seals a packet in place under key's write keys (RFC 9001, sections 5.3 and
// 5.4). pkt is the whole packet: hdr_len bytes of header, which end in the
// packet number's pn_len bytes, then the payload, then 16 bytes for the tag.
// The packet number and payload together are at least 4 bytes, which padding
// makes up.
fn quic_seal(c: Conn, key: i64, pkt: u8[:], hdr_len: i64, pn_len: i64, pn: i64) -> bool {
    ours(c.id) && g_quic_seal(c.id, key, pkt, hdr_len, pn_len, pn) == 0
}

// A packet for quic_seal_all, laid out in its buffer as quic_seal takes one:
// len bytes from at, the tag's 16 among them, of which the first hdr_len are
// its header, ending in the packet number pn's pn_len bytes; to seal under
// key.
struct QuicPacket { at: i64 = 0, len: i64 = 0, hdr_len: i64 = 0, pn_len: i64 = 0, pn: i64 = 0, key: i64 = 0 }

// Seals each of pkts in place in buf, as quic_seal seals one, in one call,
// which makes their header protection masks together. False when one
// doesn't seal; which did is then unknown, so none should go.
fn quic_seal_all(c: Conn, buf: u8[:], pkts: const QuicPacket[:]) -> bool {
    ours(c.id) && g_quic_seal_all(c.id, buf, pkts) == 0
}

// Removes header protection in place from a received packet, all of pkt,
// whose packet number starts at pn_at: its first byte, unmasked, which gives
// the packet number's length and the key phase; or -1 when the packet is
// too short to sample or key has no keys.
fn quic_unprotect(c: Conn, key: i64, pkt: u8[:], pn_at: i64) -> i64 {
    guard ours(c.id) else { return -1; }
    return g_quic_unprotect(c.id, key, pkt, pn_at);
}

// Opens a packet in place once its header protection is off: hdr_len bytes
// of header, then the payload and its tag, to pkt's end, under key's read
// keys and the full packet number pn. The payload's length, from hdr_len,
// or -1 when it doesn't authenticate.
fn quic_open(c: Conn, key: i64, pkt: u8[:], hdr_len: i64, pn: i64) -> i64 {
    guard ours(c.id) else { return -1; }
    return g_quic_open(c.id, key, pkt, hdr_len, pn);
}

// Makes the next key phase's keys each way, QUIC_NEXT, unless they are there
// (RFC 9001, section 6).
fn quic_next(c: Conn) -> bool { ours(c.id) && g_quic_next(c.id) }

// Moves to the next phase: QUIC_NEXT's keys become QUIC_APP's, and QUIC_APP's
// read keys QUIC_PREV's.
fn quic_rotate(c: Conn) -> bool { ours(c.id) && g_quic_rotate(c.id) }

// Discards key's keys: Initial's and Handshake's once the handshake no
// longer needs them, and QUIC_PREV's once late packets stop.
fn quic_drop(c: Conn, key: i64) {
    if ours(c.id) { g_quic_drop(c.id, key); }
}

// Appends to pkt, a whole Retry packet but for it, the Retry Integrity Tag
// (RFC 9001, section 5.8), 16 bytes: odcid is the Destination Connection ID
// of the Initial it answers. False, with pkt as it was, when odcid is longer
// than a Connection ID can be.
fn quic_retry_tag(odcid: const u8[:], pkt: u8[>..]&) -> bool {
    let end = pkt.len;
    pkt.resize(end + 16, 0);
    guard g_quic_retry_tag(odcid, pkt) else {
        pkt.resize(end, 0);
        return false;
    }
    return true;
}

// Appends to out the 16-byte tag of data under key, 32 random bytes the
// program keeps, for an address validation token (RFC 9000, section 8.1.4).
// The program chooses what data holds: the token's own bytes, and what it is
// valid for, such as the client's address. False, with out as it was, when key
// has another length.
fn quic_token_tag(key: const u8[:], data: const u8[:], out: u8[>..]&) -> bool {
    let at = out.len;
    out.resize(at + 16, 0);
    guard g_quic_token_make(key, data, out[at..]) else {
        out.resize(at, 0);
        return false;
    }
    return true;
}

// Whether tag is quic_token_tag's of data under key, compared in constant
// time.
fn quic_token_ok(key: const u8[:], data: const u8[:], tag: const u8[:]) -> bool { g_quic_token_check(key, data, tag) }

// The version once the handshake is done, "TLSv1.3"; "" before.
fn version(c: Conn) -> u8[>..] {
    var s: u8[>..] = [];
    if ours(c.id) { s_version(c.id, s); } else { version_c(c.id, s); }
    return s;
}

// The cipher suite once the handshake is done, such as
// "TLS_AES_128_GCM_SHA256"; "" before.
fn cipher(c: Conn) -> u8[>..] {
    var s: u8[>..] = [];
    if ours(c.id) { s_cipher(c.id, s); } else { cipher_c(c.id, s); }
    return s;
}

// The key exchange group once the handshake is done, in OpenSSL's spelling,
// such as "X25519MLKEM768", "x25519", or "secp256r1"; "" before.
fn group(c: Conn) -> u8[>..] {
    var s: u8[>..] = [];
    if ours(c.id) { s_group(c.id, s); } else { group_c(c.id, s); }
    return s;
}

// Why the last call on this thread failed, in OpenSSL's words, one reason a
// line; "" when it gave none. Reading clears them.
fn error_text() -> u8[>..] {
    var s: u8[>..] = [];
    error_text_c(s);
    return s;
}

// The OpenSSL the program runs with, such as "OpenSSL 3.0.13 30 Jan 2024".
fn library() -> u8[>..] {
    var s: u8[>..] = [];
    library_c(s);
    return s;
}

// Keys and certificates for an ACME client, which then needs no C of its own
// (docs/architecture.md, "Keys and certificates"). names, in csr and
// self_signed, are DNS names, each 1 to 255 bytes.
//
// A call that fails leaves through `return ... from tls::run`, with OpenSSL's
// reason, so each one runs inside run, or the program doesn't compile:
//
//   let failed = tls::run() {
//       let k = tls::key_generate(tls::P256);
//       csr = tls::csr(k, ["example.com"]);
//       tls::free(k);
//   };
//   for e in failed { print(e.message); }
//
// Each of them has an untyped parameter, so that it is compiled only where a
// program calls it: a fully typed one is checked as a caller of fail outside
// run, by `goose check` of this file and by `goose run` of any program that
// imports it, and rejected (docs/goose-findings.md). ok, free, and the
// connection calls never leave this way.

// The curve key_generate takes: the only one, for ES256.
let P256 = "P-256";

// Why a key or certificate call failed: OpenSSL's reasons, one a line, as
// error_text gives them, or the package's own.
struct Error { message: u8[] }

// Runs F, and returns an empty array when it returned, or the error that a
// call inside it failed with. F's results are discarded; it writes what it
// makes into variables of the caller's. The innermost run catches.
fn run<F>() -> Error[] {
    F();
    return [];
}

// Leaves the innermost run with an Error of message, and OpenSSL's reasons
// after it when it gave any.
fn fail(message) {
    let reasons = error_text();
    let text: u8[>..] = if reasons.len > 0 { str(message, ": ", trim_end(reasons)) } else { str(message) };
    return [Error { message: text }] from run;
}

// A new key on curve, which must be P256, an EC P-256 key.
fn key_generate(curve) -> Key {
    if curve != P256 { fail(str("key_generate: the curve must be ", P256, ", not ", curve)); }
    let id = key_generate_c();
    if id == 0 { fail("key_generate"); }
    return Key { id: id };
}

// An EC P-256 private key from PEM, PKCS#8 or SEC 1's "EC PRIVATE KEY". Fails
// for any other kind of key, or text that holds none.
fn key_from_pem(pem) -> Key {
    let id = key_from_pem_c(pem);
    if id == 0 { fail("key_from_pem"); }
    return Key { id: id };
}

fn ok(k: Key) -> bool { k.id != 0 }
fn free(k: Key) { key_free_c(k.id); }

// The private key as unencrypted PKCS#8 PEM, which key_from_pem and server
// read.
fn key_pem(k) -> u8[>..] {
    var s: u8[>..] = [];
    if !key_pem_c(k.id, s) { fail("key_pem"); }
    return s;
}

// The public key's coordinates, x then y, 32 bytes each, big-endian: a JWK's
// "x" and "y" before base64url (RFC 7518, section 6.2.1).
fn public_xy(k) -> u8[>..] {
    var s: u8[>..] = [];
    if !key_public_c(k.id, s) { fail("public_xy"); }
    return s;
}

// The ES256 signature of data (RFC 7518, section 3.4): ECDSA with P-256 over
// SHA-256, as the 64 bytes r || s that JWS takes.
fn sign_es256(k, data: const u8[:]) -> u8[>..] {
    var s: u8[>..] = [];
    if !sign_es256_c(k.id, data, s) { fail("sign_es256"); }
    return s;
}

// A certificate signing request for names, signed by k, as DER: what RFC
// 8555's finalize takes, in base64url. The first name is the subject's common
// name, when it fits its 64 characters, and every name is in subjectAltName.
// Fails when names is empty or a name is empty or too long.
fn csr(k, names: const u8[:][:]) -> u8[>..] {
    var list: u8[>..] = [];
    if names.len == 0 || !wire(names, 255, list) { fail("csr: names must be 1 to 255 bytes, and at least one"); }
    var s: u8[>..] = [];
    if !csr_c(k.id, list, s) { fail("csr"); }
    return s;
}

// A self-signed certificate for names and k, as PEM, valid from an hour ago
// for days days: for a server to start with before ACME gives it one. Fails
// when names is empty, a name is empty or too long, or days is outside 1 to
// 36500.
fn self_signed(k, names: const u8[:][:], days: i64) -> u8[>..] {
    var list: u8[>..] = [];
    if names.len == 0 || !wire(names, 255, list) {
        fail("self_signed: names must be 1 to 255 bytes, and at least one");
    }
    if days < 1 || days > 36500 { fail("self_signed: days must be 1 to 36500"); }
    var s: u8[>..] = [];
    if !self_signed_c(k.id, list, days, "", s) { fail("self_signed"); }
    return s;
}

// TLS-ALPN-01's challenge certificate (RFC 8737, section 3), as PEM: self-
// signed by k, for name alone, valid for 7 days, with the critical
// acmeIdentifier extension holding digest, the 32-byte SHA-256 of the key
// authorization (the challenge's token and the account key's thumbprint). A
// server answers with it to a client that sends name in SNI and offers
// "acme-tls/1" (choose_context). Fails when name is empty or longer than 255
// bytes, or digest isn't 32 bytes.
fn challenge_certificate(k, name: const u8[:], digest: const u8[:]) -> u8[>..] {
    var list: u8[>..] = [];
    if !wire([name], 255, list) { fail("challenge_certificate: the name must be 1 to 255 bytes"); }
    if digest.len != 32 { fail("challenge_certificate: the digest must be SHA-256's 32 bytes"); }
    var s: u8[>..] = [];
    if !self_signed_c(k.id, list, 7, digest, s) { fail("challenge_certificate"); }
    return s;
}
