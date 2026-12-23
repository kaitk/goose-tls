// covers and not_after on a server context's leaf: the test pair's names
// (localhost and 127.0.0.1) and expiry, wildcards on certificates made here,
// and a client context, which has no certificate.
import std;
import os;
import tls from "../../";
import check from "../";

let CRT = embed_file("../certs/server.crt");
let KEY = embed_file("../certs/server.key");

// openssl x509 -in test/certs/server.crt -noout -enddate: Sep 25 10:12:23 2126 GMT.
let CRT_NOT_AFTER = 4946004743;

fn show(ctx: tls::Context, host: const u8[:], want: bool) {
    check::that(str("  ", if want { "covers" } else { "not" }, " \"", host, "\""), tls::covers(ctx, host) == want);
}

// A new self-signed certificate of names, valid for days, and its key, as PEM.
fn pair(names: const u8[:][:], days: i64, crt: u8[>..]&, key: u8[>..]&) {
    check::run() {
        let k = tls::key_generate(tls::P256);
        crt = tls::self_signed(k, names, days);
        key = tls::key_pem(k);
        tls::free(k);
    };
}

// A server context for a new self-signed certificate of names, valid for days.
fn made(names: const u8[:][:], days: i64) -> tls::Context {
    var crt: u8[>..] = [];
    var key: u8[>..] = [];
    pair(names, days, crt, key);
    let ctx, ok = tls::server(crt, key, []);
    check::that(str("a context for ", names[0]), ok);
    return ctx;
}

fn main() {
    let ctx, ok = tls::server(CRT, KEY, []);
    check::that("the test pair's context", ok);
    show(ctx, "localhost", true);
    show(ctx, "LocalHost", true);
    show(ctx, "localhost.", true);
    show(ctx, "localhost..", false);
    show(ctx, "127.0.0.1", true);
    show(ctx, "127.0.0.2", false);
    show(ctx, "127.0.0.1.", true);
    // An address only in its standard form.
    show(ctx, "127.1", false);
    show(ctx, "2130706433", false);
    show(ctx, "::ffff:127.0.0.1", false);
    show(ctx, "::1", false);
    show(ctx, "a.localhost", false);
    show(ctx, "", false);
    show(ctx, ".", false);
    show(ctx, ".localhost", false);
    check::that("  not \"localhost\\0\"", !tls::covers(ctx, "localhost\x00"));
    check::that("  not \"localhost\\0.example.com\"", !tls::covers(ctx, "localhost\x00.example.com"));
    check::eq("  not_after", tls::not_after(ctx), CRT_NOT_AFTER);
    tls::free(ctx);

    let w = made(["*.example.com", "f*.example.org", "*.com"], 30);
    show(w, "a.example.com", true);
    show(w, "A.Example.COM", true);
    show(w, "a.example.com.", true);
    show(w, "example.com", false);
    show(w, "a.b.example.com", false);
    show(w, "foo.example.org", false);
    show(w, "example.com.example.org", false);
    // libcrypto takes a wildcard host for the same wildcard.
    show(w, "*.example.com", true);
    show(w, "*.b.example.com", false);
    show(w, ".example.com", false);
    show(w, "a.com", false);
    let left = tls::not_after(w) - time() as! i64;
    check::that("  not_after is 30 days ahead", left > 30 * 86400 - 60 && left <= 30 * 86400);
    tls::free(w);

    // A DNS name that reads as an address is not one.
    let d = made(["192.0.2.1", "2001:db8::1"], 1);
    show(d, "192.0.2.1", false);
    show(d, "192.0.2.1.", false);
    show(d, "2001:db8::1", false);
    tls::free(d);

    // A chain: only the leaf, the first certificate, counts.
    var leaf_crt: u8[>..] = [];
    var leaf_key: u8[>..] = [];
    pair(["leaf.example.com"], 30, leaf_crt, leaf_key);
    var issuer_crt: u8[>..] = [];
    var issuer_key: u8[>..] = [];
    pair(["issuer.example.com"], 1, issuer_crt, issuer_key);
    var chain: u8[>..] = [];
    chain.append(leaf_crt);
    chain.append(issuer_crt);
    let c, cok0 = tls::server(chain, leaf_key, []);
    check::that("a context for leaf.example.com, then issuer.example.com", cok0);
    show(c, "leaf.example.com", true);
    show(c, "issuer.example.com", false);
    let c_left = tls::not_after(c) - time() as! i64;
    check::that("  not_after is the leaf's, 30 days ahead", c_left > 30 * 86400 - 60 && c_left <= 30 * 86400);
    tls::free(c);

    // The longest host: 255 bytes, four labels of 63.
    var long: u8[>..] = [];
    for l in "abcd" {
        if long.len > 0 { long.push('.'); }
        for i in 0..63 { long.push(l); }
    }
    let name: const u8[:] = long;
    let g = made([name], 1);
    check::eq("  the name's length", long.len, 255);
    check::that("  covers it", tls::covers(g, long));
    check::that("  not it with a trailing dot, 256 bytes", !tls::covers(g, str(long, ".")));
    tls::free(g);

    let cctx, cok = tls::client_trusting(CRT, []);
    check::that("a client context", cok);
    show(cctx, "localhost", false);
    check::eq("  not_after", tls::not_after(cctx), 0);
    tls::free(cctx);
    show(tls::Context { .. }, "localhost", false);
    check::eq("  not_after, of no context", tls::not_after(tls::Context { .. }), 0);
}
