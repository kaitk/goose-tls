// A table of contexts by name: what choose gives a connection paused at its
// ClientHello. Each name has a certificate's slot and a challenge's, neither
// of which stands in for the other; names match without case and a trailing
// dot; and replacing or clearing a slot, or freeing the table, leaves open
// connections as they are.
import std;
import tls from "../../";
import check from "../";

let CRT = embed_file("../certs/server.crt");
let KEY = embed_file("../certs/server.key");

struct Pair { crt: const u8[:], key: const u8[:] }

fn context(p: Pair, protocols: const u8[:][:]) -> tls::Context {
    let ctx, ok = tls::server(p.crt, p.key, protocols);
    assert(ok);
    return ctx;
}

// Sets a slot from a context of its own, whose only other reference goes.
fn certificate(t: tls::Table, name: const u8[:], p: Pair, protocols: const u8[:][:]) -> bool {
    let ctx = context(p, protocols);
    defer tls::free(ctx);
    return tls::set_certificate(t, name, ctx);
}

fn challenge(t: tls::Table, name: const u8[:], p: Pair) -> bool {
    let ctx = context(p, ["acme-tls/1"]);
    defer tls::free(ctx);
    return tls::set_challenge(t, name, ctx);
}

// A connection to host, up to the server's answer when the table has a
// context for it: prints what choose said, and what the client got.
fn open(t: tls::Table, base: tls::Context, cctx: tls::Context, host: const u8[:], old: const u8[:],
        c: tls::Conn&, s: tls::Conn&) {
    c = tls::connect(cctx, host);
    s = tls::accept(base);
    var cs = 0;
    assert(check::handshake(c, s, cs) == tls::HELLO);
    guard tls::choose(t, s) else {
        print("  '", tls::server_name(s), "': nothing chosen, error '", tls::error_text(), "'");
        return;
    }
    let ss = check::handshake(c, s, cs);
    let crt = tls::peer_certificate(c);
    print("  '", tls::server_name(s), "': server ", check::status(ss), ", client ", check::status(cs), ", alpn '",
          tls::alpn(s), "', ", if crt == CRT { "the base certificate" } else if crt == old { "the first certificate" }
          else if crt.len > 0 { "the second certificate" } else { "no certificate" });
}

// open, for a connection that is then closed.
fn visit(t: tls::Table, base: tls::Context, cctx: tls::Context, host: const u8[:], old: const u8[:]) {
    var c = tls::Conn { .. };
    var s = tls::Conn { .. };
    open(t, base, cctx, host, old, c, s);
    tls::free(c);
    tls::free(s);
}

// The server's side of a connection whose client sends sent in SNI, which not
// every OpenSSL's client does with a trailing dot: it's written over host, of
// the same length, in the ClientHello.
fn dotted(t: tls::Table, base: tls::Context, cctx: tls::Context, host: const u8[:], sent: const u8[:]) {
    let c = tls::connect(cctx, host);
    let s = tls::accept(base);
    tls::handshake(c);
    var buf: u8[8192] = [0; 8192];
    let n = tls::drain(c, buf);
    let at = find(buf[..n], host);
    assert(at >= 0 && host.len == sent.len);
    for b, i in sent { buf[at + i] = b; }
    tls::feed(s, buf[..n]);
    assert(tls::handshake(s) == tls::HELLO);
    if tls::choose(t, s) {
        tls::handshake(s);
        print("  '", tls::server_name(s), "': chosen, alpn '", tls::alpn(s), "'");
    } else {
        print("  '", tls::server_name(s), "': nothing chosen, error '", tls::error_text(), "'");
    }
    tls::free(c);
    tls::free(s);
}

fn main() {
    var crt1: u8[>..] = [];
    var crt2: u8[>..] = [];
    var pem1: u8[>..] = [];
    var pem2: u8[>..] = [];
    check::run() {
        let k1 = tls::key_generate(tls::P256);
        let k2 = tls::key_generate(tls::P256);
        pem1 = tls::key_pem(k1);
        pem2 = tls::key_pem(k2);
        // Subjects of their own, by which a client tells the two apart.
        crt1 = tls::self_signed(k1, ["one.test", "two.test"], 1);
        crt2 = tls::self_signed(k2, ["two.test", "one.test"], 1);
        tls::free(k1);
        tls::free(k2);
    };
    let first = Pair { crt: crt1, key: pem1 };
    let second = Pair { crt: crt2, key: pem2 };
    var all: u8[>..] = [];
    all.append(CRT);
    all.append(crt1);
    all.append(crt2);
    let web, wok = tls::client_trusting(all, ["h2", "http/1.1"]);
    let acme, aok = tls::client_trusting(all, ["acme-tls/1"]);
    let both, bok = tls::client_trusting(all, ["h2", "acme-tls/1"]);
    let plain, pok = tls::client_trusting(all, []);
    assert(wok && aok && bok && pok);
    let base = context(Pair { crt: CRT, key: KEY }, []);
    check::that("choose_context", tls::choose_context(base));

    let t = tls::table();
    check::that("table", tls::ok(t));
    print("an empty table:");
    visit(t, base, web, "one.test", crt1);

    check::that("one.test's certificate", certificate(t, "one.test", first, ["h2"]));
    print("without a challenge:");
    visit(t, base, web, "one.test", crt1);
    visit(t, base, plain, "one.test", crt1);
    visit(t, base, acme, "one.test", crt1);
    visit(t, base, both, "one.test", crt1);
    print("another name, and an address, which sends none:");
    visit(t, base, web, "two.test", crt1);
    visit(t, base, web, "sub.one.test", crt1);
    visit(t, base, web, "127.0.0.1", crt1);

    let byname = tls::connect(web, "127.0.0.1");
    let served = tls::accept(base);
    var bs = 0;
    assert(check::handshake(byname, served, bs) == tls::HELLO);
    check::that("  the address by a name not in the table", !tls::choose(t, served, "two.test"));
    check::that("  and by one.test", tls::choose(t, served, "One.Test."));
    // The client refuses the certificate, which doesn't name the address, once
    // the server has answered from one.test's context.
    check::handshake(byname, served, bs);
    check::that("  whose protocols it gets", tls::alpn(served) == "h2");
    tls::free(byname);
    tls::free(served);

    print("h3 in the list, over TCP:");
    check::that("  two.test's certificate", certificate(t, "two.test", first, ["h3", "h2"]));
    let h3h2, h32ok = tls::client_trusting(all, ["h3", "h2"]);
    let h3, h3ok = tls::client_trusting(all, ["h3"]);
    assert(h32ok && h3ok);
    visit(t, base, h3h2, "two.test", crt1);
    visit(t, base, h3, "two.test", crt1);
    visit(t, base, plain, "two.test", crt1);
    check::that("  cleared again", tls::set_certificate(t, "two.test", tls::Context { .. }));
    tls::free(h3h2);
    tls::free(h3);

    check::that("one.test's challenge", challenge(t, "one.test", second));
    check::that("two.test's challenge alone", challenge(t, "two.test", second));
    print("with challenges:");
    visit(t, base, web, "one.test", crt1);
    visit(t, base, acme, "one.test", crt1);
    visit(t, base, both, "one.test", crt1);
    visit(t, base, web, "two.test", crt1);
    visit(t, base, acme, "two.test", crt1);

    print("case and one trailing dot, from the client:");
    visit(t, base, web, "ONE.Test", crt1);
    dotted(t, base, web, "one.testx", "one.test.");
    dotted(t, base, web, "one.testxx", "one.test..");
    check::that("and in the table", certificate(t, "Two.TEST.", first, ["http/1.1"]));
    visit(t, base, web, "two.test", crt1);

    print("what can't be set:");
    var long: u8[>..] = ['a'; 256];
    let server = context(second, ["h2"]);
    check::that("  an empty name", !tls::set_certificate(t, "", server));
    print("  ", check::reason());
    check::that("  a dot", !tls::set_certificate(t, ".", server));
    check::that("  256 bytes", !tls::set_certificate(t, long, server));
    long[255] = '.';
    check::that("  but 255 and a dot", tls::set_certificate(t, long, server));
    check::that("  a client's context", !tls::set_certificate(t, "one.test", web));
    print("  ", check::reason());
    check::that("  a client's as a challenge", !tls::set_challenge(t, "one.test", web));
    check::that("  in no table", !tls::set_certificate(tls::Table { .. }, "one.test", server));
    tls::free(server);
    visit(t, base, web, "one.test", crt1);
    visit(t, base, acme, "one.test", crt1);

    print("the certificate replaced under an open connection:");
    var c1 = tls::Conn { .. };
    var s1 = tls::Conn { .. };
    open(t, base, web, "one.test", crt1, c1, s1);
    check::that("  replaced", certificate(t, "one.test", second, ["h2"]));
    var c2 = tls::Conn { .. };
    var s2 = tls::Conn { .. };
    open(t, base, web, "one.test", crt1, c2, s2);
    check::that("  the first echoes", check::send(c1, s1, "ping") == "ping" && check::send(s1, c1, "pong") == "pong");
    check::that("  choose on it fails", !tls::choose(t, s1));

    print("the slots cleared, one at a time:");
    check::that("  the certificate", tls::set_certificate(t, "ONE.TEST.", tls::Context { .. }));
    visit(t, base, web, "one.test", crt1);
    visit(t, base, acme, "one.test", crt1);
    check::that("  the challenge", tls::set_challenge(t, "one.test", tls::Context { .. }));
    visit(t, base, acme, "one.test", crt1);
    check::that("  one already clear", tls::set_challenge(t, "one.test", tls::Context { .. }));

    tls::free(t);
    check::that("the table freed, both echo", check::send(c1, s1, "ping") == "ping" && check::send(c2, s2, "ping") == "ping");
    for c in [c1, s1, c2, s2] { tls::free(c); }
    for x in [base, web, acme, both, plain] { tls::free(x); }
    let none = tls::Table { .. };
    check::that("no table is not ok", !tls::ok(none));
    tls::free(none);
}
