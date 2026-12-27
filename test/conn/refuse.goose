// A connection paused at its ClientHello that the program refuses: the client
// gets a fatal unrecognized_name alert, and the server's next call returns
// FAILED and says why. On any other connection, refuse does nothing.
import std;
import tls from "../../";
import check from "../";

let CRT = embed_file("../certs/server.crt");
let KEY = embed_file("../certs/server.key");

// A client's connection and its server's, paused.
fn pause(cctx: tls::Context, ctx: tls::Context, c: tls::Conn&, s: tls::Conn&) {
    c = tls::connect(cctx, "localhost");
    s = tls::accept(ctx);
    tls::handshake(c);
    check::pass(c, s);
    print("  server: ", check::status(tls::handshake(s)));
}

fn main() {
    let ctx, ok = tls::server(CRT, KEY, ["h2"]);
    let cctx, cok = tls::client_trusting(CRT, ["h2"]);
    assert(ok && cok && tls::choose_context(ctx));
    var c = tls::Conn { .. };
    var s = tls::Conn { .. };
    var buf: u8[64] = [0; 64];

    print("refused, then handshake:");
    pause(cctx, ctx, c, s);
    tls::refuse(s);
    print("  refuse: ", check::reason());
    print("  server: ", check::status(tls::handshake(s)), ", ", check::reason());
    print("  again: ", check::status(tls::handshake(s)), ", ", check::reason());
    check::that("  use_context fails", !tls::use_context(s, ctx));
    check::eq("  bytes to send", tls::pending(s), 7);
    tls::refuse(s);
    check::eq("  and no more once refused twice", tls::pending(s), 7);
    let n = tls::drain(s, buf);
    // An alert record: fatal, unrecognized_name.
    check::that("  they are the alert", buf[..n] == "\x15\x03\x03\x00\x02\x02\x70");
    tls::feed(c, buf[..n]);
    print("  client: ", check::status(tls::handshake(c)), ", ", check::reason());
    check::eq("  write", tls::write(s, "late"), tls::FAILED);
    tls::free(c);
    tls::free(s);

    print("refused after use_context, then read:");
    pause(cctx, ctx, c, s);
    check::that("  use_context", tls::use_context(s, ctx));
    tls::refuse(s);
    print("  server: ", check::status(tls::read(s, buf)), ", ", check::reason());
    check::eq("  bytes to send", tls::pending(s), 7);
    tls::free(c);
    tls::free(s);

    print("not paused:");
    c = tls::connect(cctx, "localhost");
    s = tls::accept(ctx);
    tls::refuse(s);
    tls::refuse(c);
    var cs = 0;
    check::that("  before the ClientHello", check::handshake(c, s, cs) == tls::HELLO);
    check::that("  resumed", check::handshake(c, s, cs) == 0 && cs == 0);
    tls::refuse(s);
    tls::refuse(c);
    check::that("  after the handshake", check::send(c, s, "ping") == "ping" && check::send(s, c, "pong") == "pong");
    tls::free(c);
    tls::free(s);
    tls::refuse(tls::Conn { .. });
    tls::free(cctx);
    tls::free(ctx);
}
