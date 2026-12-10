// The QUIC calls on the connection a failed quic_accept returns: each fails
// as it does for keys the connection lacks, rather than crashing.
import std;
import tls from "../../";
import check from "../";

let CRT = embed_file("../certs/server.crt");
let KEY = embed_file("../certs/server.key");

fn main() {
    let ctx, made = tls::server(CRT, KEY, ["alpn"]);
    assert(made);
    // A Destination Connection ID longer than QUIC version 1's 20 bytes.
    let c = tls::quic_accept(ctx, "0123456789abcdefghijk", "");
    check::that("no connection", !tls::ok(c));
    check::eq("CRYPTO data", tls::quic_crypto(c, tls::QUIC_INITIAL, "\x01"), tls::FAILED);
    check::eq("  no alert", tls::quic_alert(c), 0);
    var out: u8[>..] = [];
    check::eq("nothing to take", tls::quic_take(c, out), -1);
    check::that("no peer parameters", tls::quic_peer_params(c).len == 0);
    check::that("no Initial keys", !tls::quic_has(c, tls::QUIC_INITIAL) && !tls::quic_can_seal(c, tls::QUIC_INITIAL));
    var pkt: u8[>..] = [0; 64];
    check::that("no sealing", !tls::quic_seal(c, tls::QUIC_APP, pkt, 4, 2, 0));
    check::eq("no unprotecting", tls::quic_unprotect(c, tls::QUIC_APP, pkt, 1), -1);
    check::eq("no opening", tls::quic_open(c, tls::QUIC_APP, pkt, 4, 0), -1);
    check::that("no next phase", !tls::quic_next(c));
    check::that("no rotation", !tls::quic_rotate(c));
    tls::quic_drop(c, tls::QUIC_APP);
    tls::free(ctx);
}
