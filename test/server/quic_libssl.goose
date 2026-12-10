// The QUIC calls on a connection libssl backs, a client's: each fails as it
// does for keys the connection lacks, rather than reading its SSL as the
// server's own connection.
import std;
import tls from "../../";
import check from "../";

fn main() {
    let ctx, made = tls::client(["alpn"]);
    assert(made);
    let c = tls::connect(ctx, "localhost");
    check::that("client connection", tls::ok(c));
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
    tls::free(c);
    tls::free(ctx);
}
