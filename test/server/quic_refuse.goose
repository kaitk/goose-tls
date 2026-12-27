// A QUIC connection paused at its ClientHello, RFC 9001's (Appendix A.2), for
// example.com: refused, quic_alert gives unrecognized_name for its
// CONNECTION_CLOSE, and nothing is sent; chosen a context from a table, the
// handshake goes on.
import std;
import tls from "../../";
import check from "../";

let CRT = embed_file("../certs/server.crt");
let KEY = embed_file("../certs/server.key");

let DCID = "\x83\x94\xc8\xf0\x3e\x51\x57\x08";
let HELLO = "\x01\x00\x00\xed\x03\x03\xeb\xf8\xfa\x56\xf1\x29\x39\xb9\x58\x4a\x38\x96\x47\x2e\xc4\x0b\xb8\x63\xcf\xd3\xe8\x68\x04\xfe\x3a\x47\xf0\x6a\x2b\x69\x48\x4c\x00\x00\x04\x13\x01\x13\x02\x01\x00\x00\xc0\x00\x00\x00\x10\x00\x0e\x00\x00\x0b\x65\x78\x61\x6d\x70\x6c\x65\x2e\x63\x6f\x6d\xff\x01\x00\x01\x00\x00\x0a\x00\x08\x00\x06\x00\x1d\x00\x17\x00\x18\x00\x10\x00\x07\x00\x05\x04\x61\x6c\x70\x6e\x00\x05\x00\x05\x01\x00\x00\x00\x00\x00\x33\x00\x26\x00\x24\x00\x1d\x00\x20\x93\x70\xb2\xc9\xca\xa4\x7f\xba\xba\xf4\x55\x9f\xed\xba\x75\x3d\xe1\x71\xfa\x71\xf5\x0f\x1c\xe1\x5d\x43\xe9\x94\xec\x74\xd7\x48\x00\x2b\x00\x03\x02\x03\x04\x00\x0d\x00\x10\x00\x0e\x04\x03\x05\x03\x06\x03\x02\x03\x08\x04\x08\x05\x08\x06\x00\x2d\x00\x02\x01\x01\x00\x1c\x00\x02\x40\x01\x00\x39\x00\x32\x04\x08\xff\xff\xff\xff\xff\xff\xff\xff\x05\x04\x80\x00\xff\xff\x07\x04\x80\x00\xff\xff\x08\x01\x10\x01\x04\x80\x00\x75\x30\x09\x01\x10\x0f\x08\x83\x94\xc8\xf0\x3e\x51\x57\x08\x06\x04\x80\x00\xff\xff";

fn main() {
    let ctx, ok = tls::server(CRT, KEY, ["alpn"]);
    assert(ok && tls::choose_context(ctx));
    let t = tls::table();
    var out: u8[>..] = [];

    let c = tls::quic_accept(ctx, DCID, "");
    tls::refuse(c);
    print("before the ClientHello, refuse does nothing: ", check::status(tls::quic_crypto(c, tls::QUIC_INITIAL, HELLO)),
          ", server_name '", tls::server_name(c), "'");
    check::that("nothing to choose", !tls::choose(t, c));
    tls::refuse(c);
    check::eq("refused, quic_alert", tls::quic_alert(c), 112);
    print("quic_crypto: ", check::status(tls::quic_crypto(c, tls::QUIC_INITIAL, "")), ", ", check::reason());
    check::eq("quic_alert", tls::quic_alert(c), 112);
    check::eq("nothing to take", tls::quic_take(c, out), -1);
    tls::free(c);

    let d = tls::quic_accept(ctx, DCID, "");
    check::that("example.com set", tls::set_certificate(t, "example.com", ctx));
    print("another connection: ", check::status(tls::quic_crypto(d, tls::QUIC_INITIAL, HELLO)));
    check::that("chosen", tls::choose(t, d));
    print("quic_crypto: ", check::status(tls::quic_crypto(d, tls::QUIC_INITIAL, "")));
    check::eq("a message at", tls::quic_take(d, out), tls::QUIC_INITIAL);
    tls::refuse(d);
    check::eq("refused past the pause, quic_alert", tls::quic_alert(d), 0);
    tls::free(d);
    tls::free(t);
    tls::free(ctx);
}
