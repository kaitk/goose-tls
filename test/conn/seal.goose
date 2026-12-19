// seal appends to the caller's buffer what drain would give, then the data
// encrypted, after what the buffer held: a write's record first, then records
// the peer reads back whole, and close_notify once shut down. A client's
// connection, libssl's, seals the same way.
import std;
import tls from "../../";
import check from "../";

let CRT = embed_file("../certs/server.crt");
let KEY = embed_file("../certs/server.key");

// Feeds bytes to c, and returns the plaintext it reads, with the status
// that ended the reading in status.
fn receive(c: tls::Conn, bytes: const u8[:], status: i64&) -> u8[>..] {
    tls::feed(c, bytes);
    var got: u8[>..]  = [];
    var buf: u8[4096] = [0; 4096];
    loop {
        let n = tls::read(c, buf);
        if n <= 0 {
            status = n;
            break;
        }
        got.append(buf[..n]);
    }
    return got;
}

fn main() {
    let sctx, sok = tls::server(CRT, KEY, ["http/1.1"]);
    check::that("server context", sok);
    let cctx, cok = tls::client_trusting(CRT, ["http/1.1"]);
    check::that("client context", cok);

    let early = tls::accept(sctx);
    var none: u8[>..] = [];
    print("before the handshake: seal ", check::status(tls::seal(early, "early", none)), ", appended ", none.len);
    tls::free(early);

    let c = tls::connect(cctx, "localhost");
    let s = tls::accept(sctx);
    var cs = 0;
    check::eq("handshake", check::handshake(c, s, cs), 0);
    check::eq("  client", cs, 0);
    check::eq("a write", tls::write(s, "first"), 5);
    let waiting = tls::pending(s);
    check::eq("  waits", waiting, 5 + 22);

    var body: u8[>..] = [];
    for i in 40000 { body.push((i * 7 % 251) as! u8); }
    var out: u8[>..] = [];
    out.append("kept");
    check::eq("seal", tls::seal(s, body, out), body.len);
    check::that("  what out held stays first", out[..4] == "kept");
    check::eq("  nothing waits", tls::pending(s), 0);
    check::eq("  appended: the write's record, then three", out.len - 4, waiting + body.len + 3 * 22);
    var status = 0;
    let got = receive(c, out[4..], status);
    check::that("  the client reads the write, then the data", got[..5] == "first" && got[5..] == body);
    print("  then ", check::status(status));

    var empty: u8[>..] = [];
    check::eq("seal of nothing", tls::seal(s, "", empty), 0);
    check::eq("  appended", empty.len, 0);

    var request: u8[>..] = [];
    check::eq("the client's seal", tls::seal(c, "GET / HTTP/1.1\r\n\r\n", request), 18);
    let asked = receive(s, request, status);
    check::that("  the server reads it", asked == "GET / HTTP/1.1\r\n\r\n");

    check::eq("shutdown", tls::shutdown(s), 0);
    var bye: u8[>..] = [];
    check::eq("seal of nothing after it", tls::seal(s, "", bye), 0);
    check::eq("  appended close_notify", bye.len, 5 + 2 + 17);
    receive(c, bye, status);
    print("  the client reads ", check::status(status));
    var late: u8[>..] = [];
    print("seal after shutdown: ", check::status(tls::seal(s, "late", late)), ", appended ", late.len);
    tls::error_text();

    tls::free(c);
    tls::free(s);
    tls::free(cctx);
    tls::free(sctx);
}
