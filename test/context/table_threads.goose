// A table shared by threads: workers choose from it for their connections
// while main replaces the certificate and the challenge, each from a new
// context that only the table keeps, sets and clears another name, and each
// worker sets a name of its own.
import std;
import tls from "../../";
import check from "../";

let CRT = embed_file("../certs/server.crt");
let KEY = embed_file("../certs/server.key");
let WORKERS = 4;
let CONNECTIONS = 40;
let CHANGES = 400;

struct Ready { worker: i64 }
struct Done { worker: i64, served: i64, answered: i64, own: i64 }

// Whether a connection to localhost from cctx is chosen a context and echoes;
// or when it isn't chosen one, is refused.
fn serve(t: tls::Table, base: tls::Context, cctx: tls::Context, chosen: bool&) -> bool {
    let c = tls::connect(cctx, "localhost");
    let s = tls::accept(base);
    defer { tls::free(c); tls::free(s); }
    var cs = 0;
    guard check::handshake(c, s, cs) == tls::HELLO else { return false; }
    chosen = tls::choose(t, s);
    if !chosen {
        tls::refuse(s);
        return check::handshake(c, s, cs) == tls::FAILED;
    }
    let ss = check::handshake(c, s, cs);
    return ss == 0 && cs == 0 && check::send(c, s, "ping") == "ping" && check::send(s, c, "pong") == "pong";
}

thread_fn worker(t: tls::Table, id: i64) {
    let base, ok = tls::server(CRT, KEY, []);
    let web, wok = tls::client_trusting(CRT, ["h2"]);
    let acme, aok = tls::client_trusting(CRT, ["acme-tls/1"]);
    assert(ok && wok && aok && tls::choose_context(base));
    let name = str("worker", id, ".test");
    qput(Ready { worker: id });
    var served = 0;
    var answered = 0;
    var own = 0;
    for i in CONNECTIONS {
        var chosen = false;
        if serve(t, base, web, chosen) && chosen { served += 1; }
        // The challenge comes and goes.
        if serve(t, base, acme, chosen) { answered += 1; }
        if tls::set_certificate(t, name, base) && tls::set_certificate(t, name, tls::Context { .. }) { own += 1; }
    }
    for x in [base, web, acme] { tls::free(x); }
    qput(Done { worker: id, served: served, answered: answered, own: own });
}

fn main() {
    let t = tls::table();
    let ctx, ok = tls::server(CRT, KEY, ["h2"]);
    check::that("table", tls::ok(t) && ok && tls::set_certificate(t, "localhost", ctx));
    tls::free(ctx);
    var ids: i64[>..] = [];
    for w in WORKERS { ids.push(thread_spawn(worker, t, w)); }
    for w in WORKERS { qget<Ready>(); }
    var changed = 0;
    for i in CHANGES {
        let web, wok = tls::server(CRT, KEY, ["h2"]);
        let acme, aok = tls::server(CRT, KEY, ["acme-tls/1"]);
        if wok && aok && tls::set_certificate(t, "localhost", web) && tls::set_challenge(t, "localhost", acme) &&
           tls::set_challenge(t, "localhost", tls::Context { .. }) { changed += 1; }
        tls::free(web);
        tls::free(acme);
    }
    check::eq("changes", changed, CHANGES);
    var served:   i64[4] = [0; 4];
    var answered: i64[4] = [0; 4];
    var own:      i64[4] = [0; 4];
    for w in WORKERS {
        let d = qget<Done>();
        served[d.worker] = d.served;
        answered[d.worker] = d.answered;
        own[d.worker] = d.own;
    }
    for id in ids { thread_wait(id); }
    for w in WORKERS {
        check::eq(str("worker ", w, " served"), served[w], CONNECTIONS);
        check::eq("  challenges answered or refused", answered[w], CONNECTIONS);
        check::eq("  its own name set and cleared", own[w], CONNECTIONS);
    }
    tls::free(t);
}
