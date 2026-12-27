// A program that returns from main while its threads make keys, certificates,
// and contexts, as one does that stops while a certificate is being renewed:
// it exits cleanly, since OpenSSL isn't torn down under the threads
// (shim/tls.c, tls_clear_errors).
import std;
import tls from "../../";
import check from "../";

let WORKERS = 4;

struct Started { worker: i64 }

thread_fn worker(id: i64) {
    var first = true;
    loop {
        var crt: u8[>..] = [];
        var pem: u8[>..] = [];
        check::run() {
            let k = tls::key_generate(tls::P256);
            crt = tls::self_signed(k, ["localhost"], 1);
            pem = tls::key_pem(k);
            tls::free(k);
        };
        let ctx, ok = tls::server(crt, pem, ["http/1.1"]);
        assert(ok);
        tls::free(ctx);
        if first { qput(Started { worker: id }); }
        first = false;
    }
}

fn main() {
    for w in WORKERS { thread_spawn(worker, w); }
    for w in WORKERS { qget<Started>(); }
    print("main returns while ", WORKERS, " threads make keys and contexts");
}
