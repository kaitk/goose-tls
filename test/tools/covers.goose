// Prints, for scripts/test-crypto.sh to check against openssl, what covers
// and not_after say of a server context made from CERT and KEY, PEM files:
//
//   covers CERT KEY HOST...
//
// One line a host, "HOST: true" or "HOST: false", then "not_after: N".
import std;
import os;
import tls from "../../";

fn main() {
    guard arg_count() >= 3 else {
        print("usage: covers CERT KEY HOST...");
        exit(2);
    }
    var crt: u8[>..] = [];
    arg(1, crt);
    var key: u8[>..] = [];
    arg(2, key);
    let ctx, ok = tls::server_files(crt, key, []);
    guard ok else {
        print("no context: ", tls::error_text());
        exit(1);
    }
    var i = 3;
    while i < arg_count() {
        var host: u8[>..] = [];
        arg(i, host);
        print(host, ": ", tls::covers(ctx, host));
        i += 1;
    }
    print("not_after: ", tls::not_after(ctx));
    tls::free(ctx);
}
