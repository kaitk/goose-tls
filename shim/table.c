/* The table of contexts by DNS name (tls.goose's Table; docs/architecture.md,
   "A table of names"), which every thread of a program shares: Goose's
   globals belong to one thread, so C holds it. It takes the contexts of
   either server as handles.

   A lock guards the entries. Under it a caller only finds, swaps, or moves
   an entry's pointer and takes a reference to its context, which the table's
   own keeps alive; an entry taken out is freed, and its context released,
   after the lock is. */
#include <stdint.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include "goose.h"
#include "tls.h"

/* As long as a server_name either server keeps. */
#define NAME_CAP 255

/* A slot's kind, as tls.goose numbers them, then the name in lower case,
   without a trailing dot. */
typedef struct {
    size_t len;
    uint8_t bytes[1 + NAME_CAP];
} slot_key;

/* A slot that is set: the key, and the context, whose reference it holds. */
typedef struct {
    int64_t ctx;
    slot_key key;
} entry;

typedef struct {
    CRYPTO_RWLOCK *lock;
    /* In key_cmp's order. */
    entry **entries;
    size_t len, cap;
} table;

static int key_make(slot_key *k, int64_t kind, tls_bytes name) {
    if (name.len > 0 && name.data[name.len - 1] == '.') name.len--;
    if (name.len <= 0 || name.len > NAME_CAP) return 0;
    k->len = 1 + (size_t)name.len;
    k->bytes[0] = (uint8_t)kind;
    for (int64_t i = 0; i < name.len; i++) {
        uint8_t b = name.data[i];
        k->bytes[1 + i] = b >= 'A' && b <= 'Z' ? (uint8_t)(b + ('a' - 'A')) : b;
    }
    return 1;
}

static int key_cmp(const slot_key *a, const slot_key *b) {
    if (a->len != b->len) return a->len < b->len ? -1 : 1;
    return memcmp(a->bytes, b->bytes, a->len);
}

/* Where key's entry is, or would go. */
static size_t entry_at(const table *t, const slot_key *key, int *found) {
    size_t lo = 0, hi = t->len;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = key_cmp(&t->entries[mid]->key, key);
        if (c == 0) {
            *found = 1;
            return mid;
        }
        if (c < 0) lo = mid + 1;
        else hi = mid;
    }
    *found = 0;
    return lo;
}

static int64_t ctx_share(int64_t ctx) { return ctx & 1 ? tlsg_ctx_share(ctx) : tls_context_share(ctx); }

static void entry_free(entry *e) {
    if (!e) return;
    if (e->ctx & 1) tlsg_ctx_free(e->ctx);
    else tls_context_free(e->ctx);
    OPENSSL_free(e);
}

/* An empty table, or 0. */
int64_t tls_table_new(void) {
    tls_clear_errors();
    table *t = OPENSSL_zalloc(sizeof *t);
    if (t && !(t->lock = CRYPTO_THREAD_lock_new())) {
        OPENSSL_free(t);
        t = NULL;
    }
    return (int64_t)(intptr_t)t;
}

/* Frees the table and its references, once no thread uses it. */
void tls_table_free(int64_t h) {
    table *t = (table *)(intptr_t)h;
    if (!t) return;
    for (size_t i = 0; i < t->len; i++) entry_free(t->entries[i]);
    OPENSSL_free(t->entries);
    CRYPTO_THREAD_lock_free(t->lock);
    OPENSSL_free(t);
}

/* Room for one entry more. */
static int table_grow(table *t) {
    if (t->len < t->cap) return 1;
    size_t cap = t->cap ? 2 * t->cap : 4;
    entry **p = OPENSSL_realloc(t->entries, cap * sizeof *p);
    if (!p) return 0;
    t->entries = p;
    t->cap = cap;
    return 1;
}

/* Sets name's slot of kind to ctx, a server context to which the table takes
   a reference, or clears it when ctx is 0: 1, or 0 with the slot as it was. */
uint8_t tls_table_set(int64_t h, int64_t kind, tls_bytes name, int64_t ctx) {
    tls_clear_errors();
    table *t = (table *)(intptr_t)h;
    slot_key key;
    if (!t) return 0;
    if (!key_make(&key, kind, name)) {
        ERR_raise_data(ERR_LIB_SSL, ERR_R_PASSED_INVALID_ARGUMENT, "the name must be 1 to %d bytes", NAME_CAP);
        return 0;
    }
    if (ctx && !(ctx & 1) && !tls_context_serves(ctx)) {
        ERR_raise_data(ERR_LIB_SSL, ERR_R_PASSED_INVALID_ARGUMENT, "%s", "not a server context");
        return 0;
    }
    /* e goes in, and comes out as what the slot held, to be freed. */
    entry *e = NULL;
    if (ctx) {
        if (!(e = OPENSSL_malloc(sizeof *e))) return 0;
        e->key = key;
        if (!(e->ctx = ctx_share(ctx))) {
            OPENSSL_free(e);
            return 0;
        }
    }
    int ok = CRYPTO_THREAD_write_lock(t->lock);
    if (ok) {
        int found;
        size_t i = entry_at(t, &key, &found);
        if (found) {
            entry *old = t->entries[i];
            if (e) t->entries[i] = e;
            else memmove(t->entries + i, t->entries + i + 1, (--t->len - i) * sizeof *t->entries);
            e = old;
        } else if (e && (ok = table_grow(t))) {
            memmove(t->entries + i + 1, t->entries + i, (t->len++ - i) * sizeof *t->entries);
            t->entries[i] = e;
            e = NULL;
        }
        CRYPTO_THREAD_unlock(t->lock);
    }
    entry_free(e);
    return (uint8_t)ok;
}

/* The context in name's slot of kind, with a reference for the caller to
   free, or 0 for none. */
int64_t tls_table_get(int64_t h, int64_t kind, tls_bytes name) {
    tls_clear_errors();
    table *t = (table *)(intptr_t)h;
    slot_key key;
    if (!t || !key_make(&key, kind, name) || !CRYPTO_THREAD_read_lock(t->lock)) return 0;
    int found;
    size_t i = entry_at(t, &key, &found);
    int64_t ctx = found ? ctx_share(t->entries[i]->ctx) : 0;
    CRYPTO_THREAD_unlock(t->lock);
    return ctx;
}
