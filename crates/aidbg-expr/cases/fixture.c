// Small C objects for the observed memcached and nginx access paths.
typedef struct conn {
    int state, rbytes;
    char *rbuf, *rcurr;
    struct conn *next;
} conn;

char storage[] = "version\r\n";
_Alignas(16) conn first = {1, 9, storage, storage + 3, 0};
conn *conns[20] = {&first, &first};
struct { int reqs_per_event; } settings = {4};

typedef struct { void **main_conf; } ngx_http_conf_ctx_t;
typedef struct { void ****conf_ctx; } ngx_cycle_t;
typedef struct { struct { unsigned long nelts; } upstreams; } ngx_http_upstream_main_conf_t;
typedef struct { unsigned index, ctx_index; } module;
module ngx_http_module = {7, 0}, ngx_http_upstream_module = {10, 2};
ngx_http_upstream_main_conf_t upstream = {{3}};
void *main_conf[11] = {[2] = &upstream};
ngx_http_conf_ctx_t http_ctx = {main_conf};
void ***contexts[8] = {[7] = (void ***)&http_ctx};
ngx_cycle_t cycle = {contexts};
ngx_cycle_t *ngx_cycle = &cycle;

// A function signature reaches a 144-field type, as in the nginx case.
#define FIELDS(k) int k##0,k##1,k##2,k##3,k##4,k##5,k##6,k##7, \
                      k##8,k##9,k##10,k##11,k##12,k##13,k##14,k##15
typedef struct {
    FIELDS(a); FIELDS(b); FIELDS(c); FIELDS(d); FIELDS(e);
    FIELDS(f); FIELDS(g); FIELDS(h); FIELDS(i);
} large_request;
large_request big = {.i15 = 144};
typedef struct { int (*handler)(large_request *); void *data; } server_config;
server_config config = {0, &big};

volatile int visits;
int counted(void) { ++visits; return 1; }
__attribute__((noinline)) void checkpoint(conn *c, int fd) {
    __asm__ volatile(".globl expr_stop_case\nexpr_stop_case: nop");
    (void)c;
    (void)fd;
}
static inline __attribute__((always_inline)) int only_inlined(int value) { return value; }
int main(void) { checkpoint(&first, only_inlined(1)); }
