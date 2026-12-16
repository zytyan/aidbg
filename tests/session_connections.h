// As in memcached, only the queue implementation sees the full queue.
struct fixture_queue;
typedef struct fixture_conn fixture_conn;
struct fixture_conn {
    struct fixture_queue *queue;
    void (*log)(fixture_conn *, const void *, volatile void *);
    int rbytes;
};
