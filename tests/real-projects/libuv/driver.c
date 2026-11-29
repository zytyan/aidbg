#include <stdio.h>
#include <string.h>
#include <uv.h>

uv_loop_t service_loop;
static uv_async_t notifications;
static uv_timer_t startup;

static void consume(uv_async_t *handle) { (void)handle; }

static void ready(uv_timer_t *timer) {
    uv_close((uv_handle_t *)timer, NULL);
    if (timer->data) uv_close((uv_handle_t *)&notifications, NULL);
    puts("ready");
    fflush(stdout);
}

int main(int argc, char **argv) {
    if (argc != 2 || (strcmp(argv[1], "A") && strcmp(argv[1], "B"))) return 2;
    if (uv_loop_init(&service_loop) || uv_async_init(&service_loop, &notifications, consume)
        || uv_timer_init(&service_loop, &startup)) return 1;
    startup.data = !strcmp(argv[1], "A") ? &service_loop : NULL;
    if (uv_timer_start(&startup, ready, 0, 0)) return 1;
    uv_run(&service_loop, UV_RUN_DEFAULT);
    return uv_loop_close(&service_loop) != 0;
}
