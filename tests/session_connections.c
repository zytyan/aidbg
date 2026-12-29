#include "session_connections.h"

enum fixture_state fixture_last_state = conn_closed;
enum { fixture_repeated=7, fixture_ambiguous=1 } fixture_first_enum;

struct fixture_queue { int count; fixture_conn *head; };
static struct fixture_queue queue = { 4, 0 };
fixture_conn fixture_connection = { &queue, 0, 36 };

// Same name and size as the other unit, but an incompatible field type.
struct fixture_conflict { struct fixture_queue *queue; float value; };
struct fixture_conflict full_conflict;
