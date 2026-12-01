"""Wait for the Unix socket of a locally launched debugger server."""
from pathlib import Path
import time


def wait_for_socket(server, socket, *, timeout=5):
    socket = Path(socket)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = server.poll()
        if status is not None:
            raise RuntimeError(f"debugger server exited with status {status} before opening {socket}")
        if socket.is_socket():
            return
        time.sleep(0.025)
    raise TimeoutError(f"debugger server did not open {socket} within {timeout}s")
