"""A Unix socket proxy that can drop links or hide replies without stopping aidbg-server."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from threading import Event, Thread
import time


class TransportMock:
    def __init__(self, listen, upstream):
        self.listen = listen
        self.upstream = upstream
        self.loop = asyncio.new_event_loop()
        self.hidden = Event()
        self.thread = Thread(target=self.loop.run_forever)
        self.writers = set()
        self.handlers = set()
        self.offline = False
        self.hide_responses = False

    def run(self, coroutine):
        return asyncio.run_coroutine_threadsafe(coroutine, self.loop).result(timeout=5)

    async def start(self):
        return await asyncio.start_unix_server(self.accept, self.listen)

    def __enter__(self):
        self.thread.start()
        self.server = self.run(self.start())
        return self

    def __exit__(self, *args):
        self.run(self.stop())
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(timeout=5)
        self.loop.close()

    async def stop(self):
        self.server.close()
        await self.server.wait_closed()
        await self.cut()
        await asyncio.gather(*self.handlers, return_exceptions=True)

    async def cut(self):
        self.offline = True
        for writer in self.writers.copy():
            writer.close()

    async def restore(self):
        self.offline = False
        self.hide_responses = False

    async def hide(self):
        self.hidden.clear()
        self.hide_responses = True

    async def accept(self, reader, writer):
        task = asyncio.current_task()
        self.handlers.add(task)
        self.writers.add(writer)
        remote_writer = None
        try:
            if self.offline:
                return
            remote_reader, remote_writer = await asyncio.open_unix_connection(self.upstream)
            self.writers.add(remote_writer)
            if self.offline:
                return

            async def forward(source, target, response=False):
                while data := await source.read(65536):
                    if response and self.hide_responses:
                        self.hidden.set()
                        continue
                    target.write(data)
                    await target.drain()

            pipes = [asyncio.create_task(forward(reader, remote_writer)),
                     asyncio.create_task(forward(remote_reader, writer, response=True))]
            try:
                await asyncio.wait(pipes, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for pipe in pipes:
                    pipe.cancel()
                await asyncio.gather(*pipes, return_exceptions=True)
        finally:
            for stream in (writer, remote_writer):
                if stream is not None:
                    self.writers.discard(stream)
                    stream.close()
                    with suppress(ConnectionError, OSError):
                        await stream.wait_closed()
            self.handlers.discard(task)


def validate_transport_recovery(client_factory, mock, server_socket, client_path, core_path):
    token = "transport-mock-session-0123456789"
    client = client_factory(client_path, str(mock.listen), token, use_env=True)
    direct = None
    try:
        opened = client.tool("core_open", path=str(core_path))["result"]
        assert "elf" in opened, opened
        initialized = client.tool("script_run", result_wait_ms=5000, src="export const state = {counter: 0}; console.log(state.counter);")
        assert initialized["result"]["status"] == "completed", initialized
        direct = client_factory(client_path, server_socket, token, resume=True)

        # Wait until the side effect is visible before cutting the pending reply.
        with ThreadPoolExecutor(max_workers=1) as executor:
            submitted = executor.submit(client.tool, "script_run", error=True, result_wait_ms=5000,
                                        src="$.state.counter++; console.log('incremented'); await sleep(4000);")
            try:
                until = time.monotonic() + 5
                while time.monotonic() < until:
                    probe = direct.script("console.log($.state.counter);")
                    values = [entry["value"]["values"] for entry in probe["output"]
                              if entry["value"]["kind"] == "console"]
                    if [1] in values:
                        break
                    time.sleep(.05)
                else:
                    raise AssertionError("the command did not reach the server")
            finally:
                mock.run(mock.cut())
            failure = submitted.result(timeout=10)
            assert failure["error_code"] == "TRANSPORT_ERROR", failure
            assert "may have executed" in failure["error"], failure

        offline = client.tool("status", error=True)
        assert offline["error_code"] == "TRANSPORT_ERROR", offline
        mock.run(mock.restore())
        until = time.monotonic() + 8
        while True:
            status = client.tool("status", error=True)
            if status.get("error") is None:
                break
            assert time.monotonic() < until, status
            time.sleep(.2)
        assert status["elf"] == opened["elf"], status
        state = client.script("console.log($.state.counter);")
        assert any(entry["value"].get("values") == [1] for entry in state["output"]), state
        # Hide all replies. A server-side rejection must prevent even the first
        # statement from running, without waiting for a client acknowledgement.
        mock.run(mock.hide())
        with ThreadPoolExecutor(max_workers=1) as executor:
            submitted = executor.submit(client.tool, "script_run", error=True,
                                        src="$.state.counter++; dbg.unknown();")
            try:
                assert mock.hidden.wait(5)
                until = time.monotonic() + 5
                while True:
                    probe = direct.script("console.log($.state.counter);")
                    if "check_failed" in probe["session"]["outcomes"].values():
                        break
                    assert time.monotonic() < until, probe
                    time.sleep(.05)
            finally:
                mock.run(mock.cut())
            assert submitted.result(timeout=10)["error_code"] == "TRANSPORT_ERROR"
        mock.run(mock.restore())
        state = direct.script("console.log($.state.counter);")
        assert any(entry["value"].get("values") == [1] for entry in state["output"]), state
        print("validated transport disconnect, automatic recovery, and no replay", flush=True)
    finally:
        if direct:
            direct.close()
        client.close()
