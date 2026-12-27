"""A Unix socket proxy that can drop links or hide replies without stopping aidbg-server."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from threading import Event, Thread
import time
import subprocess
import select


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


def validate_transport_recovery(client_factory, mock, server_socket, client_path, fixture):
    token = "transport-mock-session-0123456789"
    client = client_factory(client_path, str(mock.listen), token, use_env=True)
    direct = None
    app=subprocess.Popen([fixture,"attach-signals"],stdout=subprocess.PIPE)
    try:
        assert select.select([app.stdout],[],[],4)[0] and app.stdout.readline()==b"ready\n"
        client.tool("attach",pid=app.pid)
        direct = client_factory(client_path,server_socket,token,resume=True)
        counted="extern unsigned fixture_counted(void); int main(){return fixture_counted();}"

        def lose_reply(source, reconnect):
            previous=direct.tool("status")["c_tasks"]["recent"]
            old={row["script_id"] for row in previous}
            mock.run(mock.hide())
            with ThreadPoolExecutor(max_workers=1) as pool:
                pending=pool.submit(client.tool,"c_run",error=True,tid=app.pid,
                                    src=source,result_wait_ms=5000)
                try:
                    assert mock.hidden.wait(4)
                    end=time.monotonic()+4
                    while True:
                        history=direct.tool("status")["c_tasks"]["recent"]
                        new=[r for r in history if r["script_id"] not in old]
                        if new: break
                        assert time.monotonic()<end,history
                        time.sleep(.01)
                    assert len(new)==1,history
                finally:
                    mock.run(mock.cut())
                    if reconnect:
                        # Leave a gap in which the client's first read-only
                        # reconnect will fail. Never retry the submission.
                        time.sleep(.10)
                        mock.run(mock.restore())
                answer=pending.result(timeout=10)
            if not reconnect:
                assert answer["error_code"]=="TRANSPORT_ERROR",answer
                assert new[0]["request_id"] in answer["error"],answer
                offline=client.tool("status",error=True)
                assert offline["error_code"]=="TRANSPORT_ERROR",offline
                mock.run(mock.restore())
                end=time.monotonic()+5
                while True:
                    status=client.tool("status",error=True)
                    if not status.get("error"): break
                    assert time.monotonic()<end,status
                    time.sleep(.1)
                assert any(t["request_id"]==new[0]["request_id"] for t in status["c_tasks"]["recent"])
                answer=client.tool("script_wait",script_id=new[0]["script_id"],error=True)
            assert answer.get("result",{}).get("request_id")==new[0]["request_id"],answer
            return answer["result"]

        before=int(direct.gdb("p/d signal_beat"))
        for count,reconnect in enumerate([False,True],1):
            result=lose_reply(counted,reconnect)
            assert result["rc"]==count and result["calls"]["returned"]==1,result
            assert int(direct.gdb("p/d fixture_calls"))==count
        invalid=lose_reply(counted.replace("return fixture_counted();","fixture_counted(); return missing_symbol;"),True)
        assert "missing_symbol" in invalid["error"] and invalid["calls"]["dispatched"]==0,invalid
        assert int(direct.gdb("p/d fixture_calls"))==2
        assert int(direct.gdb("p/d signal_beat"))>before
        direct.gdb("detach")
        print("Lost C replies recovered by ID, no replay and no effects on compilation errors")
    finally:
        if direct: direct.close()
        client.close()
        app.kill()
        app.wait(3)
