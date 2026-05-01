import asyncio, struct

async def echo_server(host, port):
    async def handle(r, w):
        while True:
            data = await r.read(4096)
            if not data:
                break
            w.write(data)
            await w.drain()
        w.close()
    return await asyncio.start_server(handle, host, port)

async def socks5_connect(proxy_host, proxy_port, target_host, target_port):
    r, w = await asyncio.open_connection(proxy_host, proxy_port)
    w.write(bytes([5, 1, 0]))
    await w.drain()
    assert await r.readexactly(2) == b"\x05\x00"
    hb = target_host.encode()
    req = bytes([5, 1, 0, 3, len(hb)]) + hb + struct.pack(">H", target_port)
    w.write(req)
    await w.drain()
    rep = await r.readexactly(4)
    assert rep[1] == 0, f"socks rep={rep[1]}"
    await r.readexactly(4 + 2)
    return r, w

async def main():
    es = await echo_server("127.0.0.1", 5005)
    try:
        r, w = await socks5_connect("127.0.0.1", 1080, "127.0.0.1", 5005)
        w.write(b"hello relay world"); await w.drain()
        got = await asyncio.wait_for(r.readexactly(17), timeout=5)
        print("round1:", got)
        assert got == b"hello relay world"
        w.close()
        try:
            await w.wait_closed()
        except Exception:
            pass

        r, w = await socks5_connect("127.0.0.1", 1080, "127.0.0.1", 5005)
        big = b"X" * 200_000
        w.write(big); await w.drain()
        got = await asyncio.wait_for(r.readexactly(len(big)), timeout=10)
        print("round2 size:", len(got))
        assert got == big
        w.close()
        try:
            await w.wait_closed()
        except Exception:
            pass

        print("SMOKE OK")
    finally:
        es.close(); await es.wait_closed()

asyncio.run(main())
