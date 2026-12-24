"""The ingest receiver must not be lockable by clients that never send."""


def test_idle_connections_cannot_hold_every_slot(tmp_path, monkeypatch):
    """Eight clients that connect and never send used to lock every sensor
    out for good. When the slots are full, the idlest one is evicted."""
    import socket
    import time as _time
    from soc_core.ingest.receiver import IngestReceiver

    monkeypatch.setattr(IngestReceiver, "EVICT_IDLE_SECONDS", 0.2)
    receiver = IngestReceiver(str(tmp_path / "s.db"), port=0, max_clients=2)
    port = receiver.start()
    try:
        squatters = [socket.create_connection(("127.0.0.1", port)) for _ in range(2)]
        _time.sleep(0.6)
        sensor = socket.create_connection(("127.0.0.1", port))
        sensor.sendall(b'{"kind":"hello","protocol":1,"sensor":"ips"}\n')
        sensor.settimeout(1.0)
        _time.sleep(0.5)
        # The sensor's socket is still open: an evicted or refused one reads EOF.
        sensor.setblocking(False)
        try:
            assert sensor.recv(1) != b""
        except BlockingIOError:
            pass
        for s in squatters + [sensor]:
            s.close()
    finally:
        receiver.stop()
