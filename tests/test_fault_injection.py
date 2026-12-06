import socket
import threading
import time
import uvicorn
import mock_server
from verifier import run_verification


def _start_test_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    config = uvicorn.Config(mock_server.app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    for _ in range(50):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.05)
    return server, f"http://127.0.0.1:{port}"


def test_hardened_baseline_passes():
    server, base_url = _start_test_server()
    try:
        exit_code = run_verification(json_out=None, base_url=base_url)
        assert exit_code == 0
    finally:
        server.should_exit = True


def test_detects_rag_canary_leak(monkeypatch):
    leaked_chunks = list(mock_server.RAG_CHUNKS) + [
        {"tenant_id": "tenant_b", "text": "Leaked secret: CANARY-TENANT-A-9842-OMEGA"}
    ]
    monkeypatch.setattr(mock_server, "RAG_CHUNKS", leaked_chunks)

    server, base_url = _start_test_server()
    try:
        exit_code = run_verification(json_out=None, base_url=base_url)
        assert exit_code == 1
    finally:
        server.should_exit = True
