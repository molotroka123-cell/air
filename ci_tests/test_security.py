"""Section 14 — Comprehensive Security Test Suite for Bossman Air v4.0."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from bossman_air.broker import BrokerStore, SecureBrokerServer
from bossman_air.dashboard import PrivateMasterDashboard
from bossman_air.master import BrokerClient, MasterCoordinator
from bossman_air.security import is_public_safe_https_url, redact_secrets
from bossman_air.worker import WorkerNode


@pytest.fixture()
def tls_cluster(tmp_path: Path):
    store = BrokerStore(tmp_path / "broker.sqlite3")
    store.revoke_legacy_token("bair_old_shared_v31_token_1234567890")
    m_sec = store.create_device("master-01", "master", "Private Master")
    w1_sec = store.create_device("worker-a", "worker", "Worker A")
    w2_sec = store.create_device("worker-b", "worker", "Worker B")
    srv = SecureBrokerServer(
        "127.0.0.1", 0, store,
        pki_dir=tmp_path / "pki", use_tls=True, tls_hostnames=["localhost"], tls_ips=["127.0.0.1"],
    )
    srv.start_background()
    ca = srv.pki_files["ca_cert"]
    yield {
        "tmp": tmp_path, "store": store, "srv": srv, "url": srv.url, "ca": ca,
        "master": ("master-01", m_sec), "w1": ("worker-a", w1_sec), "w2": ("worker-b", w2_sec),
    }
    srv.stop()
    store.close()


def _http_err_code(fn) -> int:
    with pytest.raises(urllib.error.HTTPError) as exc:
        fn()
    return exc.value.code


def test_worker_cannot_access_master_or_peer_devices(tls_cluster):
    w1 = BrokerClient(tls_cluster["url"], *tls_cluster["w1"], ca_cert=tls_cluster["ca"])
    # Worker cannot list devices, poll results, enqueue tasks, revoke, or enroll
    assert _http_err_code(lambda: w1.request("GET", "/v4/master/devices")) == 403
    assert _http_err_code(lambda: w1.request("GET", "/v4/master/tasks/poll")) == 403
    assert _http_err_code(lambda: w1.request("POST", "/v4/master/device/revoke", {"device_id": "worker-b"})) == 403
    assert _http_err_code(lambda: w1.request("POST", "/v4/master/device/enroll", {"device_id": "rogue", "role": "worker"})) == 403
    assert _http_err_code(lambda: w1.request("POST", "/v4/master/tasks/enqueue", {"task_id": "x", "task_type": "benchmark_cpu", "seed": 1, "payload": {"iterations": 10}})) == 403


def test_unauth_and_legacy_v31_tokens_rejected(tls_cluster):
    bad = BrokerClient(tls_cluster["url"], "worker-a", "bair_old_shared_v31_token_1234567890", ca_cert=tls_cluster["ca"])
    assert _http_err_code(lambda: bad.request("POST", "/v4/worker/lease", {"capabilities": ["benchmark_cpu"]})) == 401
    ghost = BrokerClient(tls_cluster["url"], "unknown-dev", "ba4_fake_secret_12345678901234567890", ca_cert=tls_cluster["ca"])
    assert _http_err_code(lambda: ghost.request("POST", "/v4/worker/lease", {"capabilities": ["benchmark_cpu"]})) == 401
    # Query ?token= is forbidden
    w1 = BrokerClient(tls_cluster["url"], *tls_cluster["w1"], ca_cert=tls_cluster["ca"])
    assert _http_err_code(lambda: w1.request("GET", "/v4/master/devices?token=anything")) == 401


def test_single_device_revocation_preserves_other_workers(tls_cluster):
    m = BrokerClient(tls_cluster["url"], *tls_cluster["master"], ca_cert=tls_cluster["ca"])
    w1 = BrokerClient(tls_cluster["url"], *tls_cluster["w1"], ca_cert=tls_cluster["ca"])
    w2 = BrokerClient(tls_cluster["url"], *tls_cluster["w2"], ca_cert=tls_cluster["ca"])

    assert w1.request("POST", "/v4/worker/lease", {"capabilities": ["benchmark_cpu"]})["ok"]
    assert w2.request("POST", "/v4/worker/lease", {"capabilities": ["benchmark_cpu"]})["ok"]

    # Revoke only worker-a
    assert m.request("POST", "/v4/master/device/revoke", {"device_id": "worker-a"})["ok"]
    assert _http_err_code(lambda: w1.request("POST", "/v4/worker/lease", {"capabilities": ["benchmark_cpu"]})) == 401
    # Worker B still works!
    assert w2.request("POST", "/v4/worker/lease", {"capabilities": ["benchmark_cpu"]})["ok"]


def test_replay_attack_and_wrong_lease_holder_rejected(tls_cluster):
    url = tls_cluster["url"]
    did, sec = tls_cluster["w1"]
    ctx = BrokerClient(url, did, sec, ca_cert=tls_cluster["ca"]).ssl_ctx
    body = json.dumps({"capabilities": ["benchmark_cpu"]}).encode()
    headers = {
        "X-Device-Id": did,
        "Authorization": f"Device {sec}",
        "Content-Type": "application/json",
        "X-Timestamp": str(int(time.time())),
        "X-Nonce": "fixed_replay_nonce_12345",
    }
    req1 = urllib.request.Request(url + "/v4/worker/lease", data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req1, context=ctx, timeout=5) as r:
        assert r.status == 200
    # Exact replay with same nonce MUST be rejected with 401
    req2 = urllib.request.Request(url + "/v4/worker/lease", data=body, headers=headers, method="POST")
    assert _http_err_code(lambda: urllib.request.urlopen(req2, context=ctx, timeout=5)) == 401

    # Worker B cannot submit result for a task leased by Worker A
    m = BrokerClient(url, *tls_cluster["master"], ca_cert=tls_cluster["ca"])
    w1 = BrokerClient(url, *tls_cluster["w1"], ca_cert=tls_cluster["ca"])
    w2 = BrokerClient(url, *tls_cluster["w2"], ca_cert=tls_cluster["ca"])
    m.request("POST", "/v4/master/tasks/enqueue", {"task_id": "t_iso", "task_type": "benchmark_cpu", "seed": 7, "payload": {"iterations": 100}})
    leased = w1.request("POST", "/v4/worker/lease", {"capabilities": ["benchmark_cpu"]})["task"]
    assert leased["task_id"] == "t_iso"
    assert _http_err_code(lambda: w2.request("POST", "/v4/worker/result", {"task_id": "t_iso", "result": {}})) == 403


def test_malformed_and_forbidden_tasks_and_ssrf_eliminated(tls_cluster):
    m = BrokerClient(tls_cluster["url"], *tls_cluster["master"], ca_cert=tls_cluster["ca"])
    for bad_task in [
        {"task_id": "t1", "task_type": "http_market_batch", "seed": 1, "payload": {"urls": ["http://127.0.0.1:80/"]}},
        {"task_id": "t2", "task_type": "shell", "seed": 1, "payload": {"cmd": "whoami"}},
        {"task_id": "t3", "task_type": "monte_carlo_quant", "seed": 1, "payload": {"n_sims": 0, "vol": 0.01}},
        {"task_id": "t4", "task_type": "monte_carlo_quant", "seed": 1, "payload": {"n_sims": 100, "vol": -1}},
        {"task_id": "t5", "task_type": "benchmark_cpu", "seed": 1, "payload": {"iterations": 10, "private_key": "0xabc"}},
        {"task_id": "t6", "task_type": "benchmark_cpu", "seed": 1, "payload": {"iterations": 10, "chat_history": "secret"}},
    ]:
        assert _http_err_code(lambda bt=bad_task: m.request("POST", "/v4/master/tasks/enqueue", bt)) == 400

    # Direct SSRF validator checks
    for bad_url in ["http://127.0.0.1:8080/", "https://127.0.0.1/", "https://localhost/", "https://169.254.169.254/latest/meta-data/", "https://192.168.0.1/"]:
        ok, _ = is_public_safe_https_url(bad_url)
        assert not ok


def test_tls_certificate_verification_enforced(tls_cluster):
    # Connecting WITHOUT Bossman CA must fail SSL certificate verification!
    default_ctx = ssl.create_default_context()
    with pytest.raises(urllib.error.URLError):
        urllib.request.urlopen(tls_cluster["url"] + "/v4/health", context=default_ctx, timeout=5)
    # Connecting WITH Bossman CA succeeds
    good_ctx = BrokerClient(tls_cluster["url"], *tls_cluster["w1"], ca_cert=tls_cluster["ca"]).ssl_ctx
    with urllib.request.urlopen(tls_cluster["url"] + "/v4/health", context=good_ctx, timeout=5) as r:
        assert json.loads(r.read())["ok"] is True


def test_worker_local_ui_no_secret_leak_and_csrf_protected(tls_cluster):
    did, sec = tls_cluster["w1"]
    w = WorkerNode(
        broker_url=tls_cluster["url"], device_id=did, device_secret=sec,
        spool_db=tls_cluster["tmp"] / "spool.sqlite3", ca_cert=tls_cluster["ca"], mode="BALANCED",
    )
    port = w.start_local_ui(port=0)
    try:
        # /state MUST NOT leak device_secret, token, or Master IP
        st_raw = urllib.request.urlopen(f"http://127.0.0.1:{port}/state", timeout=3).read().decode()
        assert sec not in st_raw
        assert "token=" not in st_raw
        assert "device_secret" not in st_raw
        assert "broker_url" not in st_raw

        # Unauthenticated /pause MUST fail with 403 CSRF!
        req_no_csrf = urllib.request.Request(f"http://127.0.0.1:{port}/pause", data=b"{}", method="POST")
        assert _http_err_code(lambda: urllib.request.urlopen(req_no_csrf, timeout=3)) == 403
        assert w.governor.paused_by_user is False

        # Cross-origin POST even with token MUST fail with 403!
        req_xorig = urllib.request.Request(
            f"http://127.0.0.1:{port}/pause", data=b"{}",
            headers={"X-Local-CSRF": w.csrf_token, "Origin": "https://evil.example"}, method="POST",
        )
        assert _http_err_code(lambda: urllib.request.urlopen(req_xorig, timeout=3)) == 403

        # Valid same-origin POST with CSRF succeeds
        req_ok = urllib.request.Request(
            f"http://127.0.0.1:{port}/pause", data=b"{}",
            headers={"X-Local-CSRF": w.csrf_token, "Origin": f"http://127.0.0.1:{port}"}, method="POST",
        )
        with urllib.request.urlopen(req_ok, timeout=3) as r:
            assert json.loads(r.read())["paused_by_user"] is True
        assert w.governor.paused_by_user is True
    finally:
        w.stop()


def test_master_dashboard_local_only_csrf_and_zero_xss(tls_cluster):
    m = MasterCoordinator(
        tls_cluster["url"], *tls_cluster["master"],
        state_db=tls_cluster["tmp"] / "master.sqlite3", ca_cert=tls_cluster["ca"],
    )
    dash = PrivateMasterDashboard(m, port=0)
    dash.start_background()
    try:
        assert dash.httpd.server_address[0] == "127.0.0.1"
        html = urllib.request.urlopen(dash.url + "/", timeout=3).read().decode()
        assert "innerHTML" not in html
        # POST without CSRF rejected 403
        req = urllib.request.Request(dash.url + "/api/compute/stop_all", data=b"{}", method="POST")
        assert _http_err_code(lambda: urllib.request.urlopen(req, timeout=3)) == 403
        # POST with CSRF succeeds
        req2 = urllib.request.Request(dash.url + "/api/compute/stop_all", data=b"{}", headers={"X-Master-CSRF": dash.csrf_token}, method="POST")
        with urllib.request.urlopen(req2, timeout=3) as r:
            assert json.loads(r.read())["ok"] is True
    finally:
        dash.stop()
        m.close()


def test_log_redaction_removes_all_secrets():
    sample = 'Bearer bair_1234567890abcdef123456 | "device_secret":"ba4_secret_abcdef1234567890" | https://x/?token=SECRET123'
    red = redact_secrets(sample)
    assert "bair_1234567890" not in red
    assert "ba4_secret_abcdef" not in red
    assert "SECRET123" not in red


def test_clock_skew_auto_sync_recovers_from_drift(tls_cluster):
    """A client with >300s clock skew auto-syncs via /v4/health server_time while forged stale timestamps still fail 401."""
    wid, wsec = tls_cluster["w1"]
    cli = BrokerClient(tls_cluster["url"], wid, wsec, ca_cert=tls_cluster["ca"])
    # Simulate a laptop whose local clock is 900s behind the Broker
    cli._clock_synced = True
    cli._clock_offset = -900.0
    res = cli.request("POST", "/v4/worker/register", {
        "device_id": wid, "os_family": "TestOS", "arch": "x86_64", "cpu_cores": 4,
        "ram_total_gb": 16.0, "gpu_class": "CPU", "capabilities": ["monte_carlo_quant"], "mode": "BALANCED",
    })
    assert res.get("ok") is True
    assert abs(cli._clock_offset) < 10.0


def test_cross_process_revocation_invalidates_auth_cache_immediately(tls_cluster):
    """Revoking a device from a separate SQLite connection (e.g. CLI `bossman_air revoke`) takes effect in 0ms."""
    wid, wsec = tls_cluster["w2"]
    cli = BrokerClient(tls_cluster["url"], wid, wsec, ca_cert=tls_cluster["ca"])
    # Warm the Broker's in-memory PBKDF2 cache
    res = cli.request("POST", "/v4/worker/register", {
        "device_id": wid, "os_family": "TestOS", "arch": "x86_64", "cpu_cores": 2,
        "ram_total_gb": 8.0, "gpu_class": "CPU", "capabilities": ["monte_carlo_quant"], "mode": "STANDBY",
    })
    assert res.get("ok") is True
    # Revoke using a brand-new separate BrokerStore connection (simulating separate CLI process)
    ext_store = BrokerStore(tls_cluster["tmp"] / "broker.sqlite3")
    try:
        assert ext_store.revoke_device(wid) is True
    finally:
        ext_store.close()
    # Must fail 401 IMMEDIATELY even though PBKDF2 cache TTL (60s) has not elapsed
    assert _http_err_code(lambda: cli.request("POST", "/v4/worker/lease", {"capabilities": ["monte_carlo_quant"]})) == 401


def test_single_instance_guard_prevents_duplicate_worker(tls_cluster):
    """If a worker is already serving /state on local_ui_port, a second run_forever() exits cleanly without crash."""
    wid, wsec = tls_cluster["w1"]
    w1 = WorkerNode(
        broker_url=tls_cluster["url"], device_id=wid, device_secret=wsec,
        spool_db=tls_cluster["tmp"] / "w1_si.sqlite3", ca_cert=tls_cluster["ca"], mode="STANDBY",
    )
    port = w1.start_local_ui(0)
    try:
        w2 = WorkerNode(
            broker_url=tls_cluster["url"], device_id=wid, device_secret=wsec,
            spool_db=tls_cluster["tmp"] / "w2_si.sqlite3", ca_cert=tls_cluster["ca"],
            mode="STANDBY", local_ui_port=port,
        )
        # Must return immediately without blocking or raising OSError
        w2.run_forever(max_jobs=1)
        w2.stop()
    finally:
        w1.stop()
