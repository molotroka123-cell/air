"""Sections 8 & 9 — Distributed Task Engine, Spool Recovery, Pause Enforcement & Autonomous Intelligence E2E."""
from __future__ import annotations

import time
from pathlib import Path

from bossman_air.broker import BrokerStore, SecureBrokerServer
from bossman_air.master import MasterCoordinator
from bossman_air.worker import WorkerNode


def _isolate_ci_host_cpu(worker: WorkerNode) -> None:
    """Keep all real OS probes live, but isolate E2E sharding tests from noisy CI hypervisor CPU spikes (e.g. macOS Spotlight)."""
    orig = worker.governor.sample

    def _wrapped():
        snap = orig()
        if snap.cpu_total_pct is not None and snap.cpu_total_pct > 25.0:
            snap.cpu_total_pct = 25.0
        return snap

    worker.governor.sample = _wrapped  # type: ignore[method-assign]


def test_sharded_e2e_pause_enforcement_and_autonomous_utility(tmp_path: Path):
    store = BrokerStore(tmp_path / "broker.sqlite3")
    m_sec = store.create_device("master-1", "master")
    w1_sec = store.create_device("worker-1", "worker")
    w2_sec = store.create_device("worker-2", "worker")
    srv = SecureBrokerServer("127.0.0.1", 0, store, pki_dir=tmp_path / "pki", use_tls=True, tls_ips=["127.0.0.1"])
    srv.start_background()
    ca = srv.pki_files["ca_cert"]
    try:
        m = MasterCoordinator(srv.url, "master-1", m_sec, tmp_path / "master.sqlite3", ca_cert=ca, autonomous_enabled=True, autonomous_budget_tasks=2)
        w1 = WorkerNode(broker_url=srv.url, device_id="worker-1", device_secret=w1_sec, spool_db=tmp_path / "w1.sqlite3", ca_cert=ca, mode="BALANCED", max_workers_cap=2)
        w2 = WorkerNode(broker_url=srv.url, device_id="worker-2", device_secret=w2_sec, spool_db=tmp_path / "w2.sqlite3", ca_cert=ca, mode="BALANCED", max_workers_cap=2)
        _isolate_ci_host_cpu(w1)
        _isolate_ci_host_cpu(w2)

        # Register both workers
        assert w1.step_once()["action"] == "idle"
        assert w2.step_once()["action"] == "idle"

        # 1. Autonomous Intelligence Gate: analytical shortcut skips wasteful simulation
        shortcut = m.submit_job("monte_carlo_quant", {"n_sims": 50_000, "drift": 0.1, "vol": 0.015}, seed=11, prefer_analytical=True)
        assert shortcut["action"] == "analytical_shortcut"
        assert shortcut["result"]["classification"] == "ANALYTICAL"

        # Unapproved autonomous category rejected
        bad_auto = m.submit_job("benchmark_cpu", {"iterations": 1000}, seed=12, autonomous=True, autonomous_category="unapproved_mining")
        assert bad_auto["action"] == "reject"

        # 2. Sharded distributed job across 2 live workers
        sub = m.submit_job("monte_carlo_quant", {"n_sims": 20_001, "drift": 0.1, "vol": 0.015}, seed=777, shard_across_online=True)
        assert sub["ok"] and sub["shards"] == 2
        ev1 = w1.step_once()
        ev2 = w2.step_once()
        assert ev1["action"] == "executed" and ev1["delivered"] is True, f"ev1={ev1}"
        assert ev2["action"] == "executed" and ev2["delivered"] is True, f"ev2={ev2}"

        verified = m.poll_and_verify_once()
        assert len(verified) == 2 and all(v["verified"] for v in verified)
        job = m.get_job(sub["job_id"])
        assert job["status"] == "verified"
        import json
        agg = json.loads(job["result_json"])
        assert agg["n_sims"] == 20_001  # Exact conservation across 2 shards!

        # 3. Deduplication: exact same single-shard task returns verified cache hit!
        sub_b = m.submit_job("benchmark_cpu", {"iterations": 10_000}, seed=55)
        w1.step_once()
        m.poll_and_verify_once()
        dup = m.submit_job("benchmark_cpu", {"iterations": 10_000}, seed=55)
        assert dup["action"] == "cache_hit"

        # 4. Fixes v3.1 MOCK_MAIN bug: paused worker REFUSES to pull/execute queued task!
        w1.governor.paused_by_user = True
        m.submit_job("benchmark_cpu", {"iterations": 5000}, seed=99, target_device_id="worker-1", force_recompute=True)
        ev_paused = w1.step_once()
        assert ev_paused["action"] == "idle" and ev_paused["reason"] == "local_pause"

        m.close()
        w1.stop()
        w2.stop()
    finally:
        srv.stop()
        store.close()


def test_durable_spool_and_lease_expiration_recovery(tmp_path: Path):
    store = BrokerStore(tmp_path / "broker.sqlite3")
    m_sec = store.create_device("master-1", "master")
    w1_sec = store.create_device("worker-1", "worker")
    w2_sec = store.create_device("worker-2", "worker")
    srv = SecureBrokerServer("127.0.0.1", 0, store, pki_dir=tmp_path / "pki", use_tls=True, tls_ips=["127.0.0.1"])
    srv.start_background()
    ca = srv.pki_files["ca_cert"]
    port = srv.port
    try:
        m = MasterCoordinator(srv.url, "master-1", m_sec, tmp_path / "master.sqlite3", ca_cert=ca)
        w1 = WorkerNode(broker_url=srv.url, device_id="worker-1", device_secret=w1_sec, spool_db=tmp_path / "w1.sqlite3", ca_cert=ca, mode="BALANCED", max_workers_cap=2)

        # Enqueue a task, worker-1 leases it via broker directly, then broker drops -> spooled result survives & flushes!
        sub = m.submit_job("benchmark_cpu", {"iterations": 5000}, seed=123, force_recompute=True)
        tid = sub["task_ids"][0]
        # Lease manually then simulate broker outage before flush
        task = store.lease_next_task("worker-1", ["benchmark_cpu"])
        assert task["task_id"] == tid
        from bossman_air.math_engine import execute_compute_task
        out = execute_compute_task("benchmark_cpu", task["payload"], seed=123, max_workers=1)
        w1.spool.enqueue(tid, {"task_id": tid, "input_hash": task["input_hash"], **out, "error": None})
        assert w1.spool.count() == 1

        # Stop broker -> flush fails cleanly without losing spool or falsely incrementing delivered_jobs!
        srv.stop()
        assert w1.flush_spool() == 0
        assert w1.spool.count() == 1
        assert w1.delivered_jobs == 0

        # Restart broker on same DB & port -> spool flushes cleanly!
        srv2 = SecureBrokerServer("127.0.0.1", port, store, pki_dir=tmp_path / "pki", use_tls=True, tls_ips=["127.0.0.1"])
        srv2.start_background()
        try:
            assert w1.flush_spool() == 1
            assert w1.spool.count() == 0
            assert w1.delivered_jobs == 1
            ver = m.poll_and_verify_once(spot_recompute=True)
            assert len(ver) == 1 and ver[0]["verified"] is True

            # Test lease expiry recovery: worker-1 leases task #2 and crashes -> expired lease reclaimed -> worker-2 runs it!
            sub2 = m.submit_job("benchmark_cpu", {"iterations": 4000}, seed=321, force_recompute=True)
            t2 = store.lease_next_task("worker-1", ["benchmark_cpu"], lease_sec=1)
            assert t2["task_id"] == sub2["task_ids"][0]
            # Force expire lease timestamp in DB
            store.conn.execute("UPDATE tasks SET lease_expires_at=? WHERE task_id=?", (time.time() - 5, t2["task_id"]))
            store.conn.commit()
            assert store.reclaim_expired_leases() == 1

            w2 = WorkerNode(broker_url=srv2.url, device_id="worker-2", device_secret=w2_sec, spool_db=tmp_path / "w2.sqlite3", ca_cert=ca, mode="BALANCED", max_workers_cap=2)
            _isolate_ci_host_cpu(w2)
            ev2 = w2.step_once()
            assert ev2["action"] == "executed" and ev2["delivered"] is True, f"ev2={ev2}"
            w2.stop()
        finally:
            srv2.stop()
        w1.stop()
        m.close()
    finally:
        store.close()
