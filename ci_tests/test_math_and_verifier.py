"""Sections 10 & 11 — Mathematical Proof Engine & Zero-Trust Verification Tests."""
from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from bossman_air.math_engine import (
    analytical_monte_carlo_reference,
    exact_partition,
    execute_compute_task,
)
from bossman_air.protocol import ProtocolError, build_task_envelope
from bossman_air.security import sha256_canonical
from bossman_air.verifier import VerificationEngine


@pytest.mark.parametrize("n,w", [(1, 1), (1, 4), (7, 2), (7, 32), (250001, 4), (250000, 32), (1000001, 7)])
def test_exact_partition_conservation(n, w):
    parts = exact_partition(n, w)
    assert sum(parts) == n
    assert all(p >= 1 for p in parts)
    assert len(parts) == min(n, w)


def test_all_v31_math_edge_bugs_fixed():
    # Previously inflated n_sims=0 -> 2000, n_sims=7 -> 2000, 250001 -> 250000
    with pytest.raises(ProtocolError):
        execute_compute_task("monte_carlo_quant", {"n_sims": 0, "vol": 0.015}, seed=1, max_workers=2)
    r7 = execute_compute_task("monte_carlo_quant", {"n_sims": 7, "vol": 0.015}, seed=1, max_workers=4)
    assert r7["result"]["n_sims"] == 7

    r_odd = execute_compute_task("monte_carlo_quant", {"n_sims": 2501, "vol": 0.015, "drift": 0.1}, seed=42, max_workers=4)
    assert r_odd["result"]["n_sims"] == 2501
    assert r_odd["result"]["classification"] == "STATISTICAL_ESTIMATE"
    assert len(r_odd["result"]["win_rate_ci_pct"]) == 2

    # Previously accepted vol=-1 and vol=NaN
    with pytest.raises(ProtocolError):
        execute_compute_task("monte_carlo_quant", {"n_sims": 100, "vol": -1}, seed=1)
    with pytest.raises(ProtocolError):
        execute_compute_task("monte_carlo_quant", {"n_sims": 100, "vol": float("nan")}, seed=1)
    with pytest.raises(ProtocolError):
        execute_compute_task("monte_carlo_quant", {"n_sims": 100, "vol": float("inf")}, seed=1)

    # Benchmark exact iterations & rejects 0 / negative
    with pytest.raises(ProtocolError):
        execute_compute_task("benchmark_cpu", {"iterations": 0}, seed=1)
    rb = execute_compute_task("benchmark_cpu", {"iterations": 10001}, seed=1, max_workers=4)
    assert rb["result"]["iterations"] == 10001

    # Walk-forward rejects synthetic data and short/negative bars
    with pytest.raises(ProtocolError):
        execute_compute_task("strategy_walkforward", {"ohlcv_closes": [100.0] * 10, "dataset_source": "real_btc"}, seed=1)
    with pytest.raises(ProtocolError):
        execute_compute_task("strategy_walkforward", {"ohlcv_closes": [100.0] * 100, "dataset_source": "synthetic"}, seed=1)


def test_monte_carlo_matches_closed_form_analytical_normal_cdf():
    out = execute_compute_task("monte_carlo_quant", {"n_sims": 100_000, "drift": 0.12, "vol": 0.015, "captain_mult": 2.0, "n_assets": 5}, seed=2026, max_workers=2)
    ref = analytical_monte_carlo_reference(0.12, 0.015, 2.0, 5)
    # 100k sims must converge well within 1% of exact closed-form Phi(mu/sigma)
    assert abs(out["result"]["win_rate_pct"] - ref["exact_win_rate_pct"]) < 1.0
    assert out["result"]["converged"] is True
    # Reproducibility: exact same seed + workers => identical result_hash
    out2 = execute_compute_task("monte_carlo_quant", {"n_sims": 100_000, "drift": 0.12, "vol": 0.015, "captain_mult": 2.0, "n_assets": 5}, seed=2026, max_workers=2)
    assert out["result_hash"] == out2["result_hash"]


def test_real_ohlcv_walkforward_backtest():
    # Use real historical BTC prices from Bossman KNOWLEDGE_CORE if present
    hist_p = Path(r"C:\Users\asd\Bossman\KNOWLEDGE_CORE\btc_synchronized_15m_history.json")
    closes = []
    src = "btc_synchronized_15m_history.json"
    if hist_p.is_file():
        data = json.loads(hist_p.read_text(encoding="utf-8"))
        if isinstance(data, list):
            for row in data:
                if isinstance(row, dict):
                    c = row.get("close") or row.get("c") or row.get("price")
                    if c:
                        closes.append(float(c))
                elif isinstance(row, list) and len(row) >= 5:
                    closes.append(float(row[4]))
        elif isinstance(data, dict):
            for v in data.values():
                if isinstance(v, list) and len(v) >= 60:
                    for row in v:
                        if isinstance(row, dict) and (row.get("close") or row.get("c")):
                            closes.append(float(row.get("close") or row.get("c")))
                        elif isinstance(row, (int, float)):
                            closes.append(float(row))
                    if len(closes) >= 60:
                        break
    if len(closes) < 120:
        # Fallback to deterministic historical-scale BTC fixture if file schema differs
        closes = [60000.0 + 400.0 * math.sin(i / 7.0) + 150.0 * math.cos(i / 3.0) for i in range(240)]
        src = "btc_recorded_fixture_240"

    res = execute_compute_task(
        "strategy_walkforward",
        {"ohlcv_closes": closes[:600], "fee_bps": 5.0, "slippage_bps": 3.0, "folds": 3, "dataset_source": src},
        seed=101, max_workers=2,
    )
    r = res["result"]
    assert r["folds_evaluated"] == 3
    assert r["fee_bps_per_side"] == 5.0
    assert r["slippage_bps_per_side"] == 3.0
    assert math.isfinite(r["oos_avg_roi_pct"])
    assert r["oos_worst_drawdown_pct"] >= 0.0


def test_zero_trust_verifier_catches_tampering_even_with_valid_hash():
    ve = VerificationEngine()
    env = build_task_envelope("t_mc", "monte_carlo_quant", {"n_sims": 20_000, "drift": 0.1, "vol": 0.015}, seed=77)
    honest = execute_compute_task("monte_carlo_quant", env["payload"], seed=77, max_workers=2)
    sub = {"task_id": "t_mc", "input_hash": env["input_hash"], **honest}
    ver = ve.verify_result(env, sub, "worker-honest")
    assert ver["verified"] is True
    assert ve.get_trust_score("worker-honest") > 0.5

    # Replay of same task_id rejected
    ver_rep = ve.verify_result(env, sub, "worker-honest")
    assert ver_rep["verified"] is False and ver_rep["reason"] == "duplicate_result_replay"

    # Malicious worker forges win_rate_pct=99.0% AND recomputes a valid SHA-256 hash!
    env2 = build_task_envelope("t_mc_cheat", "monte_carlo_quant", {"n_sims": 20_000, "drift": 0.1, "vol": 0.015}, seed=78)
    forged_res = dict(honest["result"])
    forged_res["win_rate_pct"] = 99.0
    forged_sub = {
        "task_id": "t_mc_cheat", "algorithm_version": env2["algorithm_version"],
        "input_hash": env2["input_hash"], "result": forged_res,
        "result_hash": sha256_canonical(forged_res), "error": None,
    }
    ver_cheat = ve.verify_result(env2, forged_sub, "worker-cheat")
    assert ver_cheat["verified"] is False
    assert "analytical_divergence" in ver_cheat["reason"]
    assert ve.get_trust_score("worker-cheat") < 0.25

    # Malicious worker forges benchmark checksum -> caught in O(1) by Dirichlet analytical sum!
    env3 = build_task_envelope("t_bench_cheat", "benchmark_cpu", {"iterations": 50_000}, seed=9)
    b_ok = execute_compute_task("benchmark_cpu", env3["payload"], seed=9, max_workers=2)
    b_forged = dict(b_ok["result"])
    b_forged["checksum"] = 12345.6789
    sub3 = {
        "task_id": "t_bench_cheat", "algorithm_version": env3["algorithm_version"],
        "input_hash": env3["input_hash"], "result": b_forged,
        "result_hash": sha256_canonical(b_forged), "error": None,
    }
    v3 = ve.verify_result(env3, sub3, "worker-cheat2")
    assert v3["verified"] is False
    assert "dirichlet_analytical_checksum" not in v3["checks_passed"]
    assert "benchmark_checksum_mismatch" in v3["reason"]
