"""Sections 4 & 5 — Resource Governor & 5 Compute Modes Tests."""
from __future__ import annotations

from bossman_air.governor import ResourceGovernor, SystemSnapshot


def _snap(**overrides) -> SystemSnapshot:
    base = dict(
        cpu_total_pct=12.0, own_cpu_pct=0.1, own_rss_mb=32.0, ram_total_gb=32.0,
        ram_free_gb=20.0, ram_used_pct=37.5, gpu_pct=0.0, gpu_mem_free_gb=8.0,
        temp_c=52.0, power_source="ac", battery_pct=None, user_idle_sec=120.0,
        user_active=False, heavy_app_running=False, thermal_throttling=False,
        sensors_available={"cpu": True, "temp": True, "gpu": True, "idle": True, "power": True},
    )
    base.update(overrides)
    return SystemSnapshot(**base)


def test_standby_is_zero_compute():
    g = ResourceGovernor(mode="STANDBY")
    d = g.evaluate(_snap(), has_work=True)
    assert d.allow_compute is False
    assert d.recommended_workers == 0


def test_never_100pct_cpu_and_mode_scaling():
    g_eco = ResourceGovernor(mode="ECO")
    g_bal = ResourceGovernor(mode="BALANCED")
    g_trb_denied = ResourceGovernor(mode="TURBO", turbo_allowed=False)
    g_trb_ok = ResourceGovernor(mode="TURBO", turbo_allowed=True)

    d_eco = g_eco.evaluate(_snap())
    d_bal = g_bal.evaluate(_snap())
    d_td = g_trb_denied.evaluate(_snap())
    d_to = g_trb_ok.evaluate(_snap())

    assert d_eco.allow_compute and d_bal.allow_compute and d_to.allow_compute
    assert d_eco.recommended_workers <= d_bal.recommended_workers <= d_to.recommended_workers
    assert d_to.recommended_workers < g_trb_ok.physical_cores  # Never 100% of cores
    assert d_td.effective_mode == "BALANCED"  # TURBO denied without explicit opt-in


def test_battery_thermal_heavy_app_ram_and_missing_sensor_guards():
    g = ResourceGovernor(mode="BALANCED")
    # Battery blocked by default
    assert g.evaluate(_snap(power_source="battery", battery_pct=85.0)).allow_compute is False
    # Thermal throttling blocks compute
    assert g.evaluate(_snap(temp_c=88.0, thermal_throttling=True)).allow_compute is False
    # Heavy app / game blocks compute
    assert g.evaluate(_snap(heavy_app_running=True)).allow_compute is False
    # High user CPU load blocks compute
    assert g.evaluate(_snap(cpu_total_pct=82.0)).allow_compute is False
    # Low RAM blocks Ollama and compute
    assert g.evaluate(_snap(ram_free_gb=1.0)).allow_compute is False
    assert g.evaluate(_snap(ram_free_gb=4.0)).allow_ollama is False
    assert g.evaluate(_snap(ram_free_gb=12.0)).allow_ollama is True

    # Missing temp sensor -> conservative downgrade on TURBO
    gt = ResourceGovernor(mode="TURBO", turbo_allowed=True)
    d_cons = gt.evaluate(_snap(temp_c=None, sensors_available={"cpu": True, "temp": False, "gpu": False, "idle": True, "power": True}))
    assert d_cons.effective_mode == "BALANCED"
    assert d_cons.reason == "ok_conservative"


def test_local_user_pause_and_autonomous_budget():
    g = ResourceGovernor(mode="AUTONOMOUS", autonomous_budget_sec=5.0)
    assert g.evaluate(_snap()).allow_compute is True
    g.record_autonomous_time(5.5)
    d = g.evaluate(_snap())
    assert d.allow_compute is False and d.reason == "autonomous_budget_exhausted"

    g2 = ResourceGovernor(mode="BALANCED")
    g2.paused_by_user = True
    assert g2.evaluate(_snap()).allow_compute is False
