"""Sections 6 & 7 — OS Background Service & Reboot Proof Harness Tests."""
from __future__ import annotations

from pathlib import Path

from bossman_air.service_install import (
    disable_autostart,
    get_os_boot_id,
    install_autostart,
    render_linux_systemd_unit,
    render_macos_launchd_plist,
    render_windows_task_xml,
)
from tools.reboot_proof import record_boot_checkpoint


def test_service_templates_least_privilege_and_transparent():
    win = render_windows_task_xml("C:\\Python\\pythonw.exe", "C:\\Air", "C:\\Air\\cfg.json")
    assert "<RunLevel>LeastPrivilege</RunLevel>" in win
    assert "<DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>" in win
    assert "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>" in win

    mac = render_macos_launchd_plist("/usr/bin/python3", "/opt/air", "/opt/air/cfg.json", "/opt/air/logs")
    assert "<key>ProcessType</key><string>Background</string>" in mac
    assert "<key>Nice</key><integer>10</integer>" in mac

    lin = render_linux_systemd_unit("/usr/bin/python3", "/opt/air", "/opt/air/cfg.json")
    assert "NoNewPrivileges=true" in lin
    assert "CPUQuota=75%" in lin


def test_consent_and_deliberate_disable_never_resurrects(tmp_path: Path):
    cfg = tmp_path / "cfg.json"
    cfg.write_text("{}", encoding="utf-8")

    # Without explicit consent -> blocked
    r_no = install_autostart(tmp_path, cfg, tmp_path, explicit_consent=False, dry_run=True)
    assert r_no["ok"] is False and r_no["error"] == "explicit_owner_consent_required"

    # With consent -> succeeds
    r_yes = install_autostart(tmp_path, cfg, tmp_path, explicit_consent=True, dry_run=True)
    assert r_yes["ok"] is True

    # Owner disables autostart -> marker created
    r_dis = disable_autostart(tmp_path, dry_run=True)
    assert r_dis["ok"] is True

    # Subsequent automatic install MUST REFUSE to resurrect autostart!
    r_res = install_autostart(tmp_path, cfg, tmp_path, explicit_consent=True, dry_run=True)
    assert r_res["ok"] is False and r_res["error"] == "autostart_deliberately_disabled_by_user"


def test_reboot_proof_never_fakes_verified_on_single_boot(tmp_path: Path):
    bid = get_os_boot_id()
    assert bid and bid != "unknown_boot_id"
    ev_file = tmp_path / "reboot_evidence.json"
    # Even 3 entries on the SAME OS boot_id MUST stay REAL_DEVICE_TEST_PENDING (never fake VERIFIED!)
    for i in range(3):
        rep = record_boot_checkpoint(ev_file, "dev-win-1", f"t_{i}", "abc123", verified=True)
    assert rep["distinct_verified_boots"] == 1
    assert rep["status"] == "REAL_DEVICE_TEST_PENDING"


def test_1click_pairing_code_roundtrip_and_apply(tmp_path: Path):
    from bossman_air.setup_gui import apply_pairing_and_start, decode_pairing_code, encode_pairing_code
    code = encode_pairing_code("https://broker.example:8792", "laptop-test-01", "ba4_dummy_secret_for_unit_test_1234567890", "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----", "BALANCED")
    assert code.startswith("PAIR-")
    dec = decode_pairing_code(code)
    assert dec["broker_url"] == "https://broker.example:8792"
    assert dec["device_id"] == "laptop-test-01"
    assert dec["mode"] == "BALANCED"

    pkg_root = Path(__file__).resolve().parent.parent
    inst = tmp_path / "inst"
    res = apply_pairing_and_start(code, inst, pkg_root, enable_autostart=True, launch_now=False, dry_run_service=True)
    assert res["ok"] is True
    assert (inst / "state" / "worker_config.json").is_file()
    assert (inst / "state" / "ca.crt").is_file()
    assert (inst / "bossman_air" / "worker.py").is_file()
