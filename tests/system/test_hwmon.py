import csv
import json
import os
import subprocess
import sys
import textwrap
import time

import pytest
from datetime import datetime, timezone

from system.hwmon import HardwareMonitor, battery_energy, monitor_from_env, steps_from_events
from system.trace import TraceEvent
from tests.system.conftest import REPO
from tests.system.test_energy import denied_counter  # noqa: F401 - a fixture
from tests.system.test_hwsensors import _cpu, _laptop

PNG = b"\x89PNG\r\n\x1a\n"


def _event(kind, name, started_at, duration_ms):
    return TraceEvent("EV-0001", "S1", 1, kind, name, "ok", started_at, duration_ms)


def test_steps_turn_model_calls_into_llm_spans_in_seconds_from_the_run_start():
    t0 = datetime(2026, 12, 15, 10, 0, 0, tzinfo=timezone.utc).timestamp()
    events = [_event("model", "action", "2026-12-15T10:00:01.000+00:00", 2000.0),
              _event("tool", "query_flows", "2026-12-15T10:00:03.000+00:00", 500.0),
              _event("model", "action", "2026-12-15T10:00:03.500+00:00", 0.0),     # context full: no time spent
              _event("tool", "run_detector", "2026-12-15T10:00:03.500+00:00", 250.0),
              _event("model", "answer", "2026-12-15T10:00:03.750+00:00", 1250.0)]
    assert steps_from_events(events, t0) == [
        {"name": "LLM", "start": 1.0, "end": 3.0}, {"name": "query_flows", "start": 3.0, "end": 3.5},
        {"name": "run_detector", "start": 3.5, "end": 3.75}, {"name": "LLM", "start": 3.75, "end": 5.0}]


def test_monitor_samples_the_busy_process_and_draws_one_image_per_metric(tmp_path):
    monitor = HardwareMonitor(tmp_path / "hw", interval=0.05)
    run_dir = monitor.start("S1", 3, "Which hosts scanned port 22?")
    began = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    end = time.time() + 1.0
    while time.time() < end:  # keep one core busy, as the LLM would
        pass
    monitor.stop([_event("tool", "query_flows", began, 1000.0)])
    monitor.close()

    assert run_dir == tmp_path / "hw" / "S1" / "run-003"
    rows = list(csv.DictReader((run_dir / "samples.csv").open()))
    assert len(rows) >= 5
    assert max(float(r["proc_cpu_pct"]) for r in rows) >= 50
    assert all(float(r["machine_cpu_pct"]) >= float(r["proc_cpu_pct"]) * 0.5 for r in rows)
    summary = json.loads((run_dir / "summary.json").read_text())
    assert (summary["session_id"], summary["run"], summary["question"]) == ("S1", 3, "Which hosts scanned port 22?")
    assert summary["pids"] == [os.getpid()]
    assert [s["name"] for s in summary["steps"]] == ["query_flows"]
    assert summary["samples"] == len(rows) and summary["proc_cpu_pct"]["max"] >= 50
    images = {p.name: p.read_bytes()[:8] for p in run_dir.glob("*.png")}
    assert {"cpu_percent.png", "cpu_per_core.png", "cpu_freq.png", "ram.png", "disk_io.png"} <= set(images)
    assert ("cpu_temp.png" in images) == (summary["cpu_temp_sensor"] is not None)
    assert ("throttling.png" in images) == (summary["throttling"] is not None)
    assert set(images.values()) == {PNG}
    assert {"battery_w", "throttle_ms", "background_cpu_pct"} <= set(rows[0])
    assert set(summary["conditions"]) == {"start", "end"} and "power_source" in summary["conditions"]["start"]
    assert "throttling" in summary and "battery_energy" in summary and summary["background_cpu_pct"] is not None


def test_wait_returns_once_the_runs_graphs_are_on_disk(tmp_path):
    monitor = HardwareMonitor(tmp_path, interval=0.05)
    run_dir = monitor.start("S1", 1, "q")
    time.sleep(0.5)
    monitor.stop([])
    assert monitor.wait() == (run_dir, json.loads((run_dir / "summary.json").read_text()))
    assert (run_dir / "cpu_percent.png").read_bytes()[:8] == PNG
    assert monitor.wait() is None  # nothing new since


def test_a_run_is_still_written_when_the_chat_process_dies_mid_question(tmp_path):
    script = textwrap.dedent(f"""
        import os, time
        from system.hwmon import HardwareMonitor
        HardwareMonitor({str(tmp_path)!r}, interval=0.05).start("S1", 1, "q")
        time.sleep(0.6)
        os._exit(1)
    """)
    env = {**os.environ, "PYTHONPATH": str(REPO / "src")}
    subprocess.run([sys.executable, "-c", script], env=env, check=False, timeout=30)
    summary = tmp_path / "S1" / "run-001" / "summary.json"
    deadline = time.time() + 30
    while not summary.exists() and time.time() < deadline:
        time.sleep(0.1)
    assert json.loads(summary.read_text())["steps"] == []
    assert (tmp_path / "S1" / "run-001" / "cpu_percent.png").read_bytes()[:8] == PNG


def test_monitoring_is_on_only_when_hw_mon_is_set(tmp_path, monkeypatch):
    monkeypatch.delenv("HW_MON", raising=False)
    assert monitor_from_env(tmp_path / "runs" / "chat") is None
    monkeypatch.setenv("HW_MON", "0")
    assert monitor_from_env(tmp_path / "runs" / "chat") is None
    monkeypatch.setenv("HW_MON", "1")
    monitor = monitor_from_env(tmp_path / "runs" / "chat")
    monitor.close()
    assert monitor.out_dir == tmp_path / "runs" / "hardware-monitoring"
    assert monitor.energy_config == REPO / "configs" / "codecarbon.json"  # CodeCarbon's machine settings


def test_battery_energy_splits_each_interval_by_the_step_running_in_it():
    points = [(0.0, 10.0), (1.0, 10.0), (2.0, 20.0), (3.0, None)]  # on the charger from 3 s: no reading
    steps = [{"name": "LLM", "start": 0.0, "end": 1.5}, {"name": "query_flows", "start": 1.5, "end": 1.5}]
    # 0-1 s: 10 W, all LLM. 1-2 s: 15 W on average, half LLM, half between steps. 2-3 s: not measured.
    assert battery_energy(points, steps) == {"total_j": 25.0, "measured_s": 2.0,
                                             "by_step": {"LLM": 17.5, "other": 7.5}}


def test_battery_energy_is_none_while_on_the_charger():
    assert battery_energy([(0.0, None), (1.0, None)], []) is None


def test_a_run_on_battery_gets_its_energy_power_graph_and_conditions(tmp_path):
    sysfs = tmp_path / "sys"
    _laptop(sysfs, status="Discharging", power_uw=15_000_000)
    _cpu(sysfs, 0, core=0)
    cpufreq = sysfs / "devices/system/cpu/cpu0/cpufreq"
    cpufreq.mkdir(parents=True)
    (cpufreq / "scaling_governor").write_text("powersave\n")
    monitor = HardwareMonitor(tmp_path / "hw", interval=0.05, sys_root=sysfs)
    run_dir = monitor.start("S1", 1, "q")
    time.sleep(0.6)
    monitor.stop([])
    monitor.close()

    rows = list(csv.DictReader((run_dir / "samples.csv").open()))
    assert {r["battery_w"] for r in rows} == {"15.0"} and {r["throttle_ms"] for r in rows} == {"0"}
    summary = json.loads((run_dir / "summary.json").read_text())
    energy = summary["battery_energy"]
    assert energy["total_j"] == round(15 * energy["measured_s"], 1) and energy["measured_s"] > 0.3
    assert energy["by_step"] == {"other": energy["total_j"]}
    assert summary["throttling"] == {"package_events": 0, "package_ms": 0, "core_events": 0, "cores_throttled": 0,
                                     "worst_core_ms": 0}
    start = {"power_source": "battery", "battery_pct": 80, "cpu_governor": "powersave",
             "energy_performance_preference": None, "turbo": None}
    assert summary["conditions"] == {"start": start, "end": start}
    assert {"battery_power.png", "throttling.png"} <= set(summary["images"])
    assert (run_dir / "throttling.png").read_bytes()[:8] == PNG
    assert (run_dir / "battery_power.png").read_bytes()[:8] == PNG


def _energy_config(tmp_path):
    path = tmp_path / "codecarbon.json"
    path.write_text(json.dumps({"country_iso_code": "LKA", "cpu_power_w": 15, "ram_power_w": 10, "pue": 1.0}))
    return path


def test_each_question_gets_codecarbon_power_and_its_energy_per_step(tmp_path, denied_counter):
    monitor = HardwareMonitor(tmp_path / "hw", interval=0.1, energy_config=_energy_config(tmp_path),
                              rapl_counter=denied_counter)
    run_dir = monitor.start("S1", 1, "q")
    began = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    end = time.time() + 1.5
    while time.time() < end:
        pass
    monitor.stop([_event("tool", "query_flows", began, 1000.0)])
    _, summary = monitor.wait()
    monitor.close()

    rows = list(csv.DictReader((run_dir / "samples.csv").open()))
    # CodeCarbon was started before the question, so its readings begin with the first sample
    assert float(rows[0]["t_s"]) < 0.3 and rows[0]["cpu_power_w"] != ""
    assert all(float(r["ram_power_w"]) == pytest.approx(10.0, rel=0.1) for r in rows)
    assert all(0 < float(r["cpu_power_w"]) <= 15.1 for r in rows)
    energy = summary["energy"]
    assert energy["cpu"].startswith("estimated: 15 W x (0.1 + 0.9 x CPU load^3)") and "permission denied" in energy["cpu"]
    assert energy["total_j"] == pytest.approx(energy["cpu_j"] + energy["ram_j"], abs=0.05)
    assert energy["ram_j"] == pytest.approx(10.0 * energy["measured_s"], rel=0.05)
    assert set(energy["by_step"]) <= {"query_flows", "other"} and energy["by_step"]["query_flows"]["j"] > 0
    assert sum(s["j"] for s in energy["by_step"].values()) == pytest.approx(energy["total_j"], abs=0.1)
    assert energy["co2_g"] > 0 and summary["cpu_power_w"]["max"] <= 15.1
    assert {"power.png", "energy_by_step.png"} <= set(summary["images"])
    assert {(run_dir / name).read_bytes()[:8] for name in ("power.png", "energy_by_step.png")} == {PNG}


def test_the_next_questions_helper_is_warmed_up_before_it_is_asked(tmp_path, denied_counter):
    monitor = HardwareMonitor(tmp_path / "hw", interval=0.1, energy_config=_energy_config(tmp_path),
                              rapl_counter=denied_counter)
    waited = []
    for run in (1, 2):
        time.sleep(3.5)  # the user reads the answer and types the next question; CodeCarbon starts meanwhile
        started = time.perf_counter()
        monitor.start("S1", run, "q")
        waited.append(time.perf_counter() - started)
        time.sleep(0.3)
        monitor.stop([])
        monitor.wait()
    monitor.close()
    assert max(waited) < 0.5


def test_a_run_can_be_written_to_a_folder_of_the_callers_choice(tmp_path):
    monitor = HardwareMonitor(tmp_path / "hw", interval=0.05)
    run_dir = monitor.start("S1", 1, "q", run_dir=tmp_path / "inv" / "INV-S1-001" / "hardware")
    monitor.stop([])
    assert run_dir == tmp_path / "inv" / "INV-S1-001" / "hardware" and run_dir.is_dir()
    assert monitor.wait() is not None
    monitor.close()
