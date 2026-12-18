import json
import os
import time

import pytest

from system.energy import EnergyMeter, EnergyRun, load_energy_config, rapl_access, split_by_step

CONFIG = {"country_iso_code": "LKA", "cpu_power_w": 15, "ram_power_w": 10, "pue": 1.0}


def _config(tmp_path, **changes):
    path = tmp_path / "codecarbon.json"
    path.write_text(json.dumps({**CONFIG, "notes": {"about": "ignored"}, **changes}))
    return path


@pytest.fixture
def denied_counter(tmp_path):
    """A RAPL counter the user may not read, as /sys/class/powercap/intel-rapl:0/energy_uj is without sudo."""
    if os.geteuid() == 0:
        pytest.skip("root reads every file")
    counter = tmp_path / "energy_uj"
    counter.write_text("123456\n")
    counter.chmod(0)
    return counter


def test_machine_settings_are_read_from_the_config_file(tmp_path):
    cfg = load_energy_config(_config(tmp_path))
    assert (cfg.country_iso_code, cfg.cpu_power_w, cfg.ram_power_w, cfg.pue) == ("LKA", 15.0, 10.0, 1.0)


def test_the_repository_config_file_loads():
    load_energy_config()


@pytest.mark.parametrize("changes", [{"cpu_power_w": None}, {"tdp": 15}])
def test_a_missing_or_unknown_setting_is_refused(tmp_path, changes):
    data = {**CONFIG, **changes}
    data = {k: v for k, v in data.items() if v is not None}
    path = tmp_path / "codecarbon.json"
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="codecarbon.json"):
        load_energy_config(path)


def test_rapl_access_says_whether_the_counter_can_be_read(tmp_path, denied_counter):
    readable = tmp_path / "readable_uj"
    readable.write_text("123456\n")
    assert rapl_access(readable) == (True, "readable")
    ok, why = rapl_access(denied_counter)
    assert not ok and "permission denied" in why
    ok, why = rapl_access(tmp_path / "missing")
    assert not ok and "no RAPL counter" in why


def test_interval_energy_is_split_among_the_steps_it_overlaps():
    intervals = [(0.0, 1.0, 10.0), (1.0, 2.0, 20.0), (2.0, 3.0, 6.0)]
    steps = [{"name": "LLM", "start": 0.0, "end": 1.5}, {"name": "query_flows", "start": 1.5, "end": 2.0},
             {"name": "LLM", "start": 2.5, "end": 3.0}]
    assert split_by_step(intervals, steps) == {"LLM": 23.0, "query_flows": 10.0, "other": 3.0}


def test_cpu_energy_is_estimated_from_load_when_rapl_cannot_be_read(tmp_path, denied_counter):
    meter = EnergyMeter(load_energy_config(_config(tmp_path)), counter=denied_counter)
    try:
        assert meter.info["cpu"] == ("estimated: 15 W x (0.1 + 0.9 x CPU load^3), CodeCarbon's curve "
                                     "(RAPL: permission denied; run with sudo to measure)")
        assert meter.info["ram"] == "estimated: 10 W"
        t0, cpu0, ram0, co2_0 = meter.read()
        end = time.time() + 1.0
        while time.time() < end:
            pass
        t1, cpu1, ram1, co2_1 = meter.read()
    finally:
        meter.stop()
    seconds = t1 - t0
    assert 0 < (cpu1 - cpu0) / seconds <= 15.0 + 0.1      # never above the configured CPU power
    assert (ram1 - ram0) / seconds == pytest.approx(10.0, rel=0.05)
    assert co2_1 > co2_0


class ScriptedMeter:
    """Running totals (time, CPU J, RAM J, CO2 g), as EnergyMeter.read() gives them."""
    info = {"cpu": "estimated", "ram": "estimated: 10 W", "codecarbon_cpu_mode": "cpu_load",
            "country_iso_code": "LKA", "pue": 1.0}

    def __init__(self, readings):
        self.readings = list(readings)

    def read(self):
        return self.readings.pop(0)


def test_a_run_counts_its_energy_up_to_its_end_not_its_last_sample():
    meter = ScriptedMeter([(100.0, 0.0, 0.0, 0.0), (101.0, 12.0, 10.0, 0.01), (101.4, 15.0, 14.0, 0.0145)])
    run = EnergyRun(meter, t0=100.0)
    assert run.sample() == {"cpu_power_w": 12.0, "ram_power_w": 10.0}
    run.finish()  # the question ended 0.4 s after the last sample
    summary = run.summary([{"name": "LLM", "start": 0.0, "end": 1.4}])
    assert (summary["cpu_j"], summary["ram_j"], summary["total_j"], summary["measured_s"]) == (15.0, 14.0, 29.0, 1.4)
    assert summary["co2_g"] == 0.0145 and summary["by_step"] == {"LLM": {"j": 29.0, "share": 1.0, "co2_g": 0.0145}}
