from system.hwsensors import PowerSupply, Throttle, read_conditions, throttle_totals, throttled_ms


def _put(root, rel, value):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"{value}\n")


def _laptop(root, status="Not charging", power_uw=0):
    _put(root, "class/power_supply/AC/type", "Mains")
    _put(root, "class/power_supply/AC/online", 1)
    _put(root, "class/power_supply/BAT0/type", "Battery")
    _put(root, "class/power_supply/BAT0/status", status)
    _put(root, "class/power_supply/BAT0/power_now", power_uw)
    _put(root, "class/power_supply/BAT0/capacity", 80)


def _cpu(root, n, core, package_count=0, package_ms=0, core_count=0, core_ms=0):
    cpu = f"devices/system/cpu/cpu{n}"
    _put(root, f"{cpu}/topology/physical_package_id", 0)
    _put(root, f"{cpu}/topology/core_id", core)
    _put(root, f"{cpu}/thermal_throttle/package_throttle_count", package_count)
    _put(root, f"{cpu}/thermal_throttle/package_throttle_total_time_ms", package_ms)
    _put(root, f"{cpu}/thermal_throttle/core_throttle_count", core_count)
    _put(root, f"{cpu}/thermal_throttle/core_throttle_total_time_ms", core_ms)


def test_battery_power_is_read_only_while_the_laptop_runs_on_battery(tmp_path):
    _laptop(tmp_path, status="Not charging", power_uw=0)
    power = PowerSupply(tmp_path)
    assert (power.source(), power.watts()) == ("mains", None)
    _laptop(tmp_path, status="Discharging", power_uw=12_345_678)
    assert (power.source(), power.watts()) == ("battery", 12.346)


def test_a_wireless_mouse_battery_is_not_the_laptop_battery(tmp_path):
    _put(tmp_path, "class/power_supply/hidpp_battery_0/type", "Battery")
    _put(tmp_path, "class/power_supply/hidpp_battery_0/scope", "Device")
    _put(tmp_path, "class/power_supply/hidpp_battery_0/status", "Discharging")
    _put(tmp_path, "class/power_supply/hidpp_battery_0/power_now", 1_000_000)
    power = PowerSupply(tmp_path)
    assert (power.source(), power.watts()) == (None, None)


def test_throttling_counts_each_physical_core_once(tmp_path):
    _cpu(tmp_path, 0, core=0)            # cpu0 and cpu1 are the two threads of core 0
    _cpu(tmp_path, 1, core=0)
    _cpu(tmp_path, 2, core=4)
    throttle = Throttle(tmp_path)
    before = throttle.read()
    _cpu(tmp_path, 0, core=0, package_count=3, package_ms=40, core_count=2, core_ms=30)
    _cpu(tmp_path, 1, core=0, package_count=3, package_ms=40, core_count=2, core_ms=30)
    _cpu(tmp_path, 2, core=4, package_count=3, package_ms=40, core_count=1, core_ms=120)
    after = throttle.read()
    assert throttle_totals(before, after) == {"package_events": 3, "package_ms": 40, "core_events": 3,
                                              "cores_throttled": 2, "worst_core_ms": 120}
    assert throttled_ms(before, after) == 120  # the longest any one part of the CPU was held back
    assert throttled_ms(after, after) == 0


def test_a_machine_without_throttle_counters_reads_as_none(tmp_path):
    throttle = Throttle(tmp_path)
    assert throttle.read() is None
    assert throttle_totals(None, None) is None and throttled_ms(None, None) is None


def test_run_conditions_name_the_power_source_and_cpu_settings(tmp_path):
    _laptop(tmp_path, status="Discharging", power_uw=9_000_000)
    _put(tmp_path, "devices/system/cpu/cpu0/cpufreq/scaling_governor", "powersave")
    _put(tmp_path, "devices/system/cpu/cpu0/cpufreq/energy_performance_preference", "balance_performance")
    _put(tmp_path, "devices/system/cpu/intel_pstate/no_turbo", 0)
    assert read_conditions(tmp_path) == {"power_source": "battery", "battery_pct": 80, "cpu_governor": "powersave",
                                         "energy_performance_preference": "balance_performance", "turbo": True}


def test_run_conditions_a_machine_does_not_expose_read_as_none(tmp_path):
    assert read_conditions(tmp_path) == {"power_source": None, "battery_pct": None, "cpu_governor": None,
                                         "energy_performance_preference": None, "turbo": None}
