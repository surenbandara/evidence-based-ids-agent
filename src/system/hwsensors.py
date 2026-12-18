"""Linux sysfs sensors for the hardware monitor (system.hwmon): battery power, CPU thermal throttling and the run
conditions. Every reader takes the sysfs root, so tests can point it at a fake tree; what a machine does not expose
reads as None.

Battery power is the whole laptop (screen and Wi-Fi included), from the battery's fuel gauge, which averages over a
few seconds. It is only there while the laptop runs on battery: on the charger the battery reports 0 W.

Throttle counters come from the kernel (/sys/devices/system/cpu/cpuN/thermal_throttle/): how many times, and for
how many ms, the package or a core was slowed down for heat. The two threads of one core share one counter, so each
physical core is counted once.
"""
from pathlib import Path

SYS = Path("/sys")


def _read(path: Path) -> str | None:
    try:
        return path.read_text().strip()
    except OSError:
        return None


def _int(path: Path) -> int | None:
    text = _read(path)
    try:
        return int(text) if text is not None else None
    except ValueError:
        return None


class PowerSupply:
    """The laptop battery (not a mouse or headset battery, whose scope is Device)."""

    def __init__(self, root: Path = SYS) -> None:
        supplies = sorted(Path(root, "class/power_supply").glob("*"))
        self.battery = next((d for d in supplies if _read(d / "type") == "Battery" and _read(d / "scope") != "Device"),
                            None)

    def source(self) -> str | None:
        """"battery" while the battery is discharging, "mains" otherwise, None without a battery."""
        if self.battery is None:
            return None
        return "battery" if _read(self.battery / "status") == "Discharging" else "mains"

    def watts(self) -> float | None:
        if self.source() != "battery":
            return None
        microwatts = _int(self.battery / "power_now")
        return round(microwatts / 1e6, 3) if microwatts is not None else None


class Throttle:
    """The kernel's thermal throttle counters: one set per CPU package, one per physical core."""

    def __init__(self, root: Path = SYS) -> None:
        cpus = [d for d in Path(root, "devices/system/cpu").glob("cpu[0-9]*") if (d / "thermal_throttle").is_dir()]
        self.packages: dict[str, Path] = {}
        self.cores: dict[tuple[str, str], Path] = {}
        for d in sorted(cpus, key=lambda d: int(d.name[3:])):
            package = _read(d / "topology/physical_package_id") or "0"
            core = _read(d / "topology/core_id") or d.name
            self.packages.setdefault(package, d / "thermal_throttle")
            self.cores.setdefault((package, core), d / "thermal_throttle")

    def read(self) -> dict | None:
        """{"package": {id: (count, ms)}, "core": {id: (count, ms)}}, totals since boot; None without counters."""
        def counters(dirs: dict, kind: str) -> dict:
            pairs = {k: (_int(d / f"{kind}_throttle_count"), _int(d / f"{kind}_throttle_total_time_ms"))
                     for k, d in dirs.items()}
            return {k: p for k, p in pairs.items() if None not in p}

        snapshot = {"package": counters(self.packages, "package"), "core": counters(self.cores, "core")}
        return snapshot if snapshot["package"] or snapshot["core"] else None


def _deltas(a: dict, b: dict, kind: str) -> list[tuple[int, int]]:
    return [(b[kind][k][0] - a[kind][k][0], b[kind][k][1] - a[kind][k][1]) for k in a[kind] if k in b[kind]]


def throttled_ms(a: dict | None, b: dict | None) -> int | None:
    """The longest any package or core was throttled between two snapshots, in ms."""
    if a is None or b is None:
        return None
    return max((ms for kind in ("package", "core") for _, ms in _deltas(a, b, kind)), default=0)


def throttle_totals(a: dict | None, b: dict | None) -> dict | None:
    """Throttling between two snapshots: events and ms for the package, events per core and the worst core's ms."""
    if a is None or b is None:
        return None
    package, core = _deltas(a, b, "package"), _deltas(a, b, "core")
    return {"package_events": sum(c for c, _ in package), "package_ms": sum(ms for _, ms in package),
            "core_events": sum(c for c, _ in core), "cores_throttled": sum(1 for c, ms in core if c or ms),
            "worst_core_ms": max((ms for _, ms in core), default=0)}


def read_conditions(root: Path = SYS) -> dict:
    """What decides how fast and how hungry a run is: power source, battery level and CPU settings (of cpu0)."""
    power = PowerSupply(root)
    cpu = Path(root, "devices/system/cpu")
    no_turbo, boost = _read(cpu / "intel_pstate/no_turbo"), _read(cpu / "cpufreq/boost")
    turbo = no_turbo == "0" if no_turbo is not None else boost == "1" if boost is not None else None
    return {"power_source": power.source(),
            "battery_pct": _int(power.battery / "capacity") if power.battery else None,
            "cpu_governor": _read(cpu / "cpu0/cpufreq/scaling_governor"),
            "energy_performance_preference": _read(cpu / "cpu0/cpufreq/energy_performance_preference"),
            "turbo": turbo}
