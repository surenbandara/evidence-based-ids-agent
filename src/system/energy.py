"""Energy and CO2 for the hardware monitor (system.hwmon), through CodeCarbon, offline: nothing goes over the network.

The machine's settings are in configs/codecarbon.json (country of the electricity grid, the CPU and RAM power used for
estimates, PUE). CPU energy is measured by Intel's RAPL energy counter when this process may read it (run with sudo);
otherwise CodeCarbon estimates it from the machine's CPU load on a curve, cpu_power_w x (0.1 + 0.9 x load^3), and
every summary says which. RAM energy is always an estimate
(ram_power_w for as long as the run lasts). CO2 is energy x the grid's carbon intensity.

CodeCarbon only reports totals when it stops; EnergyMeter.read() asks it to measure now and returns the running totals,
so the monitor can take a reading every sample. That uses two of CodeCarbon's internal methods: requirements.txt pins
its version.
"""
import json
import time
from dataclasses import dataclass, fields
from pathlib import Path

from system.config import ROOT

CONFIG_PATH = ROOT / "configs" / "codecarbon.json"
RAPL_COUNTER = Path("/sys/class/powercap/intel-rapl:0/energy_uj")
_J_PER_KWH = 3.6e6


@dataclass(frozen=True)
class EnergyConfig:
    country_iso_code: str   # the electricity grid, for CO2
    cpu_power_w: float      # when RAPL cannot be read: CPU power = this x (0.1 + 0.9 x CPU load^3)
    ram_power_w: float      # RAM energy is always this many watts while the run lasts
    pue: float              # power usage effectiveness: 1.0 for a laptop


def load_energy_config(path: Path = CONFIG_PATH) -> EnergyConfig:
    """configs/codecarbon.json: every setting is required; "notes" is for people and is ignored."""
    data = json.loads(Path(path).read_text())
    data.pop("notes", None)
    expected = {f.name for f in fields(EnergyConfig)}
    missing, extra = expected - set(data), set(data) - expected
    if missing or extra:
        raise ValueError(f"{path}: missing settings {sorted(missing)}, unknown settings {sorted(extra)}")
    return EnergyConfig(country_iso_code=str(data["country_iso_code"]), cpu_power_w=float(data["cpu_power_w"]),
                        ram_power_w=float(data["ram_power_w"]), pue=float(data["pue"]))


def rapl_access(counter: Path = RAPL_COUNTER) -> tuple[bool, str]:
    """Whether this process may read the RAPL energy counter: (True, "readable") or (False, why not)."""
    try:
        int(Path(counter).read_text())
        return True, "readable"
    except PermissionError:
        return False, "permission denied; run with sudo to measure"
    except FileNotFoundError:
        return False, "no RAPL counter on this machine"
    except (OSError, ValueError) as exc:
        return False, f"unreadable: {exc}"


class EnergyMeter:
    """A running CodeCarbon tracker. Starting one takes about 2 s (CodeCarbon looks the CPU up), so the monitor starts
    it before the question is asked; read() then takes a few ms."""

    def __init__(self, cfg: EnergyConfig, counter: Path = RAPL_COUNTER) -> None:
        from codecarbon import OfflineEmissionsTracker

        readable, why = rapl_access(counter)
        options = {"country_iso_code": cfg.country_iso_code, "force_ram_power": cfg.ram_power_w, "pue": cfg.pue,
                   "tracking_mode": "machine", "measure_power_secs": 3600,  # read() measures, not CodeCarbon's timer
                   "output_methods": [], "log_level": "critical", "allow_multiple_runs": True, "gpu_ids": []}
        if not readable:
            options["force_cpu_power"] = cfg.cpu_power_w  # also stops CodeCarbon trying RAPL itself
        self.tracker = OfflineEmissionsTracker(**options)
        self.tracker.start()
        mode = next((h._mode for h in self.tracker._hardware if type(h).__name__ == "CPU"), None)
        if mode == "intel_rapl":
            cpu = "measured by RAPL"
        elif readable:
            cpu = f"estimated by CodeCarbon ({mode}): RAPL was readable but not used"
        else:
            cpu = f"estimated: {cfg.cpu_power_w:g} W x (0.1 + 0.9 x CPU load^3), CodeCarbon's curve (RAPL: {why})"
        self.info = {"cpu": cpu, "ram": f"estimated: {cfg.ram_power_w:g} W", "codecarbon_cpu_mode": mode,
                     "country_iso_code": cfg.country_iso_code, "pue": cfg.pue}

    def read(self) -> tuple[float, float, float, float]:
        """Measure now: (unix time, CPU joules, RAM joules, CO2 grams), each a total since the tracker started.
        The time is when CodeCarbon's measurement ended (its clock), not when the totals were ready."""
        self.tracker._measure_power_and_energy_if_stale(0.0)
        measured_at = self.tracker._last_measured_time + (time.time() - time.perf_counter())
        d = self.tracker._prepare_emissions_data(adopt_api_run=False)
        return measured_at, d.cpu_energy * _J_PER_KWH, d.ram_energy * _J_PER_KWH, d.emissions * 1000

    def stop(self) -> None:
        self.tracker.stop()


def split_by_step(intervals: list[tuple[float, float, float]], steps: list[dict]) -> dict[str, float]:
    """Joules per step from (start s, end s, joules) intervals: an interval's energy is shared among the steps by how
    much of it each covers; the rest of it is "other" (the time between steps)."""
    by_step: dict[str, float] = {}
    for t0, t1, joules in intervals:
        if t1 <= t0:
            continue
        rest = t1 - t0
        for s in steps:
            overlap = max(0.0, min(t1, s["end"]) - max(t0, s["start"]))
            if overlap > 0:
                by_step[s["name"]] = by_step.get(s["name"], 0.0) + joules * overlap / (t1 - t0)
                rest -= overlap
        if rest > 1e-9:
            by_step["other"] = by_step.get("other", 0.0) + joules * rest / (t1 - t0)
    return by_step


class EnergyRun:
    """One run's energy: made when the question starts (the baseline), sample() gives the CPU and RAM watts since the
    last sample, summary() the run's totals and their split among the steps."""

    def __init__(self, meter: EnergyMeter, t0: float) -> None:
        self.meter, self.t0 = meter, t0
        self.first = self.last = meter.read()
        self.intervals: list[tuple[float, float, float, float]] = []  # (start s, end s, CPU J, RAM J)

    def finish(self) -> None:
        """A last reading as the question ends, so the energy since the last sample is counted too."""
        self.sample()

    def sample(self) -> dict:
        now = self.meter.read()
        (t_a, cpu_a, ram_a, _), (t_b, cpu_b, ram_b, _) = self.last, now
        self.last = now
        seconds = max(t_b - t_a, 1e-6)
        self.intervals.append((t_a - self.t0, t_b - self.t0, cpu_b - cpu_a, ram_b - ram_a))
        return {"cpu_power_w": round((cpu_b - cpu_a) / seconds, 2), "ram_power_w": round((ram_b - ram_a) / seconds, 2)}

    def summary(self, steps: list[dict]) -> dict:
        (t_a, cpu_a, ram_a, co2_a), (t_b, cpu_b, ram_b, co2_b) = self.first, self.last
        cpu, ram, co2 = cpu_b - cpu_a, ram_b - ram_a, co2_b - co2_a
        total = cpu + ram
        by_step = split_by_step([(a, b, c + r) for a, b, c, r in self.intervals], steps)
        return {**self.meter.info, "measured_s": round(t_b - t_a, 3), "cpu_j": round(cpu, 2), "ram_j": round(ram, 2),
                "total_j": round(total, 2), "total_wh": round(total / 3600, 5), "co2_g": round(co2, 5),
                "by_step": {name: {"j": round(j, 2), "share": round(j / total, 4) if total else None,
                                   "co2_g": round(co2 * j / total, 5) if total else None}
                            for name, j in sorted(by_step.items(), key=lambda kv: -kv[1])}}
