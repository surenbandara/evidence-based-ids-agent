"""Hardware monitoring (./run.sh chat --hw-mon, or HW_MON=1): every question is one run.

While a question runs, a separate helper process samples the chat process (and any child processes it starts) every
0.5 s: CPU %, CPU % per core, CPU temperature, CPU frequency, RAM and disk read/write, plus (system.hwsensors) battery
power and thermal throttling (ms the CPU was slowed down for heat). When the answer is in, the chat sends the helper
the run's steps (LLM generating, query_flows, run_detector) and goes on without waiting; the helper then writes
runs/hardware-monitoring/<session-id>/run-NNN/: samples.csv, summary.json and one graph per metric, each shaded by the
step that was running.

summary.json also holds the run conditions at its start and end (power source, battery level, CPU governor, energy
preference, turbo), the throttling during the run, and, on battery only, the energy used: in total and per step.
Runs are comparable only when their conditions match.

With an energy config (configs/codecarbon.json, see system.energy), CodeCarbon also gives CPU and RAM power every sample
and the run's energy and CO2, in total and per step (power.png, energy_by_step.png). CPU energy is measured by RAPL
when the counter can be read (sudo), and estimated from CPU load otherwise; the summary says which.

The helper is `python -m system.hwmon <warm-up JSON>`. It is started before its question (the previous question's
helper is started as soon as that question ends), gets ready (CodeCarbon takes about 2 s to start), prints "ready" and
waits: the first line on its stdin is its run (JSON), and measuring starts at once. It samples until its stdin closes
and reads the steps from what came after that line. If the chat process dies, stdin closes too, and the run is written
without steps.
"""
import csv
import json
import os
import select
import subprocess
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

from system.energy import CONFIG_PATH as ENERGY_CONFIG
from system.energy import RAPL_COUNTER, EnergyMeter, EnergyRun, load_energy_config
from system.hwsensors import SYS, PowerSupply, Throttle, read_conditions, throttle_totals, throttled_ms

INTERVAL = 0.5          # seconds between samples
_SRC = Path(__file__).resolve().parents[1]
_HELPER = "system.hwmon"
_TEMP_SENSORS = ("coretemp", "k10temp", "zenpower", "cpu_thermal", "acpitz")  # CPU sensors, best first
_FIELDS = ("t_s", "proc_cpu_pct", "machine_cpu_pct", "background_cpu_pct", "cpu_temp_c", "throttle_ms",
           "cpu_freq_mhz", "proc_rss_gib", "machine_ram_used_gib", "proc_read_mbps", "proc_write_mbps", "battery_w",
           "cpu_power_w", "ram_power_w")  # the last two from CodeCarbon (system.energy)
_GIB, _MB = 2 ** 30, 1e6


def steps_from_events(events, t0: float) -> list[dict]:
    """The run's trace events as time spans in seconds from t0: model calls are "LLM", tools keep their names."""
    steps = []
    for e in events:
        if e.duration_ms <= 0:
            continue
        start = datetime.fromisoformat(e.started_at).timestamp() - t0
        steps.append({"name": "LLM" if e.kind == "model" else e.name, "start": round(start, 3),
                      "end": round(start + e.duration_ms / 1000, 3)})
    return steps


def battery_energy(points: list[tuple[float, float | None]], steps: list[dict]) -> dict | None:
    """Joules from battery watts sampled at times t (s): each interval between two readings counts at their mean
    power, split among the steps by how much of it each step covers ("other": the time between steps). Intervals with
    a missing reading (on the charger) are left out; measured_s says how much of the run was covered. None if none."""
    total, measured, by_step = 0.0, 0.0, {}
    for (t0, w0), (t1, w1) in zip(points, points[1:]):
        if w0 is None or w1 is None or t1 <= t0:
            continue
        watts, rest = (w0 + w1) / 2, t1 - t0
        total, measured = total + watts * rest, measured + rest
        for s in steps:
            overlap = max(0.0, min(t1, s["end"]) - max(t0, s["start"]))
            if overlap > 0:
                by_step[s["name"]] = by_step.get(s["name"], 0.0) + watts * overlap
                rest -= overlap
        if rest > 1e-9:
            by_step["other"] = by_step.get("other", 0.0) + watts * rest
    if not measured:
        return None
    return {"total_j": round(total, 1), "measured_s": round(measured, 3),
            "by_step": {k: round(v, 1) for k, v in by_step.items()}}


class HardwareMonitor:
    """One helper process per run, started before its question; stop() hands it the run's events and returns at once;
    wait() waits for that run's graphs."""

    def __init__(self, out_dir: Path, interval: float = INTERVAL, pid: int | None = None, sys_root: Path = SYS,
                 energy_config: Path | None = None, rapl_counter: Path = RAPL_COUNTER) -> None:
        self.out_dir, self.interval, self.pid = Path(out_dir), interval, pid or os.getpid()
        self.sys_root = Path(sys_root)  # where battery, throttle and condition files are read; tests use a fake tree
        self.energy_config = energy_config  # configs/codecarbon.json, or None: no CodeCarbon
        self.rapl_counter = Path(rapl_counter)
        self._run: tuple[subprocess.Popen, float, Path] | None = None
        self._stopped: tuple[subprocess.Popen, Path] | None = None
        self._helpers: list[subprocess.Popen] = []
        self._standby: subprocess.Popen | None = self._spawn()  # the next question's helper, getting ready

    def _spawn(self) -> subprocess.Popen:
        warm_up = {"energy_config": str(self.energy_config) if self.energy_config else None,
                   "rapl_counter": str(self.rapl_counter), "pid": self.pid, "sys_root": str(self.sys_root)}
        env = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, [str(_SRC), os.environ.get("PYTHONPATH")]))}
        return subprocess.Popen([sys.executable, "-m", _HELPER, json.dumps(warm_up)], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env,
                                start_new_session=True)  # Ctrl+C in the chat does not cut a graph short

    def start(self, session_id: str, run: int, question: str, run_dir: Path | None = None) -> Path:
        """Start monitoring one run (one investigation); its files go to run_dir, by default
        <out_dir>/<session>/run-NNN."""
        if self._run:
            self.stop([])
        self._helpers = [p for p in self._helpers if p.poll() is None]
        run_dir = Path(run_dir) if run_dir is not None else self.out_dir / session_id / f"run-{run:03d}"
        run_dir.mkdir(parents=True, exist_ok=True)
        proc, self._standby = self._standby or self._spawn(), None
        _wait_until_ready(proc)  # before t0: the question has not started yet
        t0 = time.time()
        meta = {"session_id": session_id, "run": run, "question": question, "pid": self.pid, "t0": t0,
                "interval": self.interval, "sys_root": str(self.sys_root), "run_dir": str(run_dir)}
        try:
            proc.stdin.write((json.dumps(meta) + "\n").encode())
            proc.stdin.flush()
        except BrokenPipeError:
            pass  # the helper died getting ready; wait() reports no graphs
        self._run = (proc, t0, run_dir)
        self._helpers.append(proc)
        return run_dir

    def stop(self, events) -> None:
        if not self._run:
            return
        proc, t0, run_dir = self._run
        self._run, self._stopped = None, (proc, run_dir)
        try:
            proc.stdin.write(json.dumps(steps_from_events(events, t0)).encode())
            proc.stdin.close()
        except BrokenPipeError:
            pass  # the helper is gone; its hwmon.log says why
        if self._standby is None:
            self._standby = self._spawn()  # gets ready while this run's graphs are drawn and the next question typed

    def wait(self, timeout: float = 60.0) -> tuple[Path, dict] | None:
        """Wait for the last stopped run's graphs: its folder and summary, or None if there is none or it failed."""
        if not self._stopped:
            return None
        (proc, run_dir), self._stopped = self._stopped, None
        try:
            proc.wait(timeout)
        except subprocess.TimeoutExpired:
            return None
        summary = run_dir / "summary.json"
        return (run_dir, json.loads(summary.read_text())) if summary.exists() else None

    def close(self, timeout: float = 120.0) -> None:
        """Wait for the graphs still being drawn; the helper waiting for a next question is not needed."""
        self.stop([])
        if self._standby is not None:
            self._standby.kill()
            self._standby.wait()
            self._standby = None
        deadline = time.time() + timeout
        for proc in self._helpers:
            try:
                proc.wait(max(0.0, deadline - time.time()))
            except subprocess.TimeoutExpired:
                pass
        self._helpers = [p for p in self._helpers if p.poll() is None]


def monitor_from_env(trace_dir: Path) -> HardwareMonitor | None:
    """A monitor writing next to the trace folder (runs/hardware-monitoring) when HW_MON is set and not 0."""
    if os.environ.get("HW_MON", "") in ("", "0"):
        return None
    return HardwareMonitor(Path(trace_dir).parent / "hardware-monitoring",
                           energy_config=ENERGY_CONFIG if ENERGY_CONFIG.exists() else None)


def _wait_until_ready(proc: subprocess.Popen, timeout: float = 60.0) -> bool:
    """Wait for a helper's "ready" line; False if it died or timed out (the run then goes on without it)."""
    readable, _, _ = select.select([proc.stdout], [], [], timeout)
    line = proc.stdout.readline() if readable else b""
    proc.stdout.close()
    return line == b"ready\n"


# ---------------------------------------------------------------- helper process: sampling

def _cpu_temp_sensor(psutil) -> tuple[str, str, float | None] | None:
    temps = psutil.sensors_temperatures() if hasattr(psutil, "sensors_temperatures") else {}
    for name in _TEMP_SENSORS:
        entries = temps.get(name)
        if entries:
            e = next((x for x in entries if x.label.lower().startswith(("package", "tctl", "tdie"))), entries[0])
            return name, e.label, e.high or e.critical
    return None


def _temp_file(name: str, label: str) -> Path | None:
    """The sysfs file of one sensor: reading it takes microseconds, psutil.sensors_temperatures() ~0.1 s."""
    for hw in sorted(Path("/sys/class/hwmon").glob("hwmon*")):
        try:
            if (hw / "name").read_text().strip() != name:
                continue
            for inp in sorted([*hw.glob("temp*_input"), *hw.glob("device/temp*_input")]):
                lab = inp.with_name(inp.name.replace("_input", "_label"))
                if (lab.read_text().strip() if lab.exists() else "") == label:
                    return inp
        except OSError:
            continue
    return None


class _Sampler:
    def __init__(self, pid: int, t0: float, sys_root: Path = SYS) -> None:
        import psutil
        self.psutil, self.t0 = psutil, t0
        self.root = psutil.Process(pid)
        self.cores = psutil.cpu_count() or 1
        self.ram_total_gib = psutil.virtual_memory().total / _GIB
        self.sensor = _cpu_temp_sensor(psutil)
        self.temp_file = _temp_file(*self.sensor[:2]) if self.sensor else None
        self.procs: dict[int, object] = {}
        self.last_io: dict[int, tuple[int, int]] = {}
        self.pids_seen: set[int] = set()
        self.power, self.throttle = PowerSupply(sys_root), Throttle(sys_root)
        self.first_throttle = self.last_throttle = self.throttle.read()
        psutil.cpu_percent(None, percpu=True)
        self._tree()
        self.last_t = time.time()

    def restart(self, t0: float) -> None:
        """Start counting again from now, for a run starting at t0: a sampler made while the helper got ready
        (making one takes ~0.2 s) is reused once its question starts."""
        self.t0 = t0
        self.psutil.cpu_percent(None, percpu=True)
        for pid, p in list(self.procs.items()):
            try:
                p.cpu_percent(None)
                io = p.io_counters()
                self.last_io[pid] = (io.read_bytes, io.write_bytes)
            except self.psutil.Error:
                del self.procs[pid]
        self.first_throttle = self.last_throttle = self.throttle.read()
        self.last_t = time.time()

    def _tree(self) -> list:
        """The chat process and its children, without monitor helpers; new ones get a CPU baseline."""
        ps = self.psutil
        found = [self.root]
        try:
            found += self.root.children(recursive=True)
        except ps.Error:
            pass
        tree = []
        for p in found:
            proc = self.procs.get(p.pid)
            if proc is None:
                try:
                    if p is not self.root and _HELPER in " ".join(p.cmdline()):
                        continue
                    p.cpu_percent(None)
                    io = p.io_counters()
                except ps.Error:
                    continue
                self.procs[p.pid], self.last_io[p.pid], proc = p, (io.read_bytes, io.write_bytes), p
            tree.append(proc)
        return tree

    def _temp(self) -> float | None:
        if not self.sensor:
            return None
        if self.temp_file:
            try:
                return int(self.temp_file.read_text()) / 1000
            except (OSError, ValueError):
                return None
        for e in self.psutil.sensors_temperatures().get(self.sensor[0], []):  # slow: reads every sensor
            if e.label == self.sensor[1]:
                return e.current
        return None

    def sample(self) -> dict:
        ps = self.psutil
        per_core = ps.cpu_percent(None, percpu=True)
        now = time.time()
        dt, self.last_t = max(now - self.last_t, 1e-6), now
        cpu = rss = read = write = 0.0
        for p in self._tree():
            try:
                with p.oneshot():
                    c, m, io = p.cpu_percent(None), p.memory_info().rss, p.io_counters()
            except ps.Error:
                continue
            r0, w0 = self.last_io[p.pid]
            self.last_io[p.pid] = (io.read_bytes, io.write_bytes)
            cpu, rss = cpu + c, rss + m
            read, write = read + io.read_bytes - r0, write + io.write_bytes - w0
            self.pids_seen.add(p.pid)
        freq = ps.cpu_freq()
        throttle = self.throttle.read()
        held_back, self.last_throttle = throttled_ms(self.last_throttle, throttle), throttle
        machine = sum(per_core)
        row = {"t_s": round(now - self.t0, 3), "proc_cpu_pct": round(cpu, 1), "machine_cpu_pct": round(machine, 1),
               "background_cpu_pct": round(max(0.0, machine - cpu), 1),  # other programs on the machine
               "cpu_temp_c": self._temp(), "throttle_ms": held_back,
               "cpu_freq_mhz": round(freq.current) if freq else None, "proc_rss_gib": round(rss / _GIB, 3),
               "machine_ram_used_gib": round(ps.virtual_memory().used / _GIB, 3),
               "proc_read_mbps": round(read / _MB / dt, 3), "proc_write_mbps": round(write / _MB / dt, 3),
               "battery_w": self.power.watts()}
        row.update({f"core_{i}": v for i, v in enumerate(per_core)})
        return row


def _stats(rows: list[dict], key: str) -> dict | None:
    values = [r[key] for r in rows if r[key] is not None]
    return {"mean": round(sum(values) / len(values), 2), "max": max(values)} if values else None


def _helper(run_dir: Path, meta: dict, meter: EnergyMeter | None = None, energy_error: str | None = None,
            sampler: "_Sampler | None" = None) -> None:
    energy_run = EnergyRun(meter, meta["t0"]) if meter else None  # the energy baseline, as the question starts
    if sampler:
        sampler.restart(meta["t0"])
    no_energy = {"cpu_power_w": None, "ram_power_w": None}
    received: list[bytes] = []
    stopped = threading.Event()

    def wait_for_steps() -> None:
        received.append(sys.stdin.buffer.read())  # returns when the chat closes stdin, or dies
        stopped.set()

    threading.Thread(target=wait_for_steps, daemon=True).start()
    sys_root = Path(meta.get("sys_root", SYS))
    conditions = {"start": read_conditions(sys_root)}
    sampler = sampler or _Sampler(meta["pid"], meta["t0"], sys_root)
    rows: list[dict] = []
    with (run_dir / "samples.csv").open("w", newline="") as fh:
        writer = csv.DictWriter(fh, [*_FIELDS, *(f"core_{i}" for i in range(sampler.cores))])
        writer.writeheader()
        tick = sampler.last_t + meta["interval"]
        while True:
            done = stopped.wait(max(0.0, tick - time.time()))
            tick = max(tick + meta["interval"], time.time())  # samples stay on the clock, however long one takes
            if done and time.time() - sampler.last_t < meta["interval"] / 5:
                break  # too little time since the last sample to measure CPU %
            rows.append({**sampler.sample(), **(energy_run.sample() if energy_run else no_energy)})
            writer.writerow(rows[-1])
            fh.flush()
            if done:
                break
    end_s = round(time.time() - meta["t0"], 3)
    if energy_run:
        energy_run.finish()
    conditions["end"] = read_conditions(sys_root)
    try:
        steps = json.loads(received[0] or b"[]")
    except (IndexError, json.JSONDecodeError):
        steps = []
    energy = energy_run.summary(steps) if energy_run else ({"error": energy_error} if energy_error else None)
    if meter:
        meter.stop()
    sensor = sampler.sensor
    info = {**meta, "pids": sorted(sampler.pids_seen) or [meta["pid"]], "cores": sampler.cores,
            "ram_total_gib": round(sampler.ram_total_gib, 2),
            "cpu_temp_sensor": f"{sensor[0]}/{sensor[1]}" if sensor else None,
            "cpu_temp_high_c": sensor[2] if sensor else None, "duration_s": end_s, "steps": steps,
            "energy": energy}
    info["throttling"] = throttle_totals(sampler.first_throttle, sampler.last_throttle)
    info["battery_energy"] = battery_energy([(r["t_s"], r["battery_w"]) for r in rows], steps)
    images, note = [], "the run was too short to sample; no graphs" if len(rows) < 2 else None
    if not note:
        try:
            images = _plot(run_dir, rows, info)
        except Exception:  # noqa: BLE001 - the samples and summary are still worth keeping
            traceback.print_exc()
            note = "drawing the graphs failed; see hwmon.log"
    summary = {"session_id": meta["session_id"], "run": meta["run"], "question": meta["question"],
               "pids": info["pids"],
               "started_at": datetime.fromtimestamp(meta["t0"], timezone.utc).isoformat(timespec="milliseconds"),
               "duration_s": end_s, "interval_s": meta["interval"], "samples": len(rows), "cpu_cores": sampler.cores,
               "cpu_temp_sensor": info["cpu_temp_sensor"], "cpu_temp_high_c": info["cpu_temp_high_c"],
               "steps": steps, "images": images, "conditions": conditions,
               "throttling": info["throttling"],
               "battery_energy": info["battery_energy"], "energy": energy,
               **{k: _stats(rows, k) for k in _FIELDS[1:]}}
    if note:
        summary["note"] = note
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")


# ---------------------------------------------------------------- helper process: graphs

_BAND = {"LLM": "#f0f0f0", "query_flows": "#fbe7a8", "inspect_traffic": "#fde0c5", "run_detector": "#ddd5fa",
         "explain_prediction": "#c9ecd9", "retrieve_knowledge": "#cfe3f7", "tool_guide": "#f3d3e6",
         "prepare": "#e3e3e3", "validate": "#d6efe9", "report": "#e9e2d0"}
_TEXT, _TEXT2, _GRID, _AXIS = "#191919", "#666666", "#e6e6e6", "#bbbbbb"
_BLUE, _ORANGE, _RED = "#257de0", "#f47230", "#ec4647"


def _plot(run_dir: Path, rows: list[dict], info: dict) -> list[str]:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.colors import LinearSegmentedColormap
    from matplotlib.transforms import Bbox

    t = [r["t_s"] for r in rows]
    x_end = max(info["duration_s"], t[-1])
    question = info["question"] if len(info["question"]) <= 70 else info["question"][:69] + "…"
    pids = ", ".join(map(str, info["pids"]))
    subtitle = (f'session {info["session_id"]} · run {info["run"]:03d} · "{question}" · '
                f'sampled every {info["interval"]:g} s · PID {pids}')
    images: list[str] = []

    def frame(title: str, ylabel: str, ylim: tuple[float, float]):
        fig, ax = plt.subplots(figsize=(10, 4.2), dpi=110)
        fig.subplots_adjust(top=0.78, bottom=0.14, left=0.08, right=0.84)
        fig.text(0.08, 0.95, title, fontsize=13, color=_TEXT, weight="bold")
        fig.text(0.08, 0.895, subtitle, fontsize=8.5, color=_TEXT2)
        ax.set_xlabel("seconds since the question was asked", color=_TEXT2, fontsize=9)
        ax.set_ylabel(ylabel, color=_TEXT2, fontsize=9)
        ax.set_xlim(0, x_end)
        ax.set_ylim(*ylim)
        ax.grid(axis="y", color=_GRID, lw=0.8)
        ax.set_axisbelow(True)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        for side in ("left", "bottom"):
            ax.spines[side].set_color(_AXIS)
        ax.tick_params(colors=_TEXT2, labelsize=8.5)
        renderer = fig.canvas.get_renderer()  # labels are measured once the axis range is set
        rows_taken: tuple[list, list] = ([], [])  # label boxes on the lower and the upper label row
        for s in sorted(info["steps"], key=lambda s: s["name"] == "LLM"):  # tool names get first pick
            ax.axvspan(s["start"], s["end"], color=_BAND.get(s["name"], "#e6e6e6"), lw=0, zorder=0)
            label = ax.text((s["start"] + s["end"]) / 2, 1.015, s["name"], transform=ax.get_xaxis_transform(),
                            ha="center", va="bottom", fontsize=8, color=_TEXT2)
            for taken, y in zip(rows_taken, (1.015, 1.075)):
                label.set_y(y)
                box = label.get_window_extent(renderer)
                box = Bbox.from_extents(box.x0 - 8, box.y0, box.x1 + 8, box.y1)  # at least 16 px between names
                if not any(box.overlaps(b) for b in taken):
                    taken.append(box)
                    break
            else:
                if s["name"] == "LLM":
                    label.remove()  # no room; the grey band still says LLM
        return fig, ax

    def end_labels(ax, labels: list[tuple[float, str]]) -> None:
        """Name each line at its right end, pushed apart so the names never overlap."""
        lo, hi = ax.get_ylim()
        placed: list[float] = []
        for y, text in sorted(labels):
            frac = (y - lo) / (hi - lo) if hi > lo else 0.0
            if placed and frac - placed[-1] < 0.08:
                frac = placed[-1] + 0.08
            placed.append(frac)
            ax.annotate(text, (1.0, frac), xycoords="axes fraction", xytext=(6, 0), textcoords="offset points",
                        va="center", fontsize=8.5, color=_TEXT, annotation_clip=False)

    def save(fig, name: str) -> None:
        fig.savefig(run_dir / name)
        plt.close(fig)
        images.append(name)

    def col(key: str) -> list:
        return [r[key] for r in rows]

    proc, machine = col("proc_cpu_pct"), col("machine_cpu_pct")
    fig, ax = frame("CPU usage", f"CPU %  (100 % = one full core, {info['cores']} cores)",
                    (0, 100 * info["cores"]))
    ax.plot(t, machine, color=_ORANGE, lw=2)
    ax.plot(t, proc, color=_BLUE, lw=2)
    end_labels(ax, [(proc[-1], "chat process"), (machine[-1], "whole machine")])
    save(fig, "cpu_percent.png")

    fig, ax = frame("CPU % per core", "core", (-0.5, info["cores"] - 0.5))
    ax.grid(False)
    edges = [max(0.0, t[0] - info["interval"]), *t]
    grid = [[r[f"core_{i}"] for r in rows] for i in range(info["cores"])]
    cmap = LinearSegmentedColormap.from_list("busy", ["#f4f8fd", "#84b9f3", "#257de0", "#0e3d7e"])
    mesh = ax.pcolormesh(edges, [i - 0.5 for i in range(info["cores"] + 1)], grid, cmap=cmap, vmin=0, vmax=100,
                         zorder=1)
    ax.set_yticks(range(info["cores"]))
    bar = fig.colorbar(mesh, ax=ax, pad=0.02, fraction=0.03)
    bar.set_label("% busy", color=_TEXT2, fontsize=9)
    bar.ax.tick_params(labelsize=8, colors=_TEXT2)
    bar.outline.set_visible(False)
    save(fig, "cpu_per_core.png")

    temps = [v for v in col("cpu_temp_c") if v is not None]
    if temps:
        high = info["cpu_temp_high_c"]
        top = max(max(temps) + 5, (high or 0) + 4)
        fig, ax = frame("CPU temperature", "°C", (min(min(temps) - 5, 30), top))
        ax.plot([x for x, v in zip(t, col("cpu_temp_c")) if v is not None], temps, color=_BLUE, lw=2)
        held = [(x, v) for x, v, ms in zip(t, col("cpu_temp_c"), col("throttle_ms")) if ms and v is not None]
        if held:  # samples during which the kernel throttled the CPU for heat
            ax.scatter(*zip(*held), color=_RED, s=18, zorder=3)
        labels = [(temps[-1], info["cpu_temp_sensor"].split("/")[-1] or "CPU")]
        if high:
            ax.axhline(high, color=_RED, lw=1, ls="--")
            labels.append((high, f"throttle limit {high:g} °C"))
        if held:
            labels.append((held[-1][1], f"● throttled ({len(held)} samples)"))
        end_labels(ax, labels)
        save(fig, "cpu_temp.png")

    if info["throttling"] is not None:
        totals, width = info["throttling"], info["interval"]
        held = [v or 0 for v in col("throttle_ms")]
        top = max(width * 1000, max(held)) * 1.1
        fig, ax = frame("CPU throttling (slowed down for heat)", f"ms throttled in each {width:g} s sample", (0, top))
        ax.bar([x - width / 2 for x in t], held, width=width * 0.9, color=_RED, zorder=2)  # a sample covers (t-w, t]
        worst = max(totals["package_ms"], totals["worst_core_ms"])
        end_labels(ax, [(top * 0.9, f"{worst / 1000:.1f} s in total" if worst else "no throttling")])
        save(fig, "throttling.png")

    freqs = [v for v in col("cpu_freq_mhz") if v is not None]
    if freqs:
        fig, ax = frame("CPU frequency", "MHz (average of all cores)", (0, max(freqs) * 1.15))
        ax.plot([x for x, v in zip(t, col("cpu_freq_mhz")) if v is not None], freqs, color=_BLUE, lw=2)
        save(fig, "cpu_freq.png")

    rss, used = col("proc_rss_gib"), col("machine_ram_used_gib")
    fig, ax = frame("Memory", "GiB", (0, info["ram_total_gib"]))
    ax.plot(t, used, color=_ORANGE, lw=2)
    ax.plot(t, rss, color=_BLUE, lw=2)
    end_labels(ax, [(rss[-1], "chat process"), (used[-1], "whole machine")])
    save(fig, "ram.png")

    watts = [v for v in col("battery_w") if v is not None]
    if watts:
        energy = info["battery_energy"]
        fig, ax = frame("Battery power (whole laptop)", "W", (0, max(watts) * 1.15))
        ax.plot([x for x, v in zip(t, col("battery_w")) if v is not None], watts, color=_BLUE, lw=2)
        end_labels(ax, [(watts[-1], f"{energy['total_j']:g} J in total" if energy else "battery")])
        save(fig, "battery_power.png")

    energy = info.get("energy") or {}
    power = [(x, c, r) for x, c, r in zip(t, col("cpu_power_w"), col("ram_power_w")) if c is not None]
    if "total_j" in energy and len(power) >= 2:
        xs, cpu_w, ram_w = zip(*power)
        fig, ax = frame("Power (CodeCarbon)", "W", (0, max(c + r for _, c, r in power) * 1.15))
        ax.plot(xs, ram_w, color=_ORANGE, lw=2)
        ax.plot(xs, cpu_w, color=_BLUE, lw=2)
        measured = energy["cpu"].startswith("measured")
        end_labels(ax, [(cpu_w[-1], "CPU, measured (RAPL)" if measured else "CPU, estimated from load"),
                        (ram_w[-1], "RAM, estimated")])
        save(fig, "power.png")

        names = list(energy["by_step"])[::-1]  # largest at the top
        fig, ax = plt.subplots(figsize=(10, 4.2), dpi=110)
        fig.subplots_adjust(top=0.74, bottom=0.14, left=0.14, right=0.72)
        fig.text(0.08, 0.95, f"Energy by step: {energy['total_j']:g} J, {energy['co2_g'] * 1000:.1f} mg CO\u2082",
                 fontsize=13, color=_TEXT, weight="bold")
        fig.text(0.08, 0.895, subtitle, fontsize=8.5, color=_TEXT2)
        fig.text(0.08, 0.845, f"CodeCarbon. CPU {energy['cpu']}. RAM {energy['ram']}. Grid {energy['country_iso_code']}.",
                 fontsize=8.5, color=_TEXT2)
        joules = [energy["by_step"][n]["j"] for n in names]
        ax.barh(names, joules, color=_BLUE, height=0.55, zorder=2)
        for y, n in enumerate(names):
            step = energy["by_step"][n]
            ax.annotate(f"{step['j']:g} J  ({step['share']:.0%})  {step['co2_g'] * 1000:.2f} mg CO\u2082",
                        (step["j"], y), xytext=(6, 0), textcoords="offset points", va="center", fontsize=8.5,
                        color=_TEXT, annotation_clip=False)
        ax.set_xlim(0, max(joules) * 1.05 or 1)
        ax.set_xlabel("joules (CPU + RAM)", color=_TEXT2, fontsize=9)
        ax.grid(axis="x", color=_GRID, lw=0.8)
        ax.set_axisbelow(True)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        for side in ("left", "bottom"):
            ax.spines[side].set_color(_AXIS)
        ax.tick_params(colors=_TEXT2, labelsize=8.5)
        save(fig, "energy_by_step.png")

    read, write = col("proc_read_mbps"), col("proc_write_mbps")
    fig, ax = frame("Disk read / write (chat process)", "MB/s", (0, max(1.0, max(read + write) * 1.15)))
    ax.plot(t, read, color=_BLUE, lw=2)
    ax.plot(t, write, color=_ORANGE, lw=2)
    end_labels(ax, [(read[-1], "read"), (write[-1], "write")])
    save(fig, "disk_io.png")
    return images


def _main(argv: list[str]) -> int:
    warm_up = json.loads(argv[0])
    ready = os.dup(1)
    os.dup2(2, 1)  # anything printed while getting ready goes where stderr goes, not into the "ready" pipe
    meter, energy_error = None, None
    if warm_up.get("energy_config"):
        try:
            meter = EnergyMeter(load_energy_config(Path(warm_up["energy_config"])), Path(warm_up["rapl_counter"]))
        except Exception as exc:  # noqa: BLE001 - the run is still worth monitoring without energy
            energy_error = f"CodeCarbon could not start: {exc!r}"
    if meter:
        meter.read()  # CodeCarbon's first totals take ~0.1 s: not once the question has started
    sampler = _Sampler(warm_up["pid"], time.time(), Path(warm_up["sys_root"]))
    os.write(ready, b"ready\n")
    os.close(ready)
    line = sys.stdin.buffer.readline()  # this helper's run, when its question starts
    if not line:  # not needed: the chat ended
        if meter:
            meter.stop()
        return 0
    meta = json.loads(line)
    run_dir = Path(meta["run_dir"])
    log_fd = os.open(run_dir / "hwmon.log", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    os.dup2(log_fd, 1)
    os.dup2(log_fd, 2)
    _helper(run_dir, meta, meter, energy_error, sampler)
    sys.stdout.flush()
    sys.stderr.flush()
    log = run_dir / "hwmon.log"
    if log.exists() and log.stat().st_size == 0:
        log.unlink()
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
