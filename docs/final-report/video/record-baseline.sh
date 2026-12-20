#!/usr/bin/env bash
# Demo video (Part 5): screen-records the first baseline case, then runs baseline cases 2-3 without recording.
#
#   docs/final-report/video/record-baseline.sh
#
# Run it as yourself (not with sudo) from a terminal on the desktop, after the improved run has finished.
# It asks for your sudo password once (the cases run with --hw-mon, which needs root for RAPL) and keeps it fresh.
# It opens a full-screen terminal that shows the case live (demo_view.py) and records the whole screen with ffmpeg
# at 2 frames/s into runs/video/. Do not use the computer while it records (about 15 minutes): anything on the
# screen is recorded. Notification banners are off while it records and restored afterwards.
# The recording uses some CPU during case 1; ffmpeg's CPU time is saved in runs/video/ffmpeg-cpu.txt so the report
# can state it. Cases 2-3 then run exactly as in HOW_TO_RUN.md section 6.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
OUT=runs/video
[[ -e $OUT/baseline-1-raw.mkv ]] && { echo "$OUT/baseline-1-raw.mkv exists: move it away first"; exit 1; }
[[ -n ${DISPLAY:-} ]] || { echo "No DISPLAY: run this from a terminal on the desktop"; exit 1; }
mkdir -p "$OUT"
rm -f "$OUT/stop" "$OUT/viewer-done"
mapfile -t Q < <(head -3 artifacts/evaluation/questions.jsonl \
                 | .venv/bin/python -c "import json,sys;[print(json.loads(l)['question']) for l in sys.stdin]")

sudo -v
while sleep 60; do sudo -n -v; done &
KEEP=$!
banners=$(gsettings get org.gnome.desktop.notifications show-banners)
FF=
cleanup() {
  kill "$KEEP" 2>/dev/null || true
  if [[ -n $FF ]]; then kill -INT "$FF" 2>/dev/null || true; wait "$FF" 2>/dev/null || true; fi
  gsettings set org.gnome.desktop.notifications show-banners "$banners"
  touch "$OUT/stop"
}
trap cleanup EXIT
gsettings set org.gnome.desktop.notifications show-banners false

: > "$OUT/baseline-1-console.log"
gnome-terminal --full-screen --zoom=1.4 -- .venv/bin/python docs/final-report/video/demo_view.py \
  --console "$OUT/baseline-1-console.log" --out "$OUT" "${Q[0]}"
sleep 3
SIZE=$(xdpyinfo | awk '/dimensions:/{print $2}')
ffmpeg -hide_banner -loglevel error -f x11grab -draw_mouse 0 -framerate 2 -video_size "$SIZE" -i "$DISPLAY" \
  -c:v libx264 -preset ultrafast -crf 30 -pix_fmt yuv420p "$OUT/baseline-1-raw.mkv" &
FF=$!
sleep 12  # the viewer's opening screens: the model and machine, then the case

echo "baseline case 1 (recorded): ${Q[0]}"
sudo env PYTHONUNBUFFERED=1 ./run.sh investigate --category full_investigation --hw-mon "${Q[0]}" < /dev/null 2>&1 \
  | tee -a "$OUT/baseline-1-console.log"
while [[ ! -e $OUT/viewer-done ]]; do sleep 2; done  # the viewer has shown the report
sleep 6
echo "ffmpeg CPU time while recording case 1 (HH:MM:SS): $(ps -o cputime= -p "$FF")" > "$OUT/ffmpeg-cpu.txt"
kill -INT "$FF"; wait "$FF" 2>/dev/null || true
FF=
touch "$OUT/stop"
gsettings set org.gnome.desktop.notifications show-banners "$banners"
echo "recorded: $OUT/baseline-1-raw.mkv ($(cat "$OUT/ffmpeg-cpu.txt"))"

for q in "${Q[@]:1}"; do
  echo "baseline case (not recorded): $q"
  sudo ./run.sh investigate --category full_investigation --hw-mon "$q" < /dev/null
done
echo "baseline done: 3 cases in runs/investigations/"
