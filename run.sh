#!/usr/bin/env bash
# Start the system, or test it.
#
#   ./run.sh investigate "<question>"              one investigation: Qwen3 + query_flows, inspect_traffic,
#            [--category C] [--case FLOW_ID]    run_detector, explain_prediction, retrieve_knowledge, tool_guide;
#                                                   prints its trace and report; saves response.json,
#                                                   validation.json, report.md, trace.json and investigation.json
#                                                   in runs/investigations/<investigation ID>/. Without --category
#                                                   the model names the category; without --case the question does
#            [--diagnostic no-knowledge]           a labelled evidence-removal run: retrieve_knowledge finds nothing
#   ./run.sh chat [--config configs/system.json]   the same in a loop: each question is its own investigation
#            [--category C]                         (the session log is runs/chat/<session>.jsonl)
#                                                   Limits per question, for both (default: configs/system.json):
#                                                   --max-calls N, --max-seconds S, --max-tokens N (per reply),
#                                                   --n-ctx N (context tokens)
#   ./run.sh replay runs/chat/<session>.jsonl      ask a session's questions again with its recorded settings and
#                                                   check every step and answer comes out the same (runs/replay/)
#   ./run.sh test [pytest options]                  fast unit tests: tools, scratchpad, tracing, agent loop (fake model)
#   ./run.sh llm-test [pytest options]              LLM checks: does Qwen3 write SQL that finds the right flows
#                                                   (tests/system/sql_questions.json), and does it point run_detector
#                                                   at its query's event ID; asked why, does it explain, inspect
#                                                   and retrieve knowledge, with a valid answer; does it name each
#                                                   query category; does it stop once it can answer, recover from
#                                                   errors, and repeat itself exactly? Traces in runs/llm-test/
#
#   --hw-mon (investigate, chat or llm-test)        also graph CPU %, CPU % per core, CPU temperature, throttling,
#                                                   CPU frequency, RAM, disk read/write and (on battery) power for
#                                                   each question, with the run conditions, in its investigation's
#                                                   hardware/ folder (llm-test: runs/hardware-monitoring/; same as
#                                                   HW_MON=1);
#                                                   and, through CodeCarbon (configs/codecarbon.json), CPU and RAM
#                                                   power, energy and CO2 per question and per step
#   sudo ./run.sh chat --hw-mon                     the same, with CPU energy measured by RAPL instead of estimated
#                                                   from CPU load (RAPL can only be read by root); the files written
#                                                   are given back to you at the end
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
[[ -x .venv/bin/python ]] || { echo "No .venv: run ./setup.sh first"; exit 1; }
source .venv/bin/activate
export PYTHONPATH="src${PYTHONPATH:+:$PYTHONPATH}"
ARGS=()
for arg in "$@"; do
  if [[ $arg == --hw-mon ]]; then export HW_MON=1; else ARGS+=("$arg"); fi
done
set -- ${ARGS[@]+"${ARGS[@]}"}
MODE="${1:-chat}"
[[ $# -gt 0 ]] && shift
EXEC=exec
if [[ -n "${SUDO_UID:-}" ]]; then  # run with sudo: once done, give the files it wrote back to the user
  EXEC=
  trap 'chown -R "$SUDO_UID:$SUDO_GID" runs .pytest_cache 2>/dev/null
        find src tests -name __pycache__ -uid 0 -exec chown -R "$SUDO_UID:$SUDO_GID" {} + 2>/dev/null' EXIT
  trap : INT  # Ctrl+C stops the chat, not this script, so the files are still given back
fi
case "$MODE" in
  investigate) $EXEC python -m system.investigate "$@" ;;
  chat)     $EXEC python -m system.chat "$@" ;;
  replay)   $EXEC python -m system.replay "$@" ;;
  test)     $EXEC python -m pytest tests -q "$@" ;;
  llm-test) $EXEC python -m pytest tests/system/test_llm_sql.py tests/system/test_llm_detector.py \
              tests/system/test_llm_investigation.py tests/system/test_llm_categories.py \
              tests/system/test_llm_react.py -m slow -v -s "$@" ;;
  *) sed -n '2,34p' "$0"; exit 2 ;;
esac