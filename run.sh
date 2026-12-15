#!/usr/bin/env bash
# Start the system, or test it.
#
#   ./run.sh chat [--config configs/system.json]   chat in the terminal: Qwen3 + the query_flows tool;
#                                                   every answer is printed with its trace (also saved in runs/chat/)
#   ./run.sh test [pytest options]                  fast unit tests: tool, tracing, agent loop (fake model), detector
#   ./run.sh llm-test [pytest options]              LLM check: does Qwen3 write SQL that finds the right flows?
#                                                   (questions in tests/system/sql_questions.json; traces in runs/llm-test/)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
[[ -x .venv/bin/python ]] || { echo "No .venv: run ./setup.sh first"; exit 1; }
source .venv/bin/activate
export PYTHONPATH="src${PYTHONPATH:+:$PYTHONPATH}"
MODE="${1:-chat}"
[[ $# -gt 0 ]] && shift
case "$MODE" in
  chat)     exec python -m system.chat "$@" ;;
  test)     exec python -m pytest tests -q "$@" ;;
  llm-test) exec python -m pytest tests/system/test_llm_sql.py -m slow -v -s "$@" ;;
  *) sed -n '2,10p' "$0"; exit 2 ;;
esac
