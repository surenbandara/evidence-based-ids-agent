"""One investigation from the command line: ask one question, print its trace and report, and exit.

    python -m system.investigate "<question>" [--category C] [--case FLOW_ID] [--diagnostic no-knowledge]
                                 [--config ...] [--max-calls N]
                                 [--max-seconds S] [--max-tokens N] [--n-ctx N]
    HW_MON=1 python -m system.investigate ...      also graphs the hardware over the investigation

Without --category the model names the category in its first reply; without --case the case is read from the
question. Its response, validation, report, trace and hardware graphs are saved under
runs/investigations/<investigation ID>/.
"""
import argparse

from system.chat import add_flags, open_system, show
from system.tools import DIAGNOSTICS


def main(argv: list[str] | None = None, model=None) -> int:
    p = argparse.ArgumentParser(description="Investigate one question.")
    p.add_argument("question")
    p.add_argument("--case", help="the case to investigate (an actual flow ID), instead of the one the question names")
    p.add_argument("--diagnostic", choices=list(DIAGNOSTICS),
                   help="a labelled diagnostic run: no-knowledge makes retrieve_knowledge return no passages")
    add_flags(p)
    a = p.parse_args(argv)
    system = open_system(a, model)
    if system is None:
        return 1
    agent, tracer, monitor = system
    turn = agent.ask(a.question, category=a.category, case_id=a.case)
    show(turn, monitor)
    if monitor:
        monitor.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
