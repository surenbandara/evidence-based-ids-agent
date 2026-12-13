# Local LLM playground (Linux CPU)

Requires Python 3.10+ with venv, internet on first run, and a C/C++ compiler and CMake if pip builds llama-cpp-python from source. On Ubuntu/Debian, if missing: `sudo apt install python3-venv build-essential cmake` (system packages are outside the virtual environment).

Run `bash run.sh` for a model menu, or `bash run.sh qwen3-1.7b`. Use `bash run.sh --list` to list candidates. Example one-shot: `bash run.sh qwen3-1.7b --prompt 'Explain variance.'`. Use `--threads 4 --context 4096 --max-tokens 512` to adjust inference. `/reset` clears conversation; `/exit` quits. No agent tools are registered.

Models are stored in models/<model-name>/ and reused. To use another compatible GGUF, run `bash run.sh --file /path/to/model.gguf` or add a repo and filename pattern to models.json. Repository names and model compatibility must be verified against the publisher; the downloader checks for a unique matching file and reports errors rather than guessing. Review publisher licences before downloading. The LFM model may require a newer llama.cpp backend than your installed binding provides. The /no_think suffix is a Qwen3 prompt-level request, not a guarantee.

First run may take several minutes for compilation and model download. Subsequent runs reuse the venv and local model. Offline runs work once dependencies and weights are installed. Timing printed is wall-clock generation time, not energy. This project has not been tested with actual model weights or on your laptop.
