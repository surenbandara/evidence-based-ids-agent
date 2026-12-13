import argparse
import fnmatch
import json
import os
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODELS = json.loads((ROOT / 'models.json').read_text())


def resolve_model(name, config):
    folder = ROOT / 'models' / name
    folder.mkdir(parents=True, exist_ok=True)
    existing = [p for p in folder.rglob('*.gguf') if fnmatch.fnmatch(p.name.lower(), config['pattern'].lower()) and p.stat().st_size > 0]
    if len(existing) == 1:
        print(f'Using local model: {existing[0]}')
        return existing[0]
    if len(existing) > 1:
        raise RuntimeError('Multiple matching GGUF files; keep only the desired one.')
    from huggingface_hub import HfApi, hf_hub_download
    files = HfApi().list_repo_files(config['repo'])
    matches = [f for f in files if fnmatch.fnmatch(Path(f).name.lower(), config['pattern'].lower())]
    if len(matches) != 1:
        raise RuntimeError(f'Expected one GGUF match in {config["repo"]}; found {matches}. Update models.json with an exact filename.')
    print(f'Downloading {config["repo"]}/{matches[0]}')
    return Path(hf_hub_download(repo_id=config['repo'], filename=matches[0], local_dir=folder))


def main():
    parser = argparse.ArgumentParser(description='Local CPU-only LLM chat')
    parser.add_argument('model', nargs='?', choices=MODELS)
    parser.add_argument('--list', action='store_true')
    parser.add_argument('--threads', type=int, default=max(1, (os.cpu_count() or 2)//2))
    parser.add_argument('--context', type=int, default=4096)
    parser.add_argument('--max-tokens', type=int, default=512)
    parser.add_argument('--prompt', help='Run one prompt and exit')
    parser.add_argument('--file', type=Path, help='Use a local GGUF instead of downloading')
    args = parser.parse_args()
    if args.list:
        print('\n'.join(MODELS)); return
    if min(args.threads, args.context, args.max_tokens) <= 0:
        parser.error('Numeric settings must be positive')
    if args.file:
        path = args.file.resolve(strict=True)
    else:
        if not args.model:
            for i, name in enumerate(MODELS, 1): print(f'{i}. {name}')
            choice = input('Select model: ').strip()
            if not choice.isdigit() or not 1 <= int(choice) <= len(MODELS): parser.error('Invalid selection')
            args.model = list(MODELS)[int(choice)-1]
        path = resolve_model(args.model, MODELS[args.model])
    from llama_cpp import Llama
    llm = Llama(model_path=str(path), n_ctx=args.context, n_threads=args.threads, n_gpu_layers=0, verbose=False)
    system = {'role':'system','content':'You are a helpful assistant. Be accurate and acknowledge uncertainty.'}
    messages = [system]
    def reply(prompt):
        if args.model and MODELS[args.model].get('thinking') is False:
            prompt += '\n/no_think'
        messages.append({'role':'user','content':prompt})
        start = time.perf_counter()
        try:
            result = llm.create_chat_completion(messages=messages, max_tokens=args.max_tokens, temperature=0.2)
        except Exception:
            messages.pop()
            raise
        answer = result['choices'][0]['message']['content'] or ''
        messages.append({'role':'assistant','content':answer})
        print(f'\nAssistant: {answer}\n')
        print(f'[Elapsed: {time.perf_counter()-start:.2f}s | Usage: {result.get("usage", {})}]')
    if args.prompt is not None:
        reply(args.prompt); return
    print('Commands: /reset clears history; /exit quits.')
    while True:
        try: prompt = input('\nYou: ').strip()
        except (EOFError, KeyboardInterrupt): break
        if prompt == '/exit': break
        if prompt == '/reset': messages[:] = [system]; continue
        if not prompt: continue
        try: reply(prompt)
        except Exception as exc: print(f'Inference error: {exc}. Try /reset or a larger context.')


if __name__ == '__main__':
    main()
