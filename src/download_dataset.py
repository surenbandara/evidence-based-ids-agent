"""Resumable download of a Kaggle dataset archive, followed by selective extraction.

kaggle 1.7.x holds a whole download in memory and cannot resume, which fails for
large datasets. This script instead asks Kaggle for the archive's signed storage
URL and streams it to disk with HTTP Range requests, so an interrupted run picks
up where it stopped. It then checks the archive's MD5 and extracts it, skipping
files that are already extracted and any folders given with --exclude.

Usage: download_dataset.py OWNER/DATASET DEST_DIR [--exclude FOLDER ...]
"""
import argparse
import base64
import hashlib
import json
import os
import shutil
import sys
import time
import zipfile
from pathlib import Path

import requests

CHUNK = 1 << 20  # 1 MiB
DOWNLOAD_API = 'https://www.kaggle.com/api/v1/datasets/download/{dataset}'
DISK_MARGIN = 2 * 1024**3  # keep at least 2 GiB free
MAX_FAILURES = 30  # consecutive failures without progress before giving up
PROGRESS_EVERY = 60  # seconds


def log(message):
    print(time.strftime('[%Y-%m-%d %H:%M:%S] ') + message, flush=True)


def gb(n):
    return f'{n / 1e9:.2f} GB'


def signed_url(dataset):
    """Ask Kaggle for the archive's short-lived storage URL without downloading it."""
    from kaggle.api.kaggle_api_extended import KaggleApi

    api = KaggleApi()
    api.authenticate()
    with api.build_kaggle_client() as client:
        http = client.http_client()
        # kagglesdk internals (kaggle 1.7.4.5): sets up whichever credentials ~/.kaggle holds.
        http._init_session()
        session = http._session
        request = requests.Request('GET', DOWNLOAD_API.format(dataset=dataset), params={'raw': 'false'},
                                   headers=session.headers, auth=session.auth).prepare()
        settings = session.merge_environment_settings(request.url, {}, None, None, None)
        response = session.send(request, allow_redirects=False, timeout=60, **settings)
    location = response.headers.get('Location')
    if response.status_code not in (301, 302, 303, 307) or not location:
        raise RuntimeError(f'Kaggle returned no download link (HTTP {response.status_code}). '
                           'Check the dataset name and ~/.kaggle credentials.')
    return location


def remote_md5(headers):
    for part in headers.get('x-goog-hash', '').split(','):
        name, _, value = part.strip().partition('=')
        if name == 'md5':
            return base64.b64decode(value).hex()
    return None


def file_md5(path):
    digest = hashlib.md5()
    with open(path, 'rb') as f:
        while block := f.read(16 * CHUNK):
            digest.update(block)
    return digest.hexdigest()


def download(dataset, archive):
    """Download the dataset archive to `archive`, resuming from archive.part if present."""
    part = archive.with_name(archive.name + '.part')
    meta_file = archive.with_name(archive.name + '.part.json')
    meta = json.loads(meta_file.read_text()) if meta_file.exists() and part.exists() else {}
    failures = 0
    while True:
        done = part.stat().st_size if part.exists() else 0
        try:
            url = signed_url(dataset)
            headers = {'Range': f'bytes={done}-'} if done else {}
            with requests.get(url, headers=headers, stream=True, timeout=(30, 120)) as response:
                if response.status_code == 416 and meta and done == meta['total']:
                    break  # already fully downloaded; only verification is left
                if response.status_code not in (200, 206):
                    raise requests.HTTPError(f'storage returned HTTP {response.status_code}')
                total = int(response.headers['x-goog-stored-content-length'])
                version = response.headers.get('x-goog-generation') or response.headers.get('ETag')
                if done and (response.status_code == 200 or meta.get('version') != version):
                    log('Archive changed on Kaggle or server ignored resume; starting over.')
                    part.unlink()
                    meta = {}
                    continue
                if not meta:
                    meta = {'version': version, 'total': total, 'md5': remote_md5(response.headers)}
                    meta_file.write_text(json.dumps(meta))
                free = shutil.disk_usage(part.parent).free
                if total - done + DISK_MARGIN > free:
                    sys.exit(f'Not enough disk space: need {gb(total - done)} more, {gb(free)} free.')
                log(('Resuming at ' + gb(done) if done else 'Starting download') + f' of {gb(total)}')
                start, start_done, last = time.time(), done, time.time()
                with open(part, 'ab') as out:
                    for chunk in response.iter_content(CHUNK):
                        out.write(chunk)
                        done += len(chunk)
                        failures = 0
                        if time.time() - last >= PROGRESS_EVERY:
                            last = time.time()
                            rate = (done - start_done) / max(last - start, 1)
                            eta = (total - done) / rate if rate else 0
                            log(f'{gb(done)} / {gb(total)} ({100 * done / total:.1f}%) '
                                f'{rate / 1024:.0f} KiB/s, about {eta / 3600:.1f} h left')
            if done < total:
                raise requests.ConnectionError(f'connection closed early at {gb(done)}')
            if done > total:
                log('Downloaded file is larger than expected; starting over.')
                part.unlink()
                meta = {}
                continue
            break
        except (requests.RequestException, RuntimeError) as exc:
            failures += 1
            if failures > MAX_FAILURES:
                sys.exit(f'Giving up after {MAX_FAILURES} failures in a row: {exc}\n'
                         'Rerun the script to resume from where it stopped.')
            wait = min(300, 10 * 2 ** min(failures, 5))
            log(f'Download interrupted ({exc}); retrying in {wait}s')
            time.sleep(wait)

    if meta.get('md5'):
        log('Verifying archive checksum...')
        actual = file_md5(part)
        if actual != meta['md5']:
            part.unlink()
            meta_file.unlink()
            sys.exit('Checksum mismatch: the download was corrupted and has been deleted. Rerun to download again.')
    os.replace(part, archive)
    meta_file.unlink()
    log(f'Archive complete: {archive}')


def excluded(name, prefixes):
    return any(name == p or name.startswith(p.rstrip('/') + '/') for p in prefixes)


def extract(archive, dest, exclude):
    """Extract every file not under an excluded folder, skipping files already extracted."""
    dest = dest.resolve()
    with zipfile.ZipFile(archive) as zf:
        members = [m for m in zf.infolist() if not m.is_dir() and not excluded(m.filename, exclude)]
        todo = []
        for member in members:
            out = (dest / member.filename).resolve()
            if dest not in out.parents:
                raise RuntimeError(f'Refusing to extract outside {dest}: {member.filename!r}')
            if not (out.exists() and out.stat().st_size == member.file_size):
                todo.append((member, out))
        skipped = sum(1 for m in zf.infolist() if not m.is_dir() and excluded(m.filename, exclude))
        need = sum(m.file_size for m, _ in todo)
        log(f'{len(members)} files selected ({skipped} excluded); '
            f'{len(todo)} still to extract, {gb(need)}')
        free = shutil.disk_usage(dest).free
        if need + DISK_MARGIN > free:
            sys.exit(f'Not enough disk space to extract: need {gb(need)}, {gb(free)} free.')
        for i, (member, out) in enumerate(todo, 1):
            out.parent.mkdir(parents=True, exist_ok=True)
            tmp = out.with_name(out.name + '.part')
            with zf.open(member) as src, open(tmp, 'wb') as dst:
                shutil.copyfileobj(src, dst, CHUNK)
            os.replace(tmp, out)
            log(f'[{i}/{len(todo)}] {member.filename} ({gb(member.file_size)})')
    log(f'Extraction complete: {dest}')


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('dataset', help='Kaggle dataset as OWNER/NAME')
    parser.add_argument('dest', type=Path, help='Directory for the archive and extracted files')
    parser.add_argument('--exclude', action='append', default=[], metavar='FOLDER',
                        help='Archive folder to leave unextracted (repeatable)')
    args = parser.parse_args()
    args.dest.mkdir(parents=True, exist_ok=True)
    archive = args.dest / 'archive.zip'
    if archive.exists():
        log(f'Archive already downloaded: {archive}')
    else:
        download(args.dataset, archive)
    extract(archive, args.dest, args.exclude)


if __name__ == '__main__':
    main()
