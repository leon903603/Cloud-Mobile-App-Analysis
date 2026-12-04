"""Single-device queue; preserve core results and evidence before optional cleanup."""
import asyncio
import base64
import hashlib
import importlib.util
import inspect
import json
import os
from pathlib import Path
import re
import subprocess
import threading
import time
import uuid
from queue import Queue

from flask import Flask, jsonify, request
import requests
import websockets
from werkzeug.utils import secure_filename

ADAPTER_DIR = Path(__file__).resolve().parent
ROOT = ADAPTER_DIR.parent
ENGINE_DIR = Path(os.environ['ENGINE_DIR']).resolve() if os.environ.get('ENGINE_DIR') else ROOT
CORE_URL = os.environ.get('DYNAMIC_CORE_URL', 'http://127.0.0.1:8080').rstrip('/')
DEVICEID = os.environ.get('DEVICEID', '172.27.0.6:5555')
_DEFAULT_ARTIFACT_ROOT = ADAPTER_DIR if os.environ.get('ENGINE_DIR') else ROOT
ARTIFACT_DIR = Path(os.environ.get('WRAPPER_ARTIFACT_DIR', str(_DEFAULT_ARTIFACT_ROOT / 'var' / 'jobs')))
CLEANUP = os.environ.get('WRAPPER_CLEANUP', '1') == '1'
PHASE_TIMEOUT = float(os.environ.get('WRAPPER_PHASE_TIMEOUT', '180'))
BLOCKED = {'BLOCKED_BY_ROOT_DETECTION', 'BLOCKED_BY_EMULATOR_DETECTION'}
FAILED = {'FAIL', 'HOOK_START_FAILED', 'APP_START_FAILED', 'APP_TERMINATED',
          'MONITORING_FAILED', 'STOPPED', 'STOPINTERVAL'}
app = Flask(__name__)
job_queue = Queue()
completed_jobs = {}
known_jobs = set()
worker_lock = threading.Lock()
worker_thread = None


class EngineStopped(RuntimeError):
    pass


async def explore(package_name, transcript, collect_result=None):
    """Deadlines include noisy streams; never proceed to tauto after interruption."""
    ws_url = CORE_URL.replace('https://', 'wss://', 1).replace('http://', 'ws://', 1) + '/ws'
    cookies = f'apk_name={package_name}; User=debug; lang=en'
    header_kw = (
        'additional_headers'
        if 'additional_headers' in inspect.signature(websockets.connect).parameters
        else 'extra_headers'
    )
    async with websockets.connect(ws_url, **{header_kw: {'Cookie': cookies}},
                                  open_timeout=20, close_timeout=5) as ws:
        try:
            async def send(action):
                await ws.send(json.dumps(action))

            async def receive(deadline):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('Exploration phase deadline exceeded')
                data = json.loads(await asyncio.wait_for(ws.recv(), min(remaining, 2)))
                if len(transcript) < 10000:
                    transcript.append(data)
                status = data.get('status')
                if status in BLOCKED:
                    raise EngineStopped(status)
                if status in FAILED:
                    raise RuntimeError(f'Engine interrupted: {status}: {data.get("reason", "")}')
                return data

            await send({'packname': package_name})
            await send({'action': 'start'})
            deadline = time.monotonic() + min(PHASE_TIMEOUT, 60)
            while time.monotonic() < deadline:
                try:
                    if (await receive(deadline)).get('status') == 'ServerStart':
                        break
                except asyncio.TimeoutError:
                    continue
            else:
                raise TimeoutError('ServerStart was not received')

            for mode in ('auto', 'tauto'):
                deadline = time.monotonic() + PHASE_TIMEOUT
                started = False
                next_start = 0
                next_poll = 0
                while time.monotonic() < deadline:
                    now = time.monotonic()
                    if not started and now >= next_start:
                        await send({'action': mode})
                        next_start = now + 3
                    if now >= next_poll:
                        await send({'action': 'getOutput'})
                        next_poll = now + 1
                    try:
                        data = await receive(deadline)
                    except asyncio.TimeoutError:
                        continue
                    if data.get('status') == 'SETTING' and data.get('seting') is True:
                        started = True
                    if started and data.get('status') == 'AUTO_DONE':
                        break
                else:
                    raise TimeoutError(f'{mode} did not complete within {PHASE_TIMEOUT:g}s')
        finally:
            # Result snapshots the live controller before WebSocket disconnect runs exit.
            if collect_result is not None:
                await asyncio.to_thread(collect_result)
    return 'completed'


def run_ws_task(package_name, transcript, collect_result=None):
    try:
        return asyncio.run(explore(package_name, transcript, collect_result))
    except EngineStopped as exc:
        return str(exc)


def validate_report(payload):
    if not isinstance(payload, dict) or payload.get('status') == 'DYNAMIC_FAILED':
        raise ValueError('Core returned DYNAMIC_FAILED or an invalid response')
    if not isinstance(payload.get('rule'), dict) or not payload['rule']:
        raise ValueError('Core response lacks projected rules')
    if not isinstance(payload.get('result'), dict):
        raise ValueError('Core response lacks analysis results')
    # Never supplement rules from source dictionaries: they may expose MAS metadata.
    findings = payload['result'].get('mast_report')
    if not isinstance(findings, dict):
        raise ValueError('Core response lacks mast_report')
    missing = set(payload['rule']) - set(findings)
    if missing:
        raise ValueError('Core response lacks results for: ' + ', '.join(sorted(missing)))
    return payload


def render_pdf(payload):
    module_path = ENGINE_DIR / 'pdf-generator' / 'app' / 'report.py'
    spec = importlib.util.spec_from_file_location('dynamic_pdf_report', module_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    data = module.Product_PDF(payload)
    if not isinstance(data, bytes) or not data.startswith(b'%PDF-'):
        raise ValueError('Renderer returned an invalid PDF')
    return data


def save_bytes(folder, name, data):
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(folder, 0o700)
    temporary = folder / (name + '.tmp')
    with temporary.open('wb') as stream:
        os.chmod(temporary, 0o600)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(folder / name)
    # Persist the rename before any destructive cleanup.
    descriptor = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def save_json(folder, name, data):
    save_bytes(folder, name, json.dumps(data, ensure_ascii=False, indent=2).encode())


def adb(*args):
    return subprocess.run(['adb', '-s', DEVICEID, *args], shell=False,
                          check=True, capture_output=True, timeout=30)


def preserve_evidence(folder, package_name, transcript, metadata):
    save_json(folder, 'execution.json', metadata)
    save_json(folder, 'websocket.json', transcript)
    if not package_name:
        return False, 'No package was assigned; cleanup skipped'
    try:
        raw = adb('exec-out', 'cat', f'/data/data/{package_name}/files/LogFile.txt').stdout
        save_bytes(folder, 'LogFile.txt', raw)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, 'Raw log unavailable; cleanup skipped: ' + str(exc)
    manifest = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                for p in sorted(folder.iterdir()) if p.is_file() and p.name != 'manifest.json'}
    save_json(folder, 'manifest.json', manifest)
    return True, 'Report, execution metadata and raw log saved'


def process_job(job_id, file_bytes, filename, file_hash):
    folder = ARTIFACT_DIR / job_id
    transcript, errors = [], []
    package_name, report_json, pdf_data = None, None, None
    execution = 'not_started'
    try:
        response = requests.post(CORE_URL + '/upload',
                                 files={'upload_file': (filename, file_bytes, 'application/octet-stream')},
                                 cookies={'lang': 'en'}, timeout=60)
        response.raise_for_status()
        package_name = response.cookies.get('apk_name')
        if not package_name or not re.fullmatch(r'[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+', package_name):
            package_name = None
            raise ValueError('Upload did not return a valid package name')
        responses = []
        def collect_result():
            responses.append(requests.get(CORE_URL + '/result?format=json',
                cookies={'apk_name': package_name, 'User': 'debug', 'lang': 'en'}, timeout=90))
        try:
            execution = run_ws_task(package_name, transcript, collect_result)
        except Exception as exc:
            execution = 'interrupted'
            errors.append(str(exc))
        # Fetch a partial/blocked report even when exploration fails.
        if not responses:
            collect_result()
        response = responses[-1]
        save_bytes(folder, 'core-response.json', response.content)
        response.raise_for_status()
        report_json = validate_report(response.json())
        save_json(folder, 'report.json', report_json)
        pdf_data = render_pdf(report_json)
        save_bytes(folder, 'report.pdf', pdf_data)
    except Exception as exc:
        errors.append(str(exc))

    metadata = {'job_id': job_id, 'filename': filename, 'submitted_hash': file_hash,
                'apk_sha256': hashlib.sha256(file_bytes).hexdigest(), 'package': package_name,
                'device': DEVICEID, 'execution': execution, 'errors': errors}
    try:
        preserved, detail = preserve_evidence(folder, package_name, transcript, metadata)
    except Exception as exc:
        preserved, detail = False, 'Evidence preservation failed: ' + str(exc)
        errors.append(detail)
    if not preserved and detail not in errors:
        errors.append(detail)
    cleanup = {'status': 'skipped', 'detail': detail}
    if CLEANUP and preserved:
        try:
            for action in ('clear', 'uninstall'):
                outcome = adb('shell', 'pm', action, package_name)
                if b'Success' not in outcome.stdout:
                    raise RuntimeError(f'pm {action} did not confirm success')
            cleanup = {'status': 'completed', 'detail': detail}
        except Exception as exc:
            cleanup = {'status': 'failed', 'detail': str(exc)}
    elif not CLEANUP:
        cleanup['detail'] = 'WRAPPER_CLEANUP is disabled. ' + detail
    body = {'job_id': job_id, 'status': 'failed' if errors else 'completed',
            'execution': execution, 'report': report_json,
            'pdf_base64': base64.b64encode(pdf_data).decode('ascii') if pdf_data else None,
            'errors': errors, 'evidence_saved': preserved, 'cleanup': cleanup,
            'artifacts_require_upload': True}
    try:
        save_json(folder, 'job-result.json', body)
    except Exception as exc:
        body['status'] = 'failed'
        body['errors'].append('Unable to persist job result: ' + str(exc))
    return body, 500 if body['status'] == 'failed' else 200


def worker_loop():
    while True:
        job_id, file_bytes, filename, file_hash, holder = job_queue.get()
        try:
            result = process_job(job_id, file_bytes, filename, file_hash)
        except Exception as exc:
            result = ({'job_id': job_id, 'status': 'failed', 'error': str(exc)}, 500)
        completed_jobs[job_id] = result
        holder['response'] = result
        job_queue.task_done()


def ensure_worker():
    global worker_thread
    with worker_lock:
        if worker_thread is None or not worker_thread.is_alive():
            worker_thread = threading.Thread(target=worker_loop, daemon=True)
            worker_thread.start()


@app.route('/analyze_dynamic', methods=['POST'])
def enqueue_job():
    if 'file' not in request.files or 'hash' not in request.form:
        return jsonify({'error': 'Missing file or hash'}), 400
    file = request.files['file']
    filename = secure_filename(file.filename or '')
    if not filename.lower().endswith('.apk'):
        return jsonify({'error': 'An APK filename is required'}), 400
    job_id, holder = str(uuid.uuid4()), {}
    known_jobs.add(job_id)
    ensure_worker()
    job_queue.put((job_id, file.read(), filename, request.form['hash'], holder))
    if request.args.get('async') == 'true':
        return jsonify({'job_id': job_id, 'status': 'queued'}), 202
    deadline = time.monotonic() + 600
    while 'response' not in holder:
        if time.monotonic() >= deadline:
            return jsonify({'job_id': job_id, 'status': 'processing',
                            'error': 'Polling timeout; job continues'}), 504
        time.sleep(0.3)
    body, code = holder['response']
    return jsonify(body), code


@app.route('/job_status/<job_id>')
def job_status(job_id):
    if job_id in completed_jobs:
        body, code = completed_jobs[job_id]
        return jsonify(body), code
    if job_id in known_jobs:
        return jsonify({'job_id': job_id, 'status': 'processing'}), 200
    # Survive a wrapper restart for jobs that reached durable completion.
    try:
        uuid.UUID(job_id)
        saved = ARTIFACT_DIR / job_id / 'job-result.json'
        if saved.is_file():
            body = json.loads(saved.read_text())
            return jsonify(body), 500 if body['status'] == 'failed' else 200
    except (ValueError, OSError):
        pass
    return jsonify({'error': 'Unknown job', 'job_id': job_id}), 404


@app.route('/health')
def health():
    return jsonify({'status': 'ok', 'service': 'cmaa-dynamic-wrapper'}), 200


if __name__ == '__main__':
    app.run(host=os.environ.get('WRAPPER_BIND', '0.0.0.0'),
            port=int(os.environ.get('WRAPPER_PORT', '5002')))
