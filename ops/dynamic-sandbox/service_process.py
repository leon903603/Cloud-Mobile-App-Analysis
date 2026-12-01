"""Manage only a process launched here. Linux /proc identity prevents PID reuse kills."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


def identity(pid):
    try:
        stat = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
        return {'pid': pid, 'start': stat[19],
                'command': Path(f'/proc/{pid}/cmdline').read_bytes().decode().split('\0')[:-1]}
    except (OSError, IndexError):
        return None


def main():
    action, folder, script = sys.argv[1:]
    script = Path(script).resolve()
    folder = Path(folder).resolve()
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    state = folder / (script.stem + '.pid.json')
    previous = None
    if state.exists():
        try:
            loaded = json.loads(state.read_text())
            if isinstance(loaded, dict) and 'pid' in loaded:
                previous = loaded
        except (json.JSONDecodeError, OSError, ValueError):
            previous = None
    if previous and identity(previous['pid']) == previous:
        if action == 'start':
            print(f'{script.name} already running with PID {previous["pid"]}')
            return
        os.kill(previous['pid'], signal.SIGTERM)
        deadline = time.monotonic() + 15
        while identity(previous['pid']) == previous and time.monotonic() < deadline:
            time.sleep(0.1)
        if identity(previous['pid']) == previous:
            raise SystemExit('Owned process did not stop; inspect it manually (no SIGKILL issued)')
        state.unlink(missing_ok=True)
    elif action == 'stop':
        raise SystemExit('No matching owned process; nothing was terminated')
    if action == 'start':
        state.unlink(missing_ok=True)
        with (folder / (script.stem + '.log')).open('ab') as output:
            proc = subprocess.Popen([sys.executable, '-u', str(script)], cwd=script.parent,
                                    stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
        time.sleep(0.5)
        current = identity(proc.pid)
        if proc.poll() is not None or current is None:
            raise SystemExit(f'{script.name} exited on startup; see service log')
        state.write_text(json.dumps(current))
        os.chmod(state, 0o600)
    elif action != 'stop':
        raise SystemExit('Expected start or stop')


if __name__ == '__main__':
    main()
