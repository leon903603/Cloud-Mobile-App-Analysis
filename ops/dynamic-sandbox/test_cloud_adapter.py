"""Behavior tests for Cloud Adapter Zero-Overlay (ENGINE_DIR) decoupling."""
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ADAPTER_DIR = Path(__file__).resolve().parent
WRAPPER_PATH = ADAPTER_DIR / 'wrapper.py'


def load_wrapper(env_overrides):
    saved = {k: os.environ.get(k) for k in env_overrides}
    os.environ.update(env_overrides)
    try:
        spec = importlib.util.spec_from_file_location('dynamic_cloud_wrapper_test', WRAPPER_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        for key, old in saved.items():
            if old is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old


class CloudAdapterZeroOverlayTest(unittest.TestCase):
    def test_engine_dir_decouples_pdf_and_keeps_artifacts_in_adapter_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine_dir = Path(tmp) / 'core-engine'
            report_dir = engine_dir / 'pdf-generator' / 'app'
            report_dir.mkdir(parents=True)
            (report_dir / 'report.py').write_text(
                "def Product_PDF(payload):\n"
                "    return b'%PDF-1.4\\n' + str(payload.get('app_name', '')).encode('utf-8')\n",
                encoding='utf-8',
            )

            wrapper = load_wrapper({
                'ENGINE_DIR': str(engine_dir),
                'WRAPPER_ARTIFACT_DIR': '',
            })
            # When WRAPPER_ARTIFACT_DIR is unset and ENGINE_DIR is set, artifacts stay in ADAPTER_DIR
            os.environ.pop('WRAPPER_ARTIFACT_DIR', None)
            wrapper = load_wrapper({'ENGINE_DIR': str(engine_dir)})

            self.assertEqual(wrapper.ENGINE_DIR, engine_dir.resolve())
            self.assertEqual(wrapper.ARTIFACT_DIR, ADAPTER_DIR / 'var' / 'jobs')
            self.assertFalse(str(wrapper.ARTIFACT_DIR).startswith(str(engine_dir.resolve())))

            pdf_bytes = wrapper.render_pdf({'app_name': 'ZeroOverlayApp'})
            self.assertTrue(pdf_bytes.startswith(b'%PDF-1.4'))
            self.assertIn(b'ZeroOverlayApp', pdf_bytes)

            client = wrapper.app.test_client()
            resp = client.get('/health')
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.get_json(), {'status': 'ok', 'service': 'cmaa-dynamic-wrapper'})

    def test_start_all_check_with_parallel_engine_dir(self):
        bash = 'bash'
        check_bash = subprocess.run([bash, '--version'], capture_output=True)
        if check_bash.returncode != 0:
            self.skipTest('bash not available in this environment')

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            engine_dir = tmp_path / 'engine'
            bin_dir = tmp_path / 'bin'
            bin_dir.mkdir()
            (engine_dir / 'Frida').mkdir(parents=True)
            (engine_dir / 'pdf-generator' / 'app').mkdir(parents=True)
            (engine_dir / 'tools').mkdir(parents=True)
            (engine_dir / 'Frida' / 'webapp.py').write_text('# stub\n', encoding='utf-8')
            (engine_dir / 'pdf-generator' / 'app' / 'report.py').write_text('# stub\n', encoding='utf-8')
            (engine_dir / 'tools' / 'check_artifacts.py').write_text('print("ok")\n', encoding='utf-8')

            for cmd in ('adb', 'docker', 'iptables'):
                stub = bin_dir / cmd
                stub.write_text('#!/usr/bin/env bash\nexit 0\n', encoding='utf-8')
                stub.chmod(0o755)

            env = os.environ.copy()
            env.update({
                'PATH': f'{bin_dir}:{env.get("PATH", "")}',
                'DEPLOYMENT_ENV': 'aws',
                'DEVICEID': '127.0.0.1:5555',
                'PYTHON_BIN': sys.executable,
                'REDROID_CONTAINER': 'redroid',
                'ENGINE_DIR': str(engine_dir),
                'ADAPTER_DIR': str(ADAPTER_DIR),
            })
            # Convert Windows paths for MSYS/Git Bash if needed
            script_posix = ADAPTER_DIR.as_posix()
            result = subprocess.run(
                [bash, f'{script_posix}/start_all.sh', '--check'],
                env=env,
                capture_output=True,
                text=True,
            )
            if 'Missing command' in result.stderr and os.name == 'nt':
                self.skipTest(f'Windows bash PATH shim limitation: {result.stderr.strip()}')
            self.assertEqual(result.returncode, 0, msg=result.stderr)
            self.assertIn('Configuration and artifact checks passed', result.stdout)


if __name__ == '__main__':
    unittest.main()
