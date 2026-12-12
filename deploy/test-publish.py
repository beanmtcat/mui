#!/usr/bin/env python3
"""Offline publish regression tests. No SSH connection or Docker daemon is used."""
import json
import hashlib
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy/publish.sh"


class PublishTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="mui-publish-test-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.remote = self.base / "remote with 'quote"
        self.mock = self.base / "commands"
        self.mock.mkdir()
        self.log = self.base / "docker.jsonl"
        self.ssh_log = self.base / "ssh.jsonl"
        self.container_env = self.base / "container-env.json"
        self.gh_state = self.base / "gh-mock.json"
        self.env = dict(os.environ, PATH=str(self.mock) + os.pathsep + os.environ["PATH"],
                        PUBLISH_MOCK_LOG=str(self.log),
                        PUBLISH_MOCK_SSH_LOG=str(self.ssh_log),
                        PUBLISH_MOCK_CONTAINER_ENV=str(self.container_env),
                        PUBLISH_MOCK_GH_STATE=str(self.gh_state))
        self.script = SCRIPT
        self.config = self.base / "publish.env"
        self.config.write_text("SSH_HOST=test-target\nREMOTE_DIR=" + shlex.quote(str(self.remote)) +
                               "\nCOMPOSE_PROJECT=mui\nCOMPOSE_FILES=compose.yaml\n")
        self.production = self.base / "production.env"
        self.production.write_text("MUI_SECRET=must-stay-secret\nMUI_DB_PASSWORD=another-secret\n")
        self.command("ssh", r'''
import json, os, subprocess, sys
args = sys.argv[1:]
while args and args[0].startswith('-'):
    option = args.pop(0)
    if option in ('-p','-o','-i'): args.pop(0)
assert args.pop(0) == 'test-target', args
with open(os.environ['PUBLISH_MOCK_SSH_LOG'], 'a') as stream:
    stream.write(json.dumps(args) + '\n')
raise SystemExit(subprocess.call(['bash','-c',args[0]]))
''')
        self.command("docker", r'''
import json, os, pathlib, sys
args = sys.argv[1:]
# Capability probes are not build steps.
if args == ['compose','build','--help']: print('--print'); raise SystemExit(0)
if args == ['buildx','bake','--help']: print('--allow'); raise SystemExit(0)
with open(os.environ['PUBLISH_MOCK_LOG'],'a') as stream: stream.write(json.dumps(args)+'\n')
if args == ['compose','up','--help']: print('--wait-timeout'); raise SystemExit(0)
failure = os.environ.get('PUBLISH_MOCK_FAIL')
if args[:2] == ['buildx','bake']:
    # Compose's build definition arrives on stdin.
    if sys.stdin.read() != '{"target": {}}\n': raise SystemExit(26)
    if failure == 'bake': raise SystemExit(28)
    raise SystemExit(0)
if args and args[0] == 'inspect':
    if os.environ.get('PUBLISH_MOCK_INSPECT_FAIL') == '1':
        sys.stderr.write('Error: No such object: mui-service\n')
        raise SystemExit(1)
    state_path = pathlib.Path(os.environ['PUBLISH_MOCK_CONTAINER_ENV'])
    env_map = json.loads(state_path.read_text()) if state_path.exists() else {}
    if 'PUBLISH_MOCK_INSPECT_AGENT_VERSION' in os.environ:
        override = os.environ['PUBLISH_MOCK_INSPECT_AGENT_VERSION']
        if override == '__UNSET__':
            env_map.pop('MUI_AGENT_RELEASE_VERSION', None)
        else:
            env_map['MUI_AGENT_RELEASE_VERSION'] = override
    # Always emit realistic secret env vars so tests verify publish.sh filters strictly.
    env_map.setdefault('MUI_SECRET', 'must-stay-secret')
    env_map.setdefault('MUI_DB_PASSWORD', 'another-secret')
    for k, v in env_map.items():
        print(f'{k}={v}')
    raise SystemExit(0)
if args and args[0] == 'compose':
    # Compose exec forwards stdin even with -T. Simulate that behavior so
    # the health check cannot swallow the rest of the remote Bash program.
    if 'exec' in args: sys.stdin.read()
    if 'exec' in args and failure == 'trivy_outbound' and 'mirror.gcr.io' in ' '.join(args):
        raise SystemExit(1)
    for step in ('build','up','exec'):
        if step in args and failure == step: raise SystemExit(27)
    if 'up' in args and 'mui-service' in args and '--env-file' in args:
        env_file = pathlib.Path(args[args.index('--env-file') + 1])
        parsed = {}
        if env_file.is_file():
            for line in env_file.read_text().splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith('#') or '=' not in stripped:
                    continue
                key, val = stripped.split('=', 1)
                parsed[key.strip()] = val.strip()
        pathlib.Path(os.environ['PUBLISH_MOCK_CONTAINER_ENV']).write_text(json.dumps(parsed))
    if '--print' in args: print('{"target": {}}')
    if 'ps' in args: print('mui-service healthy; mui-web healthy')
''')
        # Linux deployment utilities are mocked only for their platform details.
        # flock is not used to claim concurrency coverage in these offline tests.
        self.command("flock", "raise SystemExit(0)\n")
        self.command("mv", r'''
import os, subprocess, sys
args = sys.argv[1:]
if os.environ.get('PUBLISH_MOCK_ROLLBACK_FAIL') == '1' and any('.env.rollback.' in a for a in args):
    sys.stderr.write('mv: simulated disk full during rollback\n')
    raise SystemExit(1)
if args and args[0] == '-fT':
    args = args[1:]
    if args[0] == '--': args = args[1:]
    os.replace(*args)
else: raise SystemExit(subprocess.call(['/bin/mv',*args]))
''')

    def command(self, name, body):
        path = self.mock / name
        path.write_text("#!/usr/bin/env python3\n" + body)
        path.chmod(0o755)

    def run_publish(self, *args, ok=True):
        result = subprocess.run(["bash", str(self.script), "--config", str(self.config), *args],
                                cwd=ROOT, env=self.env, capture_output=True, text=True, timeout=30)
        if ok:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("must-stay-secret", result.stdout + result.stderr)
        self.assertNotIn("another-secret", result.stdout + result.stderr)
        return result

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def ssh_calls(self):
        return [json.loads(line) for line in self.ssh_log.read_text().splitlines()] if self.ssh_log.exists() else []

    def clear_logs(self):
        for path in (self.log, self.ssh_log):
            if path.exists():
                path.unlink()

    def initialize(self):
        self.run_publish("--init-env", str(self.production))
        return (self.remote / "current").resolve()

    def test_first_publish_preserves_secrets_and_excludes_local_files(self):
        result = self.run_publish("--init-env", str(self.production))
        release = (self.remote / "current").resolve()
        remote_env = self.remote / "deploy/.env"
        remote_text = remote_env.read_text()
        self.assertTrue(remote_text.startswith(self.production.read_text()))
        token_match = re.search(r"^MUI_TRIVY_TOKEN=([0-9a-f]{64})$", remote_text, re.M)
        self.assertIsNotNone(token_match, remote_text)
        self.assertNotIn(token_match.group(1), result.stdout + result.stderr)
        self.assertEqual(stat.S_IMODE(remote_env.stat().st_mode), 0o600)
        self.assertFalse(list(release.rglob(".env")))
        self.assertFalse(list(release.rglob("publish.env")))
        self.assertFalse((release / ".git").exists())
        self.assertFalse((release / "web/node_modules").exists())
        self.assertFalse((release / "status-web/node_modules").exists())
        self.assertFalse((release / "status-web/dist").exists())
        self.assertTrue((release / "status-web/package.json").is_file())
        self.assertFalse((release / "deploy/tls").exists())
        self.assertTrue((release / "deploy/compose.yaml").is_file())
        self.assertEqual((release / "bin").resolve(), (self.remote / "bin").resolve())
        self.assertEqual(stat.S_IMODE((self.remote / "bin").stat().st_mode), 0o755)
        builds = [call for call in self.calls() if "build" in call]
        self.assertEqual(builds[-1][-2:], ["mui-service", "mui-web"])
        self.assertTrue(any("exec" in call and call[-1] == "http://127.0.0.1:8086/healthz" for call in self.calls()))

    def test_init_env_preserves_existing_trivy_token(self):
        existing = "a" * 64
        self.production.write_text(self.production.read_text() + f"MUI_TRIVY_TOKEN={existing}\n")
        result = self.run_publish("--init-env", str(self.production))
        remote_env = self.remote / "deploy/.env"
        self.assertEqual(remote_env.read_bytes(), self.production.read_bytes())
        self.assertNotIn(existing, result.stdout + result.stderr)

    def test_update_keeps_existing_env_and_only_builds_frontend(self):
        previous = self.initialize()
        before = (self.remote / "deploy/.env").read_bytes()
        self.log.unlink()
        self.run_publish("--service", "frontend")
        self.assertNotEqual((self.remote / "current").resolve(), previous)
        self.assertEqual((self.remote / "deploy/.env").read_bytes(), before)
        for call in self.calls():
            if "build" in call or "up" in call and "--help" not in call:
                self.assertEqual(call[-1], "mui-web")
                self.assertNotIn("mui-service", call)
        self.assertTrue(previous.is_dir())

    def test_success_prunes_old_releases_but_keeps_current_and_previous(self):
        first = self.initialize()
        releases = self.remote / "releases"
        unrelated = releases / "manual-backup"
        unrelated.mkdir()
        outside = self.base / "outside"
        outside.mkdir()
        link = releases / "20200101T000000Z-ABCDEFGH"
        link.symlink_to(outside, target_is_directory=True)
        self.run_publish()
        second = (self.remote / "current").resolve()
        self.run_publish()
        third = (self.remote / "current").resolve()
        self.assertFalse(first.exists())
        self.assertTrue(second.is_dir())
        self.assertTrue(third.is_dir())
        self.assertEqual((self.remote / "current").resolve(), third)
        self.assertTrue(unrelated.is_dir())
        self.assertTrue(link.is_symlink())
        self.assertTrue(outside.is_dir())

    def test_failed_publish_does_not_prune_previous_release(self):
        first = self.initialize()
        self.run_publish()
        second = (self.remote / "current").resolve()
        self.env["PUBLISH_MOCK_FAIL"] = "build"
        self.run_publish(ok=False)
        self.assertTrue(first.is_dir())
        self.assertTrue(second.is_dir())
        self.assertEqual((self.remote / "current").resolve(), second)

    def test_init_cannot_overwrite_remote_env(self):
        previous = self.initialize()
        before = (self.remote / "deploy/.env").read_bytes()
        self.production.write_text("MUI_SECRET=changed\n")
        result = self.run_publish("--init-env", str(self.production), ok=False)
        self.assertIn(str(self.remote / "deploy/.env"), result.stderr)
        self.assertEqual((self.remote / "deploy/.env").read_bytes(), before)
        self.assertEqual((self.remote / "current").resolve(), previous)

    def test_missing_env_aborts_before_build(self):
        self.run_publish(ok=False)
        self.assertFalse(any("build" in call for call in self.calls()))
        self.assertFalse((self.remote / "current").exists())

    def test_build_is_bake_with_host_network_and_failure_stops_publish(self):
        previous = self.initialize()
        bakes = [call for call in self.calls() if call[:2] == ["buildx", "bake"]]
        self.assertIn("--allow=network.host", bakes[-1])
        self.env["PUBLISH_MOCK_FAIL"] = "bake"
        self.log.write_text("")
        self.run_publish(ok=False)
        self.assertFalse(any("up" in call and "--help" not in call for call in self.calls()))
        self.assertEqual((self.remote / "current").resolve(), previous)

    def test_failed_build_does_not_start_containers_or_switch_current(self):
        previous = self.initialize()
        self.log.unlink()
        self.env["PUBLISH_MOCK_FAIL"] = "build"
        self.run_publish(ok=False)
        self.assertEqual((self.remote / "current").resolve(), previous)
        self.assertFalse(any("up" in call and "--help" not in call for call in self.calls()))
        self.assertFalse(list(self.remote.glob(".publish-*")))

    def test_failed_health_does_not_claim_success_or_switch_current(self):
        previous = self.initialize()
        self.env["PUBLISH_MOCK_FAIL"] = "exec"
        result = self.run_publish(ok=False)
        self.assertNotIn("发布成功", result.stdout)
        self.assertEqual((self.remote / "current").resolve(), previous)

    def install_mock_gh(self):
        self.command("gh", r'''
import json, os, pathlib, sys
state_path = pathlib.Path(os.environ['PUBLISH_MOCK_GH_STATE'])
state = json.loads(state_path.read_text()) if state_path.exists() else {}
args = sys.argv[1:]
if len(args) >= 3 and args[:2] == ['release', 'view']:
    tag = args[2]
    rel = state.get(tag)
    if not rel or rel.get('missing'):
        sys.stderr.write(f'release not found: {tag}\n')
        raise SystemExit(1)
    draft = 'true' if rel.get('draft') else 'false'
    pre = 'true' if rel.get('prerelease') else 'false'
    print(f'{draft}\t{pre}\t{rel.get("tag", tag)}')
    raise SystemExit(0)
if len(args) >= 3 and args[:2] == ['release', 'download']:
    tag = args[2]
    rel = state.get(tag)
    if not rel or rel.get('missing'):
        raise SystemExit(1)
    pattern = None
    dest = pathlib.Path('.')
    i = 3
    while i < len(args):
        if args[i] == '--pattern' and i + 1 < len(args):
            pattern = args[i + 1]; i += 2
        elif args[i] == '--dir' and i + 1 < len(args):
            dest = pathlib.Path(args[i + 1]); i += 2
        else:
            i += 1
    assets = rel.get('assets', {})
    if pattern not in assets:
        raise SystemExit(1)
    dest.mkdir(parents=True, exist_ok=True)
    (dest / pattern).write_text(assets[pattern])
    raise SystemExit(0)
sys.stderr.write(f'unexpected gh args: {args}\n')
raise SystemExit(2)
''')

    def write_agent_binaries(self, source, version="0.6.40", binary_versions=None, corrupt=False,
                             release_version=None, gh_draft=False, gh_prerelease=False,
                             gh_missing=False, gh_bad_sum_arch=None, update_version_go=True):
        if update_version_go and version is not None:
            vgo = source / "internal/agent/version.go"
            vgo.parent.mkdir(parents=True, exist_ok=True)
            vgo.write_text(f'package agent\n\nvar Version = "{version}"\n')
        rel_ver = release_version or version or "0.6.40"
        assets = {}
        for arch in ("amd64", "arm64"):
            artifacts = source / "bin" / arch
            artifacts.mkdir(parents=True, exist_ok=True)
            bin_ver = (binary_versions or {}).get(arch, rel_ver)
            manifest = []
            for name in ("mui-agent", "sing-box"):
                payload = (f"{name} binary {bin_ver}\n" if name == "mui-agent" else f"{name}\n").encode()
                (artifacts / name).write_bytes(payload)
                manifest.append(hashlib.sha256(payload).hexdigest() + "  " + name)
            manifest_text = "\n".join(manifest) + "\n"
            (artifacts / "SHA256SUMS").write_text(manifest_text)
            if arch == "amd64":
                (artifacts / "release.key").write_text("never-upload-this-key")
            if corrupt and arch == "amd64":
                (artifacts / "mui-agent").write_bytes(f"wrong checksum {bin_ver}\n".encode())
            asset_name = f"mui-agent-{rel_ver}-linux-{arch}.SHA256SUMS"
            if gh_bad_sum_arch == arch:
                assets[asset_name] = ("0" * 64) + "  mui-agent\n" + ("1" * 64) + "  sing-box\n"
            else:
                assets[asset_name] = manifest_text
        state = json.loads(self.gh_state.read_text()) if self.gh_state.exists() else {}
        state[f"v{rel_ver}"] = {
            "tag": f"v{rel_ver}",
            "draft": gh_draft,
            "prerelease": gh_prerelease,
            "missing": gh_missing,
            "assets": assets,
        }
        self.gh_state.write_text(json.dumps(state))

    def agent_fixture(self, corrupt=False, version="0.6.40", binary_versions=None,
                      release_version=None, gh_draft=False, gh_prerelease=False,
                      gh_missing=False, gh_bad_sum_arch=None):
        source = self.base / "source"
        files = ("go.mod", "go.sum", "THIRD_PARTY_NOTICES.md", ".dockerignore", "web/package.json", "web/package-lock.json",
                 "web/tsconfig.json", "web/vite.config.ts", "web/index.html", "status-web/package.json",
                 "status-web/package-lock.json", "status-web/tsconfig.json", "status-web/vite.config.ts",
                 "status-web/index.html", "deploy/Mui.Dockerfile", "deploy/Web.Dockerfile",
                 "deploy/Status.Dockerfile", "deploy/Agent.Dockerfile", "deploy/build-agent.sh",
                 "deploy/compose.yaml", "deploy/compose.web.yaml", "deploy/compose.backend.yaml",
                 "deploy/.env.example", "deploy/web.env.example", "deploy/publish.env.example")
        for name in files:
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("fixture")
        pinned_trivy = "aquasec/trivy:0.77.0@sha256:" + ("0" * 64)
        (source / "deploy/compose.yaml").write_text(f"services:\n  mui-trivy:\n    image: {pinned_trivy}\n")
        (source / "deploy/Mui.Dockerfile").write_text(f"COPY --from={pinned_trivy} /usr/local/bin/trivy /usr/local/bin/trivy\n")
        for name in ("cmd", "internal", "web/src", "status-web/src", "status-web/scripts", "deploy/nginx"):
            (source / name).mkdir(parents=True, exist_ok=True)
        self.script = source / "deploy/publish.sh"
        self.script.write_bytes(SCRIPT.read_bytes())
        self.install_mock_gh()
        self.write_agent_binaries(
            source, version=version, binary_versions=binary_versions, corrupt=corrupt,
            release_version=release_version, gh_draft=gh_draft, gh_prerelease=gh_prerelease,
            gh_missing=gh_missing, gh_bad_sum_arch=gh_bad_sum_arch,
        )
        self.command("sha256sum", r'''
import hashlib, pathlib
for line in pathlib.Path('SHA256SUMS').read_text().splitlines():
    digest, name = line.split()
    if hashlib.sha256(pathlib.Path(name).read_bytes()).hexdigest() != digest: raise SystemExit(1)
''')
        return source

    def test_agent_files_are_checked_and_published_without_private_keys(self):
        self.agent_fixture()
        self.run_publish("--init-env", str(self.production), "--with-agent")
        for name in ("mui-agent", "sing-box", "SHA256SUMS"):
            path = self.remote / "bin/amd64" / name
            self.assertTrue(path.is_file())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
        self.assertFalse(list(self.remote.rglob("release.key")))

    def test_corrupt_agent_aborts_before_image_build(self):
        self.agent_fixture(corrupt=True)
        self.run_publish("--init-env", str(self.production), "--with-agent", ok=False)
        self.assertFalse(any("build" in call for call in self.calls()))
        self.assertFalse((self.remote / "current").exists())

    def test_agent_manifests_are_signed_locally_and_private_key_is_not_uploaded(self):
        self.agent_fixture()
        key = self.script.parent / ".secrets/release.key"
        key.parent.mkdir(mode=0o700)
        key.write_text("private-fixture-key")
        key.chmod(0o600)
        self.command("go", r'''
import pathlib, sys
args = sys.argv[1:]
assert args[:3] == ['run','./cmd/release-sign','sign']
assert pathlib.Path(args[3]).read_text() == 'private-fixture-key'
(pathlib.Path(args[4]) / 'SHA256SUMS.sig').write_text('fixture-signature\\n')
''')
        self.run_publish("--init-env", str(self.production), "--with-agent")
        signature = self.remote / "bin/amd64/SHA256SUMS.sig"
        self.assertTrue(signature.is_file())
        self.assertFalse(list(self.remote.rglob("release.key")))
        self.assertFalse(list(self.remote.rglob(".secrets")))

    def test_missing_configured_signing_key_aborts_before_ssh(self):
        self.agent_fixture()
        with self.config.open("a") as stream:
            stream.write("MUI_RELEASE_KEY=" + shlex.quote(str(self.base / "missing.key")) + "\n")
        result = self.run_publish("--init-env", str(self.production), "--with-agent", ok=False)
        self.assertIn("发布签名私钥不存在", result.stderr)
        self.assertFalse(self.calls())

    def test_backend_only_does_not_probe_or_restart_frontend(self):
        self.initialize()
        self.log.unlink()
        self.run_publish("--service", "backend")
        for call in self.calls():
            if "build" in call or "up" in call and "--help" not in call:
                self.assertEqual(call[-1], "mui-service")
                self.assertNotIn("mui-web", call)
        self.assertFalse(any("exec" in call for call in self.calls()))

    def test_dangerous_root_is_rejected(self):
        for path in ("/", "///", "/tmp/..", "/tmp/../mui", "/tmp/."):
            with self.subTest(path=path):
                self.config.write_text("SSH_HOST=test-target\nREMOTE_DIR=" + shlex.quote(path) + "\n")
                self.run_publish(ok=False)

    def test_unquoted_tilde_is_rejected_before_local_expansion(self):
        for assignment in ("REMOTE_DIR=~/docker/mui", "export REMOTE_DIR=~/docker/mui"):
            with self.subTest(assignment=assignment):
                self.config.write_text("SSH_HOST=test-target\n" + assignment + "\n")
                result = self.run_publish("--init-env", str(self.production), ok=False)
                self.assertIn("它会在本机展开", result.stderr)
                self.assertFalse(self.calls())

    def test_reported_directory_matches_the_target(self):
        result = self.run_publish("--init-env", str(self.production))
        self.assertIn("远程发布目录：" + str(self.remote), result.stdout)

    def test_status_only_service_builds_and_probes_mui_status(self):
        self.initialize()
        self.log.unlink()
        self.run_publish("--service", "status")
        for call in self.calls():
            if "build" in call or ("up" in call and "--help" not in call):
                self.assertIn("--profile", call)
                self.assertIn("status", call)
                self.assertEqual(call[-1], "mui-status")
                self.assertNotIn("mui-web", call)
                self.assertNotIn("mui-service", call)
        self.assertTrue(any("exec" in call and "mui-status" in call and call[-1] == "http://127.0.0.1:8089/healthz"
                            for call in self.calls()))
        self.assertFalse(any("exec" in call and "mui-web" in call for call in self.calls()))

    def test_all_with_status_builds_and_probes_three_services(self):
        with self.config.open("a") as stream:
            stream.write("WITH_STATUS=1\n")
        self.run_publish("--init-env", str(self.production))
        builds = [call for call in self.calls() if "build" in call]
        self.assertIn("--profile", builds[-1])
        self.assertEqual(builds[-1][-3:], ["mui-service", "mui-web", "mui-status"])
        self.assertTrue(any("exec" in call and "mui-web" in call and call[-1] == "http://127.0.0.1:8086/healthz"
                            for call in self.calls()))
        self.assertTrue(any("exec" in call and "mui-status" in call and call[-1] == "http://127.0.0.1:8089/healthz"
                            for call in self.calls()))

    def test_trivy_only_service_pulls_starts_and_probes_without_building(self):
        self.initialize()
        self.log.unlink()
        self.run_publish("--service", "trivy")
        calls = self.calls()
        self.assertFalse(any("build" in call for call in calls))
        self.assertFalse(any(call[:2] == ["buildx", "bake"] for call in calls))
        pulls = [call for call in calls if "pull" in call]
        self.assertEqual(len(pulls), 1)
        self.assertIn("--profile", pulls[0])
        self.assertIn("trivy", pulls[0])
        self.assertEqual(pulls[0][-1], "mui-trivy")
        ups = [call for call in calls if "up" in call and "--help" not in call]
        self.assertEqual(len(ups), 1)
        self.assertEqual(ups[0][-1], "mui-trivy")
        self.assertIn("--wait-timeout", ups[0])
        self.assertEqual(ups[0][ups[0].index("--wait-timeout") + 1], "900")
        self.assertNotIn("mui-service", ups[0])
        self.assertNotIn("mui-web", ups[0])
        self.assertTrue(any("exec" in call and "mui-trivy" in call and call[-1] == "http://127.0.0.1:4954/healthz"
                            for call in calls))
        self.assertFalse(any("exec" in call and "mui-web" in call for call in calls))

    def test_trivy_only_works_with_backend_compose_overlay(self):
        self.config.write_text("SSH_HOST=test-target\nREMOTE_DIR=" + shlex.quote(str(self.remote)) +
                               '\nCOMPOSE_PROJECT=mui\nCOMPOSE_FILES="compose.yaml compose.backend.yaml"\n')
        self.initialize()
        self.log.unlink()
        self.run_publish("--service", "trivy")
        ups = [call for call in self.calls() if "up" in call and "--help" not in call]
        self.assertEqual(len(ups), 1)
        self.assertEqual(ups[0][-1], "mui-trivy")
        self.assertTrue(any(arg.endswith("compose.backend.yaml") for arg in ups[0]))

    def test_all_with_trivy_pulls_trivy_and_builds_panel(self):
        with self.config.open("a") as stream:
            stream.write("WITH_TRIVY=1\n")
        self.run_publish("--init-env", str(self.production))
        calls = self.calls()
        builds = [call for call in calls if "build" in call]
        self.assertEqual(builds[-1][-2:], ["mui-service", "mui-web"])
        self.assertNotIn("mui-trivy", builds[-1])
        pulls = [call for call in calls if "pull" in call]
        self.assertEqual(pulls[-1][-1], "mui-trivy")
        self.assertTrue(any("exec" in call and "mui-trivy" in call and call[-1] == "http://127.0.0.1:4954/healthz"
                            for call in calls))
        self.assertTrue(any("exec" in call and "mui-web" in call and call[-1] == "http://127.0.0.1:8086/healthz"
                            for call in calls))

    def test_frontend_and_backend_never_touch_trivy_even_with_with_trivy_set(self):
        with self.config.open("a") as stream:
            stream.write("WITH_TRIVY=1\n")
        self.initialize()
        for svc in ("frontend", "backend"):
            with self.subTest(service=svc):
                self.log.unlink()
                self.run_publish("--service", svc)
                for call in self.calls():
                    self.assertNotIn("mui-trivy", call)
                    self.assertNotIn("trivy", call)

    def test_mismatched_trivy_image_refs_abort_before_ssh(self):
        self.agent_fixture()
        (self.base / "source/deploy/Mui.Dockerfile").write_text(
            "COPY --from=aquasec/trivy:0.77.0@sha256:" + ("1" * 64) + " /usr/local/bin/trivy /usr/local/bin/trivy\n"
        )
        result = self.run_publish("--init-env", str(self.production), ok=False)
        self.assertIn("Trivy 镜像引用不一致", result.stderr)
        self.assertFalse(self.calls())

    def test_unpinned_trivy_image_ref_aborts_before_ssh(self):
        self.agent_fixture()
        for bad in ("aquasec/trivy:latest", "aquasec/trivy:0.77.0", "aquasec/trivy:latest@sha256:" + ("0" * 64)):
            with self.subTest(ref=bad):
                (self.base / "source/deploy/compose.yaml").write_text(f"services:\n  mui-trivy:\n    image: {bad}\n")
                (self.base / "source/deploy/Mui.Dockerfile").write_text(f"COPY --from={bad} /usr/local/bin/trivy /usr/local/bin/trivy\n")
                result = self.run_publish("--init-env", str(self.production), ok=False)
                self.assertIn("非 latest 版本号与 sha256 摘要", result.stderr)
                self.assertFalse(self.calls())

    def test_trivy_outbound_self_check_warns_without_failing_deploy(self):
        self.initialize()
        self.log.unlink()
        self.env["PUBLISH_MOCK_FAIL"] = "trivy_outbound"
        result = self.run_publish("--service", "trivy")
        self.assertIn("发布成功", result.stdout)
        self.assertIn("出网自检失败", result.stderr)
        self.assertIn("MUI_TRIVY_SUBNET=172.19.0.0/16", result.stderr)

    def test_trivy_network_subnet_default_and_override_in_rendered_compose(self):
        real_docker = shutil.which("docker")
        if not real_docker:
            self.skipTest("docker CLI not installed")
        compose_path = ROOT / "deploy/compose.yaml"
        base_env_text = (ROOT / "deploy/.env.example").read_text()
        offline_env = dict(os.environ, DOCKER_HOST="unix:///nonexistent-mui-test")

        # 1. Default subnet when MUI_TRIVY_SUBNET is unset.
        default_env_file = self.base / "default.env"
        default_env_file.write_text(base_env_text)
        res_default = subprocess.run(
            [real_docker, "compose", "--env-file", str(default_env_file), "-f", str(compose_path),
             "--profile", "trivy", "config", "--format", "json"],
            cwd=ROOT, env=offline_env, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(res_default.returncode, 0, res_default.stderr)
        rendered_default = json.loads(res_default.stdout)
        ipam_default = rendered_default["networks"]["mui-trivy"]["ipam"]["config"]
        self.assertEqual(len(ipam_default), 1)
        self.assertEqual(ipam_default[0]["subnet"], "172.19.0.0/16")
        self.assertNotIn("gateway", ipam_default[0])

        # 2. Custom subnet when MUI_TRIVY_SUBNET is set.
        custom_env_file = self.base / "custom.env"
        custom_env_file.write_text(base_env_text + "\nMUI_TRIVY_SUBNET=10.89.0.0/24\n")
        res_custom = subprocess.run(
            [real_docker, "compose", "--env-file", str(custom_env_file), "-f", str(compose_path),
             "--profile", "trivy", "config", "--format", "json"],
            cwd=ROOT, env=offline_env, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(res_custom.returncode, 0, res_custom.stderr)
        rendered_custom = json.loads(res_custom.stdout)
        ipam_custom = rendered_custom["networks"]["mui-trivy"]["ipam"]["config"]
        self.assertEqual(len(ipam_custom), 1)
        self.assertEqual(ipam_custom[0]["subnet"], "10.89.0.0/24")
        self.assertNotIn("gateway", ipam_custom[0])

    # ── Agent release version automation tests ───────────────────────────────

    def init_with_agent_env(self, version="0.6.39", extra_env=""):
        self.production.write_text(
            "# Production config\n"
            "MUI_SECRET=must-stay-secret\n"
            "MUI_DB_PASSWORD=another-secret\n"
            f"MUI_AGENT_RELEASE_VERSION={version}\n"
            "MUI_TRIVY_TOKEN=" + ("a" * 64) + "\n"
            + extra_env
        )
        return self.initialize()

    def test_agent_version_parsed_from_version_go_and_overridden_by_flag(self):
        source = self.agent_fixture(version="0.6.40")
        self.init_with_agent_env("0.6.39")
        self.clear_logs()

        # 1. Parsed automatically from internal/agent/version.go (0.6.40).
        result = self.run_publish("--service", "backend", "--with-agent")
        self.assertIn("面板 Agent 发布版本：0.6.40（已生效）", result.stdout)
        self.assertIn("MUI_AGENT_RELEASE_VERSION=0.6.40\n", (self.remote / "deploy/.env").read_text())

        # 2. Overridden explicitly via --agent-version 0.6.41 while version.go stays 0.6.40.
        self.write_agent_binaries(source, version="0.6.40", release_version="0.6.41", update_version_go=False)
        self.clear_logs()
        result2 = self.run_publish("--service", "backend", "--with-agent", "--agent-version", "0.6.41")
        self.assertIn("面板 Agent 发布版本：0.6.41（已生效）", result2.stdout)
        self.assertIn("MUI_AGENT_RELEASE_VERSION=0.6.41\n", (self.remote / "deploy/.env").read_text())

        # 3. --agent-version without --with-agent is rejected before SSH.
        self.clear_logs()
        result3 = self.run_publish("--service", "backend", "--agent-version", "0.6.41", ok=False)
        self.assertIn("--agent-version 只能与 --with-agent 一起使用", result3.stderr)
        self.assertFalse(self.ssh_calls())

    def test_invalid_agent_version_format_aborts_before_remote(self):
        source = self.agent_fixture(version="0.6.40")
        previous = self.init_with_agent_env("0.6.39")
        before_env = (self.remote / "deploy/.env").read_bytes()
        for bad in ("v0.6.40", "0.6", "0.6.40-rc1", "0.6.40.1", "abc"):
            with self.subTest(bad=bad):
                self.clear_logs()
                result = self.run_publish("--service", "backend", "--with-agent", "--agent-version", bad, ok=False)
                self.assertIn("无效的 Agent 版本号", result.stderr)
                self.assertFalse(self.ssh_calls())
                self.assertFalse(self.calls())
                self.assertEqual((self.remote / "deploy/.env").read_bytes(), before_env)
                self.assertEqual((self.remote / "current").resolve(), previous)
        # Also invalid version inside internal/agent/version.go.
        (source / "internal/agent/version.go").write_text('package agent\nvar Version = "v0.6.40"\n')
        self.clear_logs()
        result = self.run_publish("--service", "backend", "--with-agent", ok=False)
        self.assertIn("无效的 Agent 版本号", result.stderr)
        self.assertFalse(self.ssh_calls())

    def test_local_binary_version_mismatch_aborts_before_remote(self):
        for mismatched_arch in ("amd64", "arm64"):
            with self.subTest(arch=mismatched_arch):
                source = self.agent_fixture(version="0.6.40", binary_versions={mismatched_arch: "0.6.39"})
                if not (self.remote / "deploy/.env").exists():
                    previous = self.init_with_agent_env("0.6.39")
                else:
                    previous = (self.remote / "current").resolve()
                before_env = (self.remote / "deploy/.env").read_bytes()
                self.clear_logs()
                result = self.run_publish("--service", "backend", "--with-agent", ok=False)
                self.assertIn(f"bin/{mismatched_arch}/mui-agent 内嵌版本号与目标版本 0.6.40 不一致", result.stderr)
                self.assertFalse(self.ssh_calls())
                self.assertFalse(self.calls())
                self.assertEqual((self.remote / "deploy/.env").read_bytes(), before_env)
                self.assertEqual((self.remote / "current").resolve(), previous)
                # Ensure source reference used.
                self.assertTrue((source / "bin" / mismatched_arch / "mui-agent").is_file())

    def test_github_release_missing_draft_prerelease_or_checksum_mismatch_aborts_before_remote(self):
        cases = [
            ("missing", {"gh_missing": True}, "不存在或无法访问"),
            ("draft", {"gh_draft": True}, "草稿"),
            ("prerelease", {"gh_prerelease": True}, "预发布"),
            ("bad_amd64_sum", {"gh_bad_sum_arch": "amd64"}, "SHA256SUMS 内容不一致"),
            ("bad_arm64_sum", {"gh_bad_sum_arch": "arm64"}, "SHA256SUMS 内容不一致"),
        ]
        source = self.agent_fixture(version="0.6.40")
        previous = self.init_with_agent_env("0.6.39")
        before_env = (self.remote / "deploy/.env").read_bytes()
        for label, kwargs, expected_err in cases:
            with self.subTest(case=label):
                self.write_agent_binaries(source, version="0.6.40", **kwargs)
                self.clear_logs()
                result = self.run_publish("--service", "backend", "--with-agent", ok=False)
                self.assertIn(expected_err, result.stderr)
                self.assertFalse(self.ssh_calls())
                self.assertFalse(self.calls())
                self.assertEqual((self.remote / "deploy/.env").read_bytes(), before_env)
                self.assertEqual((self.remote / "current").resolve(), previous)

    def test_agent_downgrade_rejected_unless_allowed(self):
        self.agent_fixture(version="0.6.39")
        previous = self.init_with_agent_env("0.6.40")
        before_env = (self.remote / "deploy/.env").read_bytes()
        self.clear_logs()

        # Without --allow-agent-downgrade: fails before touching remote.
        result = self.run_publish("--service", "backend", "--with-agent", ok=False)
        self.assertIn("低于远程当前版本（0.6.40）", result.stderr)
        self.assertFalse(self.calls())
        self.assertEqual((self.remote / "deploy/.env").read_bytes(), before_env)
        self.assertEqual(list((self.remote / "deploy").glob(".env.bak.*")), [])
        self.assertEqual((self.remote / "current").resolve(), previous)

        # --allow-agent-downgrade without --with-agent is rejected before SSH.
        self.clear_logs()
        result_bad = self.run_publish("--service", "backend", "--allow-agent-downgrade", ok=False)
        self.assertIn("--allow-agent-downgrade 只能与 --with-agent 一起使用", result_bad.stderr)
        self.assertFalse(self.ssh_calls())

        # With --allow-agent-downgrade: succeeds and updates .env to 0.6.39.
        self.clear_logs()
        result_ok = self.run_publish("--service", "backend", "--with-agent", "--allow-agent-downgrade")
        self.assertIn("已指定 --allow-agent-downgrade", result_ok.stderr)
        self.assertIn("面板 Agent 发布版本：0.6.39（已生效）", result_ok.stdout)
        self.assertIn("MUI_AGENT_RELEASE_VERSION=0.6.39\n", (self.remote / "deploy/.env").read_text())

    def test_same_agent_version_is_idempotent(self):
        self.agent_fixture(version="0.6.40")
        self.init_with_agent_env("0.6.40")
        before_env = (self.remote / "deploy/.env").read_bytes()
        self.clear_logs()
        result = self.run_publish("--service", "backend", "--with-agent")
        self.assertIn("版本未变化", result.stdout)
        self.assertIn("面板 Agent 发布版本：0.6.40（已生效）", result.stdout)
        self.assertEqual((self.remote / "deploy/.env").read_bytes(), before_env)

    def test_remote_env_updates_only_agent_version_preserves_bytes_mode_and_prunes_backups(self):
        source = self.agent_fixture(version="0.6.39")
        original = (
            "# Header comment with UTF-8 中文注释\n"
            "\n"
            "MUI_SECRET=must-stay-secret\n"
            "# Keep this comment and ordering intact\n"
            "MUI_DB_DSN=postgres://mui:another-secret@db:5432/mui?sslmode=disable\n"
            "MUI_AGENT_RELEASE_VERSION=0.6.38\n"
            "MUI_TRIVY_TOKEN=" + ("b" * 64) + "\n"
            "MUI_EXTRA_QUOTED=\"keep = spaces and # hash\"\n"
        )
        self.production.write_text(original)
        self.initialize()

        for ver in ("0.6.39", "0.6.40", "0.6.41", "0.6.42", "0.6.43", "0.6.44"):
            self.write_agent_binaries(source, version=ver)
            self.run_publish("--service", "backend", "--with-agent")

        remote_env = self.remote / "deploy/.env"
        expected = original.replace("MUI_AGENT_RELEASE_VERSION=0.6.38", "MUI_AGENT_RELEASE_VERSION=0.6.44")
        self.assertEqual(remote_env.read_bytes(), expected.encode())
        self.assertEqual(stat.S_IMODE(remote_env.stat().st_mode), 0o600)

        backups = sorted((self.remote / "deploy").glob(".env.bak.*"))
        self.assertEqual(len(backups), 5, [b.name for b in backups])
        for bak in backups:
            self.assertEqual(stat.S_IMODE(bak.stat().st_mode), 0o600)
        backup_versions = [
            re.search(r"^MUI_AGENT_RELEASE_VERSION=(.+)$", b.read_text(), re.M).group(1)
            for b in backups
        ]
        # 6 updates backed up 0.6.38..0.6.43; oldest (0.6.38) must be pruned, 0.6.39..0.6.43 kept.
        self.assertEqual(backup_versions, ["0.6.39", "0.6.40", "0.6.41", "0.6.42", "0.6.43"])

    def test_remote_env_without_agent_release_key_skips_update_with_warning(self):
        self.agent_fixture(version="0.6.40")
        self.initialize()
        before_env = (self.remote / "deploy/.env").read_bytes()
        self.assertNotIn(b"MUI_AGENT_RELEASE_VERSION", before_env)
        self.clear_logs()

        result = self.run_publish("--service", "backend", "--with-agent")
        self.assertIn("远程未启用 GitHub Release 分发，跳过版本更新", result.stderr)
        self.assertIn("发布成功", result.stdout)
        self.assertEqual((self.remote / "deploy/.env").read_bytes(), before_env)
        self.assertEqual(list((self.remote / "deploy").glob(".env.bak.*")), [])
        self.assertFalse(any(call and call[0] == "inspect" for call in self.calls()))

    def test_post_deploy_container_env_mismatch_rolls_back_env(self):
        self.agent_fixture(version="0.6.40")
        original = (
            "# Keep header\n"
            "MUI_SECRET=must-stay-secret\n"
            "MUI_DB_PASSWORD=another-secret\n"
            "MUI_AGENT_RELEASE_VERSION=\"0.6.39\" # pinned\n"
            "MUI_TRIVY_TOKEN=" + ("a" * 64) + "\n"
        )
        self.production.write_text(original)
        previous = self.initialize()
        before_env = (self.remote / "deploy/.env").read_bytes()
        self.clear_logs()
        self.env["PUBLISH_MOCK_INSPECT_AGENT_VERSION"] = "0.6.39"
        result = self.run_publish("--service", "backend", "--with-agent", ok=False)
        self.assertIn("与目标版本 0.6.40 不一致", result.stderr)
        self.assertIn("已回滚 .env；请排查 Compose 为什么没有重建 mui-service 后重新运行 publish.sh", result.stderr)
        self.assertNotIn("up -d --no-deps --no-build mui-service", result.stderr)
        self.assertEqual((result.stdout + result.stderr).count("已回滚"), 1)
        self.assertNotIn("发布成功", result.stdout)
        self.assertEqual((self.remote / "current").resolve(), previous)
        remote_env = self.remote / "deploy/.env"
        self.assertEqual(remote_env.read_bytes(), before_env)
        self.assertEqual(stat.S_IMODE(remote_env.stat().st_mode), 0o600)

    def test_rollback_on_build_failure_restores_exact_original_line_and_mode(self):
        self.agent_fixture(version="0.6.40")
        original = (
            "# UTF-8 中文注释\n"
            "MUI_SECRET=must-stay-secret\n"
            "MUI_DB_PASSWORD=another-secret\n"
            "  MUI_AGENT_RELEASE_VERSION=\"0.6.39\" # keep \\n quote & comment\n"
            "MUI_TRIVY_TOKEN=" + ("c" * 64) + "\n"
            "MUI_TAIL=keep-me\n"
        )
        self.production.write_text(original)
        previous = self.initialize()
        before_env = (self.remote / "deploy/.env").read_bytes()
        self.clear_logs()
        self.env["PUBLISH_MOCK_FAIL"] = "build"
        self.env["PUBLISH_MOCK_INSPECT_AGENT_VERSION"] = "0.6.39"
        result = self.run_publish("--service", "backend", "--with-agent", ok=False)
        remote_env = self.remote / "deploy/.env"
        self.assertEqual(remote_env.read_bytes(), before_env)
        self.assertEqual(stat.S_IMODE(remote_env.stat().st_mode), 0o600)
        self.assertIn("已回滚 .env 中 MUI_AGENT_RELEASE_VERSION（容器当前为「0.6.39」）", result.stderr)
        backups = list((self.remote / "deploy").glob(".env.bak.*"))
        self.assertEqual(len(backups), 1)
        self.assertIn(str(backups[0]), result.stderr)
        self.assertEqual((self.remote / "current").resolve(), previous)

    def test_up_failure_keeps_new_env_when_container_already_runs_new_version(self):
        self.agent_fixture(version="0.6.40")
        previous = self.init_with_agent_env("0.6.39")
        self.clear_logs()
        self.env["PUBLISH_MOCK_FAIL"] = "up"
        self.env["PUBLISH_MOCK_INSPECT_AGENT_VERSION"] = "0.6.40"
        result = self.run_publish("--service", "backend", "--with-agent", ok=False)
        self.assertIn("容器已使用 MUI_AGENT_RELEASE_VERSION=0.6.40，保留 .env 新值", result.stderr)
        self.assertNotIn("已回滚", result.stdout + result.stderr)
        self.assertIn("MUI_AGENT_RELEASE_VERSION=0.6.40\n", (self.remote / "deploy/.env").read_text())
        self.assertEqual((self.remote / "current").resolve(), previous)

    def test_up_failure_rolls_back_env_when_container_still_runs_old_version(self):
        self.agent_fixture(version="0.6.40")
        previous = self.init_with_agent_env("0.6.39")
        before_env = (self.remote / "deploy/.env").read_bytes()
        self.clear_logs()
        self.env["PUBLISH_MOCK_FAIL"] = "up"
        self.env["PUBLISH_MOCK_INSPECT_AGENT_VERSION"] = "0.6.39"
        result = self.run_publish("--service", "backend", "--with-agent", ok=False)
        self.assertIn("已回滚 .env 中 MUI_AGENT_RELEASE_VERSION（容器当前为「0.6.39」）", result.stderr)
        self.assertNotIn("保留 .env 新值", result.stdout + result.stderr)
        self.assertEqual((self.remote / "deploy/.env").read_bytes(), before_env)
        self.assertEqual(stat.S_IMODE((self.remote / "deploy/.env").stat().st_mode), 0o600)
        self.assertEqual((self.remote / "current").resolve(), previous)

    def test_rollback_when_container_does_not_exist(self):
        self.agent_fixture(version="0.6.40")
        self.init_with_agent_env("0.6.39")
        before_env = (self.remote / "deploy/.env").read_bytes()
        self.clear_logs()
        self.env["PUBLISH_MOCK_FAIL"] = "build"
        self.env["PUBLISH_MOCK_INSPECT_FAIL"] = "1"
        result = self.run_publish("--service", "backend", "--with-agent", ok=False)
        self.assertIn("已回滚 .env 中 MUI_AGENT_RELEASE_VERSION（容器当前为「」）", result.stderr)
        self.assertNotIn("No such object", result.stderr)
        self.assertEqual((self.remote / "deploy/.env").read_bytes(), before_env)
        self.assertEqual(stat.S_IMODE((self.remote / "deploy/.env").stat().st_mode), 0o600)

    def test_success_path_keeps_new_env_with_no_rollback_output(self):
        self.agent_fixture(version="0.6.40")
        self.init_with_agent_env("0.6.39")
        self.clear_logs()
        result = self.run_publish("--service", "backend", "--with-agent")
        self.assertIn("面板 Agent 发布版本：0.6.40（已生效）", result.stdout)
        self.assertIn("MUI_AGENT_RELEASE_VERSION=0.6.40\n", (self.remote / "deploy/.env").read_text())
        combined = result.stdout + result.stderr
        self.assertNotIn("已回滚", combined)
        self.assertNotIn("保留 .env 新值", combined)

    def test_rollback_preserves_auto_generated_trivy_token_in_same_run(self):
        self.agent_fixture(version="0.6.40")
        self.production.write_text(
            "MUI_SECRET=must-stay-secret\n"
            "MUI_DB_PASSWORD=another-secret\n"
            "MUI_AGENT_RELEASE_VERSION=\"0.6.39\" # init\n"
        )
        self.env["PUBLISH_MOCK_FAIL"] = "build"
        self.env["PUBLISH_MOCK_INSPECT_FAIL"] = "1"
        result = self.run_publish("--init-env", str(self.production), "--service", "backend", "--with-agent", ok=False)
        self.assertIn("已回滚", result.stderr)
        remote_env = self.remote / "deploy/.env"
        remote_text = remote_env.read_text()
        self.assertIn("MUI_AGENT_RELEASE_VERSION=\"0.6.39\" # init\n", remote_text)
        token_match = re.search(r"^MUI_TRIVY_TOKEN=([0-9a-f]{64})$", remote_text, re.M)
        self.assertIsNotNone(token_match, remote_text)
        self.assertNotIn(token_match.group(1), result.stdout + result.stderr)
        self.assertEqual(stat.S_IMODE(remote_env.stat().st_mode), 0o600)

    def test_rollback_runs_exactly_once_when_err_and_exit_both_fire(self):
        self.agent_fixture(version="0.6.40")
        self.init_with_agent_env("0.6.39")
        self.clear_logs()
        self.env["PUBLISH_MOCK_FAIL"] = "build"
        self.env["PUBLISH_MOCK_INSPECT_AGENT_VERSION"] = "0.6.39"
        result = self.run_publish("--service", "backend", "--with-agent", ok=False)
        err_pos = result.stderr.find("发布未完成，current 未切换")
        rb_pos = result.stderr.find("已回滚")
        self.assertNotEqual(err_pos, -1, result.stderr)
        self.assertNotEqual(rb_pos, -1, result.stderr)
        self.assertLess(err_pos, rb_pos, result.stderr)
        self.assertEqual((result.stdout + result.stderr).count("已回滚"), 1, result.stderr)

    def test_rollback_write_failure_prints_manual_recovery_without_infinite_loop(self):
        self.agent_fixture(version="0.6.40")
        self.init_with_agent_env("0.6.39")
        self.clear_logs()
        self.env["PUBLISH_MOCK_FAIL"] = "build"
        self.env["PUBLISH_MOCK_INSPECT_AGENT_VERSION"] = "0.6.39"
        self.env["PUBLISH_MOCK_ROLLBACK_FAIL"] = "1"
        result = subprocess.run(
            ["bash", str(self.script), "--config", str(self.config), "--service", "backend", "--with-agent"],
            cwd=ROOT, env=self.env, capture_output=True, text=True, timeout=15,
        )
        self.assertNotEqual(result.returncode, 0)
        combined = result.stdout + result.stderr
        self.assertNotIn("must-stay-secret", combined)
        self.assertNotIn("another-secret", combined)
        self.assertNotIn("已回滚", combined)
        self.assertIn("自动回滚", result.stderr)
        self.assertIn("失败", result.stderr)
        backups = list((self.remote / "deploy").glob(".env.bak.*"))
        self.assertEqual(len(backups), 1)
        self.assertIn(f"install -m 600 {backups[0]} {self.remote}/deploy/.env", result.stderr)
        self.assertIn("docker compose --project-name mui --env-file", result.stderr)
        self.assertIn("up -d --no-deps --no-build mui-service", result.stderr)
        # Leftover rollback temp files must be cleaned up.
        self.assertEqual(list((self.remote / "deploy").glob(".env.rollback.*")), [])

    def test_agent_publish_output_never_leaks_env_secrets(self):
        self.agent_fixture(version="0.6.40")
        fake_db_pw = "fake-db-pass-987654"
        fake_secret = "fake-mui-secret-123456"
        fake_trivy = "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f"
        self.production.write_text(
            f"MUI_SECRET={fake_secret}\n"
            f"MUI_DB_PASSWORD={fake_db_pw}\n"
            f"MUI_TRIVY_TOKEN={fake_trivy}\n"
            "MUI_AGENT_RELEASE_VERSION=0.6.39\n"
        )
        self.initialize()

        # 1. Success path.
        res_ok = self.run_publish("--service", "backend", "--with-agent")
        combined_ok = res_ok.stdout + res_ok.stderr
        for secret in (fake_db_pw, fake_secret, fake_trivy):
            self.assertNotIn(secret, combined_ok)

        # 2. Failure path during post-deploy inspect.
        self.env["PUBLISH_MOCK_INSPECT_AGENT_VERSION"] = "0.6.39"
        res_fail = self.run_publish("--service", "backend", "--with-agent", ok=False)
        combined_fail = res_fail.stdout + res_fail.stderr
        for secret in (fake_db_pw, fake_secret, fake_trivy):
            self.assertNotIn(secret, combined_fail)


if __name__ == "__main__":
    unittest.main(verbosity=2)
