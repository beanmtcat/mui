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
        self.env = dict(os.environ, PATH=str(self.mock) + os.pathsep + os.environ["PATH"],
                        PUBLISH_MOCK_LOG=str(self.log))
        self.script = SCRIPT
        self.config = self.base / "publish.env"
        self.config.write_text("SSH_HOST=test-target\nREMOTE_DIR=" + shlex.quote(str(self.remote)) +
                               "\nCOMPOSE_PROJECT=mui\nCOMPOSE_FILES=compose.yaml\n")
        self.production = self.base / "production.env"
        self.production.write_text("MUI_SECRET=must-stay-secret\nMUI_DB_PASSWORD=another-secret\n")
        self.command("ssh", r'''
import os, subprocess, sys
args = sys.argv[1:]
while args and args[0].startswith('-'):
    option = args.pop(0)
    if option in ('-p','-o','-i'): args.pop(0)
assert args.pop(0) == 'test-target', args
raise SystemExit(subprocess.call(['bash','-c',args[0]]))
''')
        self.command("docker", r'''
import json, os, sys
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
if args and args[0] == 'compose':
    # Compose exec forwards stdin even with -T. Simulate that behavior so
    # the health check cannot swallow the rest of the remote Bash program.
    if 'exec' in args: sys.stdin.read()
    if 'exec' in args and failure == 'trivy_outbound' and 'mirror.gcr.io' in ' '.join(args):
        raise SystemExit(1)
    for step in ('build','up','exec'):
        if step in args and failure == step: raise SystemExit(27)
    if '--print' in args: print('{"target": {}}')
    if 'ps' in args: print('mui-service healthy; mui-web healthy')
''')
        # Linux deployment utilities are mocked only for their platform details.
        # flock is not used to claim concurrency coverage in these offline tests.
        self.command("flock", "raise SystemExit(0)\n")
        self.command("mv", r'''
import os, subprocess, sys
args = sys.argv[1:]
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

    def agent_fixture(self, corrupt=False):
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
        artifacts = source / "bin/amd64"
        artifacts.mkdir(parents=True)
        manifest = []
        for name in ("mui-agent", "sing-box"):
            payload = name.encode()
            (artifacts / name).write_bytes(payload)
            manifest.append(hashlib.sha256(payload).hexdigest() + "  " + name)
        (artifacts / "SHA256SUMS").write_text("\n".join(manifest) + "\n")
        (artifacts / "release.key").write_text("never-upload-this-key")
        if corrupt:
            (artifacts / "mui-agent").write_text("wrong checksum")
        self.command("sha256sum", r'''
import hashlib, pathlib
for line in pathlib.Path('SHA256SUMS').read_text().splitlines():
    digest, name = line.split()
    if hashlib.sha256(pathlib.Path(name).read_bytes()).hexdigest() != digest: raise SystemExit(1)
''')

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
