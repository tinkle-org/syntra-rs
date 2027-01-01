"""Release automation must preserve merge events and publication gates."""

import json
from pathlib import Path
import os
import subprocess
import tempfile
import tomllib
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
CANONICAL_MAIN = "github.repository == 'tinkle-org/syntra-rs' && github.ref == 'refs/heads/main'"


class ReleaseWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # BaseLoader keeps GitHub's `on` key and scalar spellings intact.
        cls.workflow = yaml.load(
            (ROOT / ".github/workflows/release-plz.yml").read_text(), Loader=yaml.BaseLoader)
        cls.config = tomllib.loads((ROOT / "release-plz.toml").read_text())

    def test_merge_events_are_not_replaced_by_workflow_concurrency(self):
        self.assertEqual(self.workflow["on"]["push"], {"branches": ["main"]})
        self.assertNotIn("concurrency", self.workflow)
        jobs = self.workflow["jobs"]
        self.assertEqual(jobs["release-plz-release"]["concurrency"], {
            "group": "publish-${{ needs.validate-release.outputs.release_commit }}",
            "cancel-in-progress": "false",
        })
        self.assertEqual(jobs["release-plz-pr"]["concurrency"]["cancel-in-progress"], "false")

    def test_publication_requires_validation_without_oidc_permissions(self):
        jobs = self.workflow["jobs"]
        release = jobs["release-plz-release"]
        self.assertEqual(release["needs"], ["release-source", "ci", "codeql", "integration", "benchmarks", "validate-release"])
        self.assertEqual(release["environment"], "crates-io-publish")
        self.assertIn("success()", release["if"])
        self.assertIn("needs.validate-release.outputs.release_commit == needs.release-source.outputs.release_commit", release["if"])
        self.assertEqual(jobs["release-source"]["if"], CANONICAL_MAIN)
        self.assertEqual(jobs["release-source"]["permissions"], {
            "contents": "read", "pull-requests": "read",
        })
        validation = jobs["validate-release"]
        self.assertEqual(validation["needs"], ["release-source"])
        self.assertEqual(validation["if"], "needs.release-source.outputs.release_commit != ''")
        for job in jobs.values():
            self.assertNotIn("id-token", job.get("permissions", {}))
        self.assertEqual(self.workflow["permissions"], {"contents": "read"})

    def test_rc_publication_retains_verification_and_release_pr_gate(self):
        config = self.config["workspace"]
        self.assertFalse(config["release_always"])
        self.assertFalse(config["publish_no_verify"])
        self.assertFalse(config["publish_all_features"])
        self.assertFalse(config["publish_allow_dirty"])
        self.assertEqual(config["git_release_type"], "auto")
        self.assertTrue(config["git_release_enable"])
        self.assertTrue(config["git_tag_enable"])

    def test_both_release_jobs_use_only_the_builtin_github_token(self):
        for job, command in (
            ("release-plz-pr", "release-pr"),
            ("release-plz-release", "release"),
        ):
            steps = self.workflow["jobs"][job]["steps"]
            action, = [step for step in steps if step.get("with", {}).get("command") == command]
            self.assertEqual(action["env"]["GITHUB_TOKEN"], "${{ secrets.GITHUB_TOKEN }}")
            expected = {"GITHUB_TOKEN"}
            if command == "release":
                expected.add("CARGO_REGISTRY_TOKEN")
                self.assertEqual(action["env"]["CARGO_REGISTRY_TOKEN"], "${{ secrets.CARGO_REGISTRY_TOKEN }}")
            self.assertEqual(set(action["env"]), expected)
        for path in (ROOT / ".github/workflows").glob("*.yml"):
            # Comments may document the prohibition, but no parsed workflow
            # field may introduce this credential (including checkout inputs).
            workflow = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
            self.assertNotIn("RELEASE_PLZ_TOKEN", str(workflow), str(path))

    def test_registry_secret_is_scoped_only_to_the_publication_step(self):
        workflow = yaml.load(
            (ROOT / ".github/workflows/release-plz.yml").read_text(), Loader=yaml.BaseLoader)
        release = workflow["jobs"]["release-plz-release"]
        action, = [step for step in release["steps"] if step.get("with", {}).get("command") == "release"]
        del action["env"]["CARGO_REGISTRY_TOKEN"]
        self.assertNotIn("CARGO_REGISTRY_TOKEN", str(workflow))

    def test_release_bump_refreshes_the_separate_fuzz_lock(self):
        steps = self.workflow["jobs"]["release-plz-pr"]["steps"]
        action, = [s for s in steps if s.get("with", {}).get("command") == "release-pr"]
        sync, = [s for s in steps if "fuzz/Cargo.lock" in s.get("run", "")]
        self.assertLess(steps.index(action), steps.index(sync))
        self.assertEqual(sync["if"], f"steps.{action['id']}.outputs.prs_created == 'true'")
        update, fetch = [line.split() for line in sync["run"].splitlines() if line.startswith("cargo ")]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("core", "fuzz"):
                (root / name / "src").mkdir(parents=True)
                (root / name / "src/lib.rs").touch()
                (root / name / "Cargo.toml").write_text(
                    f'[package]\nname = "{name}"\nversion = "1.0.0-rc.1"\nedition = "2021"\n'
                    + ('[workspace]\n[dependencies]\ncore = { path = "../core" }\n' if name == "fuzz" else ''))
            def cargo(args, check=True):
                return subprocess.run([*args, "--offline"], cwd=root, capture_output=True, check=check)

            cargo(update)
            lock = root / "fuzz/Cargo.lock"
            before = lock.read_text()
            manifest = root / "core/Cargo.toml"
            manifest.write_text(manifest.read_text().replace("rc.1", "rc.2"))
            self.assertNotEqual(cargo(fetch, check=False).returncode, 0)
            cargo(update)
            cargo(fetch)
            expected = before.replace('name = "core"\nversion = "1.0.0-rc.1"', 'name = "core"\nversion = "1.0.0-rc.2"')
            self.assertNotEqual(expected, before)
            self.assertEqual(lock.read_text(), expected)
            cargo(update)
            self.assertEqual(lock.read_text(), expected)

    def test_fuzz_lock_sync_parses_release_output_only_when_it_runs(self):
        steps = self.workflow["jobs"]["release-plz-pr"]["steps"]
        sync, = [s for s in steps if "fuzz/Cargo.lock" in s.get("run", "")]
        # The action leaves its outputs empty on failure. Keep parsing out of
        # step environment expressions, which GitHub can evaluate even on skip.
        self.assertEqual(sync["env"]["RELEASE_PR"], "${{ steps.release-pr.outputs.pr }}")
        parse = sync["run"].splitlines()[0] + '\nprintf "%s\\n" "$branch"'
        for value, expected in (
            ('{"head_branch":"release-plz-fixture"}', "release-plz-fixture"),
            ("", None),
            ("{", None),
            ("{}", None),
            ('{"head_branch":"main"}', None),
        ):
            with self.subTest(value=value):
                result = subprocess.run(
                    ["bash", "-ec", parse], env=dict(os.environ, RELEASE_PR=value),
                    capture_output=True, text=True,
                )
                if expected is None:
                    self.assertNotEqual(result.returncode, 0)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), expected)

    def test_both_events_require_a_proven_release_commit_and_green_ci(self):
        dispatch = self.workflow["on"]["workflow_dispatch"]
        self.assertEqual(set(dispatch["inputs"]), {"release_commit"})
        self.assertEqual(dispatch["inputs"]["release_commit"]["required"], "true")
        self.assertEqual(dispatch["inputs"]["release_commit"]["type"], "string")
        jobs = self.workflow["jobs"]
        self.assertEqual(jobs["release-plz-pr"]["if"], "github.event_name == 'push' && needs.release-source.outputs.release_commit == ''")
        source_steps = jobs["release-source"]["steps"]
        proof = source_steps[1]
        self.assertNotIn("if", proof)
        self.assertEqual(proof["env"]["RELEASE_COMMIT"], "${{ inputs.release_commit }}")
        for guard in ('push) RELEASE_COMMIT=$GITHUB_SHA', 'workflow_dispatch)',
                      'git merge-base --is-ancestor "$commit" "$GITHUB_SHA"',
                      'git cat-file -e "$commit:.github/workflows/native-windows.yml"',
                      'git cat-file -e "$commit:crates/syntra-ffi/Cargo.toml"',
                      'git ls-tree --name-only "$commit" -- go',
                      'test -z "$go_tree"', 'git rev-parse --verify "${commit}^2"',
                      '.merged_at != null', '.base.ref == "main"',
                      '.merge_commit_sha == $sha', 'startswith("release-plz-")',
                      '.user.login == "github-actions[bot]"', '.head.repo.full_name == $repo'):
            self.assertIn(guard, proof["run"])
        steps = jobs["validate-release"]["steps"]
        self.assertEqual(jobs["validate-release"]["outputs"]["release_commit"],
                         f"${{{{ steps.{steps[1]['id']}.outputs.release_commit }}}}")
        self.assertEqual(steps[1]["env"]["RELEASE_COMMIT"], "${{ needs.release-source.outputs.release_commit }}")
        release_steps = jobs["release-plz-release"]["steps"]
        self.assertEqual(release_steps[1]["env"]["RELEASE_COMMIT"],
                         "${{ needs.validate-release.outputs.release_commit }}")
        self.assertNotIn("inputs.release_commit", str(release_steps))
        for name in ("ci", "codeql", "integration"):
            self.assertEqual(jobs[name]["needs"], ["release-source"])
            self.assertEqual(jobs[name]["uses"], f"./.github/workflows/{name}.yml")
            self.assertEqual(jobs[name]["with"]["release_commit"], "${{ needs.release-source.outputs.release_commit }}")
            self.assertNotIn("if", jobs[name])
        self.assertEqual(jobs["benchmarks"]["if"], "needs.release-source.outputs.run_benchmarks == 'true'")
        eligibility, = [step for step in steps if "buf.gen.yaml" in step.get("run", "")]
        self.assertNotIn("if", eligibility)
        setup, = [step for step in steps if step.get("uses", "").startswith("bufbuild/buf-setup-action@")]
        self.assertLess(steps.index(steps[1]), steps.index(eligibility))
        self.assertLess(steps.index(eligibility), steps.index(setup))
        for job_steps in (source_steps, steps, release_steps):
            checkout, = [step for step in job_steps if step.get("uses", "").startswith("actions/checkout@")]
            self.assertEqual(checkout, job_steps[0])
            self.assertEqual(checkout["with"], {
                "ref": "${{ github.sha }}", "fetch-depth": "0", "persist-credentials": "false",
            })
        for switch in (proof, steps[1], release_steps[1]):
            self.assertEqual(switch["shell"], "bash")
            self.assertNotIn("continue-on-error", switch)

    def test_release_selection_checks_out_only_the_proven_commit(self):
        jobs = self.workflow["jobs"]
        prove = jobs["release-source"]["steps"][1]["run"]
        validate = jobs["validate-release"]["steps"][1]["run"]
        publish = jobs["release-plz-release"]["steps"][1]["run"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=root, text=True,
                                               stderr=subprocess.PIPE).strip()

            def commit(message):
                git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-m", message)
                return git("rev-parse", "HEAD")

            git("init", "-b", "main")
            for path in (".github/workflows/native-windows.yml", "crates/syntra-ffi/Cargo.toml"):
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                (root / path).touch()
            git("add", ".")
            parent = commit("parent of release squash")
            release = commit("eligible historical release")
            snapshot = commit("dispatch snapshot")
            later = commit("main advanced after dispatch")
            git("update-ref", "refs/remotes/origin/main", later)
            output = root / "step-output"

            def metadata(sha):
                return {"merge_commit_sha": sha, "merged_at": "now", "number": 74, "user": {"login": "github-actions[bot]"},
                        "base": {"ref": "main", "repo": {"full_name": "owner/repo"}},
                        "head": {"sha": "a" * 40, "ref": "release-plz-fixture", "repo": {"full_name": "owner/repo"}}}

            def select(script, target, prs=None, event="workflow_dispatch", start=snapshot):
                git("switch", "--detach", start)
                output.write_text("")
                env = dict(os.environ, GITHUB_REF="refs/heads/main", GITHUB_SHA=start, GITHUB_EVENT_NAME=event,
                           GITHUB_REPOSITORY="owner/repo", GITHUB_OUTPUT=str(output),
                           RELEASE_COMMIT=target, BEFORE=git("rev-parse", f"{start}^"),
                           TEST_PRS=json.dumps([[metadata(release)] if prs is None else prs]))
                stub = '''gh() {
                    test "$4" = "repos/owner/repo/commits/$RELEASE_COMMIT/pulls" || return 1
                    printf '%s\\n' "$TEST_PRS"
                }
                '''
                result = subprocess.run(["bash", "-eo", "pipefail", "-c", stub + script],
                                        cwd=root, env=env, capture_output=True, text=True)
                return result, git("rev-parse", "HEAD"), output.read_text()

            result, head, selected = select(prove, release)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(head, snapshot)
            self.assertEqual(selected, f"release_commit={release}\nbase_commit={git('rev-parse', release + '^')}\nrun_benchmarks=true\n")
            result, head, automatic = select(prove, "ignored", event="push", start=release)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(head, release)
            self.assertEqual(automatic, selected)
            result, head, empty = select(prove, release, event="push")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(head, snapshot)
            self.assertEqual(empty, f"base_commit={release}\n")
            for script in (validate, publish):
                result, head, _ = select(script, release)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(head, release)

            benchmarks = yaml.load((ROOT / ".github/workflows/benchmarks.yml").read_text(), Loader=yaml.BaseLoader)
            benchmark_step = benchmarks["jobs"]["benches"]["steps"][1]
            self.assertEqual(benchmark_step["env"], {
                "CANDIDATE": "${{ inputs.commit }}", "BASELINE": "${{ inputs.base_commit }}",
            })
            git("switch", "--detach", snapshot)
            for ref, candidate, baseline, passes in (
                ("refs/pull/75/merge", release, parent, False),
                ("refs/heads/main", "main", parent, False),
                ("refs/heads/main", later, parent, False),
                ("refs/heads/main", release, later, False),
                ("refs/heads/main", release, snapshot, False),
                ("refs/heads/main", release, parent, True),
            ):
                with self.subTest(benchmark=(ref, candidate, baseline)):
                    env = dict(os.environ, GITHUB_REF=ref, GITHUB_SHA=snapshot,
                               CANDIDATE=candidate, BASELINE=baseline)
                    result = subprocess.run(["bash", "-eo", "pipefail", "-c", benchmark_step["run"]],
                                            cwd=root, env=env, capture_output=True, text=True)
                    if passes:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(git("-C", "new", "rev-parse", "HEAD"), release)
                        self.assertEqual(git("-C", "old", "rev-parse", "HEAD"), parent)
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertFalse((root / "new").exists())
                        self.assertFalse((root / "old").exists())
                    self.assertEqual(git("rev-parse", "HEAD"), snapshot)

            untrusted = metadata(release)
            untrusted["user"]["login"] = "contributor"
            ancestor = metadata(release)
            ancestor["head"]["sha"] = release
            for label, script, target, prs in (
                ("not a commit SHA", prove, "main", None),
                ("not in dispatch snapshot", prove, later, None),
                ("not a merged release PR", prove, release, []),
                ("not bot-authored", prove, release, [untrusted]),
                ("publisher could select the original PR head", prove, release, [ancestor]),
                ("ambiguous release PR", prove, release, [metadata(release)] * 2),
                ("missing validation output", publish, "", None),
                ("publication outside dispatch snapshot", publish, later, None),
            ):
                with self.subTest(label=label):
                    result, head, selected = select(script, target, prs)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(head, snapshot)
                    self.assertEqual(selected, "")

    def test_retry_target_must_supply_its_own_generation_inputs(self):
        steps = self.workflow["jobs"]["validate-release"]["steps"]
        guard, = [step["run"] for step in steps if "buf.gen.yaml" in step.get("run", "")]
        # Discover from the current modules, not the incomplete retry checkout or the guard's list.
        modules = yaml.safe_load((ROOT / "buf.yaml").read_text())["modules"]
        schemas = sorted(path.relative_to(ROOT) for module in modules
                         for path in (ROOT / module["path"]).rglob("*.proto"))
        self.assertTrue(schemas, "expected .proto inputs in the Buf modules")
        with tempfile.TemporaryDirectory() as target:
            inputs = [Path(target) / name for name in (
                *schemas, "buf.yaml", "buf.gen.yaml",
                "scripts/check-generated.py", "scripts/local_inputs.py",
                "crates/syntra-ffi/uniffi.toml", "scripts/uniffi-go/check.py",
                "scripts/uniffi-go/test_check.py", "scripts/uniffi-go/smoke_test.go",
            )]
            for path in inputs:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            subprocess.run(["bash", "-ec", guard], cwd=target, check=True)
            for path in inputs:
                with self.subTest(missing=path.name):
                    path.unlink()
                    result = subprocess.run(["bash", "-ec", guard], cwd=target, capture_output=True, text=True)
                    path.touch()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(path.relative_to(target).as_posix(), result.stderr)

    def test_validation_checks_local_contract_and_generated_sources_before_builds(self):
        validation = self.workflow["jobs"]["validate-release"]
        self.assertEqual(self.workflow["env"]["RUSTUP_TOOLCHAIN"], "1.89.0")
        steps = validation["steps"]
        runs = [step["run"] for step in steps if "run" in step]
        setup, = [step for step in steps if step.get("uses", "").startswith("bufbuild/buf-setup-action@")]
        self.assertRegex(setup["uses"], r"@[0-9a-f]{40}$")
        self.assertEqual(setup["with"]["version"], "1.59.0")
        drift, = [step for step in steps if "python3 scripts/check-generated.py" in step.get("run", "").splitlines()]
        self.assertEqual(drift["run"].splitlines(), [
            "python3 scripts/check-generated.py", "python3 -B scripts/conformance_evidence.py",
        ])
        self.assertLess(steps.index(setup), steps.index(drift))
        self.assertLess(steps.index(drift), next(i for i, step in enumerate(steps) if "cargo test" in step.get("run", "")))
        for gate in (setup, drift):
            self.assertNotIn("if", gate)
        checks = "\n".join(runs)
        for required in (
            "cargo test --locked\n", "cargo test --locked --workspace",
            "--features managed,proxy,tls-rustls,native-enrollment,http",
            "--features production", "--features test-fixture",
            "--target wasm32-unknown-unknown", "cargo audit --deny warnings",
            "cargo deny --locked check advisories licenses sources",
            "cargo build --locked --release -p syntra-ffi",
            "python3 scripts/cargo_contracts.py package",
        ):
            with self.subTest(required=required):
                self.assertIn(required, checks)
        self.assertNotIn("--all-features", checks)
        self.assertNotIn("continue-on-error", validation)
        for step in steps:
            self.assertNotIn("continue-on-error", step)


if __name__ == "__main__":
    unittest.main()
