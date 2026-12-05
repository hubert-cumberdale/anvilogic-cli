# Contributing

Create a Python 3.10+ virtual environment, install with constrained development dependencies, and
run the quality gate:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -c constraints.txt -e '.[dev]'
python3 scripts/quality_gate.py
```

Keep changes focused and add tests for new behavior. Update the README and state/architecture docs
when user-visible behavior changes. Model exports are local operator inputs: never add a model
export or compiled model catalog to the repository. The optional compiler requires explicit
`--input` and `--output` paths, which should remain outside the checkout.

Pull requests should include a summary, explicit security/compatibility impact, checks run, and any
known gaps. Never include real API keys, tenant payloads, internal hosts, raw captures, private
filesystem paths, or live-response evidence.

## Dependency update review

`.github/dependabot.yml` prepares weekly Monday updates for Python and GitHub
Actions. Minor/patch version updates are grouped; Python security updates have
a separate group. Major version updates remain individual PRs for explicit
compatibility review. If a security group requires a major upgrade, split that
upgrade into a separately reviewed change. Automatic merging is not configured.

Review `pyproject.toml`, any runtime requirements file, and `constraints.txt` as
one change. Preserve narrow supported ranges and environment markers; do not
widen a range just to make a bot PR green. Recreate a disposable environment
with the updated constraints, run `python -m pip check`, the existing quality
gate and a fresh vulnerability audit before accepting an update. Keep known
audit failures explicit; configuration does not resolve existing advisories.
Do not publish, release, run live tenant calls, or merge automatically. Repository
security-update settings and branch protection remain separately managed.
