# codeql-demo

[![CodeQL](https://github.com/manpreet-chandi-genpact/codeql-demo/actions/workflows/codeql.yml/badge.svg)](https://github.com/manpreet-chandi-genpact/codeql-demo/actions/workflows/codeql.yml)
[![codecov](https://codecov.io/gh/manpreet-chandi-genpact/codeql-demo/branch/main/graph/badge.svg)](https://codecov.io/gh/manpreet-chandi-genpact/codeql-demo)

A minimal sample repo that demonstrates **GitHub CodeQL** catching real
vulnerabilities via semantic **dataflow / taint tracking** — the capability
that distinguishes CodeQL from pattern-matching linters (see
`Platform-Docs/metrics-and-cicd/sonarqube-vs-codeql-vs-codecov-comparison`).

## What's planted

`app.py` is an intentionally vulnerable Flask app. Each vulnerable endpoint is
a taint flow from an untrusted HTTP **source** to a dangerous **sink**:

| Endpoint | Source | Sink | Expected CodeQL alert |
|---|---|---|---|
| `/user` | `request.args["username"]` | `cursor.execute(...)` | SQL injection (CWE-089) |
| `/ping` | `request.args["host"]` | `os.system(...)` | Command injection (CWE-078) |
| `/run` | `request.args["tool"]` | `subprocess.Popen(shell=True)` | Command injection (CWE-078) |
| `/user_safe` | `request.args["username"]` | parameterized query | **no alert** (contrast) |

The `/user` flow deliberately routes the tainted value **through a second
function** (`build_user_query`) before it reaches the sink. A regex/keyword
scanner loses the value at the function boundary; CodeQL follows it
interprocedurally. The `/user_safe` endpoint uses the same source but a
parameterized query, so CodeQL correctly stays silent — proving it reasons
about the flow, not the keywords.

## How it runs on GitHub (the real demo)

Push this repo to GitHub. `.github/workflows/codeql.yml` (CodeQL **advanced
setup**) runs on every push/PR and weekly:

1. `github/codeql-action/init` builds the CodeQL database (`build-mode: none`
   for Python) and loads the `security-extended` query suite.
2. `github/codeql-action/analyze` runs the queries and uploads SARIF results.
3. Findings appear under **Security → Code scanning alerts**, and each PR gets
   inline annotations. On public repos this is free; on private repos it needs
   GitHub Advanced Security.

Expected result: 3 alerts (the two injection classes), 0 on `/user_safe`.

## How to run it locally (no GitHub push needed)

Requires the CodeQL CLI. The easiest install is the `gh` extension:

```bash
gh extensions install github/gh-codeql
gh codeql set-version latest
```

Then, from the repo root:

```bash
gh codeql database create codeql-db --language=python --source-root=. --overwrite
gh codeql database analyze codeql-db \
  codeql/python-queries:codeql-suites/python-security-extended.qls \
  --format=sarif-latest --output=results.sarif --download
```

Inspect the findings:

```bash
python3 - <<'PY'
import json
s = json.load(open("results.sarif"))
for run in s["runs"]:
    for r in run.get("results", []):
        rule = r.get("ruleId", "?")
        loc = r["locations"][0]["physicalLocation"]
        line = loc["region"]["startLine"]
        print(f"{rule}  line {line}  {r['message']['text']}")
PY
```

Both the workflow and the local commands run the identical `security-extended`
query suite, so results match.

## Test coverage (Cobertura → GitHub Code Quality + Codecov)

The security scan above is only half of the golden-path quality gate; the other
half is **test coverage**. `.github/workflows/coverage.yml` runs the `pytest`
suite in `tests/`, produces a **Cobertura XML** report (`coverage.xml` via
`pytest-cov --cov-report=xml`), and uploads it twice:

1. **GitHub Code Quality** (`actions/upload-code-coverage@v1`) — native PR
   coverage summary from `github-code-quality[bot]`, plus org dashboards /
   coverage rulesets when Code Quality is enabled on the repo.
2. **Codecov** — project/patch coverage on the PR and the badge above.

Run it locally the same way CI does:

```bash
pip install -r requirements.txt pytest pytest-cov
pytest --cov=. --cov-branch --cov-report=xml
```

**Prerequisites for native GitHub coverage:** Code Quality must be enabled for
the repository (org or repo settings). The workflow already requests
`permissions: code-quality: write`.

Codecov still needs a `CODECOV_TOKEN` repository secret (Settings → Secrets and
variables → Actions). Public repos can upload tokenlessly, but the token is set
here so the same workflow keeps working if the repo goes private.
