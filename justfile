# Justfile

build: update check clean

# Command to update all dependencies
update: update-github-actions update-docs update-pre-commit-hooks

# Command to update GitHub actions using pinact
update-github-actions:
    -pinact run --update --min-age=7
    -gh actions-lock

# Command to update pre-commit hooks
update-pre-commit-hooks:
    -uvx prek autoupdate --cooldown-days=7

# Update docs requirements
update-docs:
    rm requirements/pylock.docs.toml
    uv pip compile pyproject.toml --group=docs --python-platform=linux --python-version=3.14 --format=pylock.toml --output-file=requirements/pylock.docs.toml

# Serve docs
docs:
    tox -e docs
    python3 -m http.server -d docs/_build/

check: pre-commit lint tests

# Run pre-commit checks
pre-commit $SKIP="no-commit-to-branch":
    -uvx prek run --all-files

# Lint
lint:
    -tox run-parallel -m lint

# Run all Tox test envs
tests:
    -tox run-parallel -m test

venv:
    tox devenv -e 3.15 .venv

# Clean build artifacts, coverage files, and nox venvs
clean:
    rm -rf build .coverage.* .tox/
    find . -type d -name '__pycache__' -exec rm -r {} +
