# Contributing

Create a branch from the default branch for each change. Keep the pull request focused on one behavior or maintenance concern. Explain the change, why it is safe, and which tests exercise it.

Use Conventional Commit subjects such as `fix(api): handle missing database on readiness` and `docs: document software demo`. Include relevant changelog entries for user-visible behavior.

## Verify locally

```bash
uv sync --locked
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest --cov
uv build
```

Run tests with synthetic data and temporary storage. Confine hardware tests to an isolated Pi network and identify those results separately in the pull request. Use local configuration for runtime secrets and redact logs or screenshots before attaching them.

## Releases

After checks pass and the PR is merged, tag the verified default-branch commit and describe the changes and test scope in the release notes. Record pending hardware verification separately from the software checks.
