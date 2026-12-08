# Troubleshooting

## ModuleNotFoundError: No module named 'bladerunner'

`pip install -e .`

## psutil.AccessDenied

Run with elevated permissions or restrict the sensor's scope.

## pytest can't find tests

Check `testpaths` in `[tool.pytest.ini_options]` of pyproject.toml and run `pytest` from the repository root.

## `watch --mode enforce` fails

The `enforce` mode of the v0.1 watcher is disabled (TASK-022): only `observe` runs, so nothing is killed. `enforce` will return through the policy engine, with signed approvals for the irreversible rungs.

## ruff fails in CI but not locally

`pip install --upgrade "ruff>=0.4"`.

## Docker Compose won't start

`cp .env.example .env && docker compose down && docker compose up --build`.
