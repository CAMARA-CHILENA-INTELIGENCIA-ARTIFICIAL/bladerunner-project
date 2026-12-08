# Deployment

## Modes

- Local (dev)
- Docker Compose
- Kubernetes
- Cloud
- On-premise

## Local

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
uvicorn bladerunner.api.main:app --reload
```

## Docker Compose

```bash
cp .env.example .env
docker compose up --build -d
```

## Kubernetes

Manifests in `deploy/k8s/`: deployment, service, secret.

## Build & push

```bash
docker build -t ghcr.io/camara-chilena-inteligencia-artificial/bladerunner-project:0.1.0 .
docker push ghcr.io/camara-chilena-inteligencia-artificial/bladerunner-project:0.1.0
```

Automated in `.github/workflows/release.yml`.

## Production security

1. The v0.1 watcher runs in `observe` only (`enforce` is disabled). Once containment goes through the policy engine, never enable it without staging first.
2. Non-root container, read-only filesystem.
3. Rotate secrets.
4. Ship logs to an external system.
5. Isolate Bladerunner from the agents it watches.
6. Back up `models/` and `data/processed/`.
