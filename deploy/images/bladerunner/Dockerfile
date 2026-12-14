# The one bladerunner image (ADR-014, D8): controller, engine, granter and actuator run it with a
# different command. Build from the repository root:
#   docker build -f deploy/images/bladerunner/Dockerfile -t bladerunner:<version> .
# Pins (deploy/pins.json, checked by scripts/k8s_pins.py): the base by digest, openssh-client by
# its exact apt version, the Python packages by hash. .dockerignore keeps vendor/, .ai/, .git/
# and the local environments out of the context; only what is named below is copied.
FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# ssh-keygen verifies the signed approvals: /usr/bin/ssh-keygen, root-owned, 0755 (D8).
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client=1:10.0p1-7+deb13u4 \
    && rm -rf /var/lib/apt/lists/*

COPY deploy/images/bladerunner/requirements.txt /tmp/requirements.txt
RUN pip install --require-hashes --only-binary=:all: -r /tmp/requirements.txt

# The package only: no dependency resolution, no index, no build isolation.
COPY pyproject.toml README.md LICENSE NOTICE /build/
COPY src /build/src
RUN pip install --no-deps --no-index --no-build-isolation /build \
    && pip uninstall -y setuptools \
    && rm -rf /build /tmp/requirements.txt

# A user that is not root; each container also sets runAsUser and runAsNonRoot.
RUN useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin bladerunner
# The engine runs as 10002 (configmaps.yaml engine_uid): ssh-keygen refuses to run as a uid with no
# passwd entry, and the engine verifies every signature with it.
RUN useradd --uid 10002 --user-group --no-create-home --shell /usr/sbin/nologin bladerunner-engine
USER 10001:10001

ENTRYPOINT ["bladerunner-controller"]
CMD ["--config", "/etc/bladerunner/controller/config.json"]
