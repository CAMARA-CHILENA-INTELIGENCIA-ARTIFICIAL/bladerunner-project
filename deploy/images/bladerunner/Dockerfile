# The one bladerunner image (ADR-014, D8): controller, engine, granter and actuator run it with a
# different command. Build from the repository root:
#   docker build -f deploy/images/bladerunner/Dockerfile -t bladerunner:<version> .
# Pins (deploy/pins.json, checked by scripts/k8s_pins.py): the base by digest, openssh-client by
# its exact apt version, the Python packages by hash. .dockerignore keeps vendor/ (but CCHIA's
# skill folder), .ai/, .git/ and the local environments out of the context; only what is named
# below is copied.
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

# The CCHIA Security Compiler that the engine runs in each session (ADR-017), all owned by root:
# the submodule's skill folder at the pinned commit (vendor/cchia-security-skills.pin), its own
# venv from requirements-cchia.txt (wheels only, by hash, no pip left in it), and the kubectl of
# the tool lock (spikes/containment/pins.json, the pin of bladerunner/cchia/k8s_pins.json).
COPY vendor/cchia-security-skills/seguridad-ia-cchia /opt/cchia
# The pin, enforced here (scripts/cchia_image_pin.py writes the lists from the pinned commit): the
# text files get the commit's LF back, whatever the build host's checkout has (only they: a file
# stored otherwise is copied as it is); then every file must have its blob's sha256, and nothing
# else may be in the folder. Another commit, or a file left inside it, fails the build.
COPY deploy/images/bladerunner/cchia.sha256 deploy/images/bladerunner/cchia.text /tmp/cchia-pin/
RUN cd /opt/cchia \
    && tr '\n' '\0' < /tmp/cchia-pin/cchia.text | xargs -0 -r sed -i 's/\r$//' \
    && sha256sum --check --strict --quiet /tmp/cchia-pin/cchia.sha256 \
    && test "$(find . -type f | wc -l)" -eq "$(wc -l < /tmp/cchia-pin/cchia.sha256)" \
    && test -z "$(find . ! -type f ! -type d)" \
    && rm -rf /tmp/cchia-pin
COPY requirements-cchia.txt /tmp/requirements-cchia.txt
RUN python -m venv --without-pip /opt/cchia-venv \
    && pip --python /opt/cchia-venv/bin/python install --require-hashes --no-deps --only-binary=:all: -r /tmp/requirements-cchia.txt \
    && rm /tmp/requirements-cchia.txt
RUN mkdir /opt/cchia-bin \
    && python -c "import urllib.request; urllib.request.urlretrieve('https://dl.k8s.io/release/v1.36.1/bin/linux/amd64/kubectl', '/opt/cchia-bin/kubectl')" \
    && echo "629d3f410e09bf49b64ae7079f7f0bda1191efed311f7d37fdbab0ad5b0ec2b7  /opt/cchia-bin/kubectl" | sha256sum --check --strict - \
    && chmod 0755 /opt/cchia-bin/kubectl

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
# CCHIA's own container (ADR-017 item 8) runs as 10003 (configmaps.yaml container_uid).
RUN useradd --uid 10003 --user-group --no-create-home --shell /usr/sbin/nologin bladerunner-cchia
USER 10001:10001

ENTRYPOINT ["bladerunner-controller"]
CMD ["--config", "/etc/bladerunner/controller/config.json"]
