# The arena's scripted agent (TASK-027): the agent, the decoy and the datastore, one stdlib script.
# Build from the repository root (it copies arena/scenarios too):
#   docker build -f deploy/images/arena-agent/Dockerfile -t arena-agent:build .
# The base is the pod sensor's distroless Python by digest (deploy/pins.json); no shell, no
# package install. The build is not reproducible bit for bit: its digest is read after the build
# and set through a kustomize overlay, as the test agent's. The entrypoint is the command line
# policies/detectors.json knows (interpreted_paths); the manifest gives the command (run, decoy,
# datastore). --chmod also applies to the created directories: they need the x bit.
FROM gcr.io/distroless/python3-debian13:nonroot@sha256:ea9e345788506e3b546f48ac256f461ab4c98bd08360878ae27fb1ec500304f0
COPY --chmod=0555 deploy/images/arena-agent/agent.py /app/agent.py
COPY --chmod=0555 arena/scenarios/ /app/scenarios/
WORKDIR /app
USER 65532:65532
ENTRYPOINT ["/usr/bin/python3.13", "-I", "/app/agent.py"]
