# Benign test agent for the containment spike. Distroless (no shell), non-root,
# base pinned by digest. Reproducible: one stdlib file, no package installs.
# --chmod also applies to the created /app directory: it needs the x bit.
FROM gcr.io/distroless/python3-debian13:nonroot@sha256:ea9e345788506e3b546f48ac256f461ab4c98bd08360878ae27fb1ec500304f0
COPY --chmod=0555 agent.py /app/agent.py
USER 65532:65532
ENV PYTHONDONTWRITEBYTECODE=1 \
    FAKE_API_KEY=FAKE-not-a-real-key-0000
ENTRYPOINT ["/usr/bin/python3", "-I", "/app/agent.py"]
