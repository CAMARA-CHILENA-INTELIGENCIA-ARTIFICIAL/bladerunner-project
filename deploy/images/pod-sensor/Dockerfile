# The pod sensor image (TASK-014, ADR-014 5): distroless Python by digest (index of
# gcr.io/distroless/python3-debian13:nonroot, resolved 2026-12-11 with docker buildx imagetools
# inspect; pinned in deploy/pins.json), the sensor file alone, no shell. The sensor user is
# 61000:61000, the uid the admission policy (vap-sensor-attach.yaml) requires and that no workload
# in a huntable namespace may use. The entrypoint is fixed: the policy forbids command and args.
# Build it with scripts/build_images.py (reproducible; it writes the digest into the policy).
FROM gcr.io/distroless/python3-debian13:nonroot@sha256:ea9e345788506e3b546f48ac256f461ab4c98bd08360878ae27fb1ec500304f0
COPY --chmod=0555 src/bladerunner/podsensor/sensor.py /opt/bladerunner/podsensor.py
USER 61000:61000
ENTRYPOINT ["/usr/bin/python3.13", "-I", "-B", "/opt/bladerunner/podsensor.py"]
