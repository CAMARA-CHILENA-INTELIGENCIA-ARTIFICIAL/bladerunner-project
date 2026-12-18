# The pod stopper image (TASK-016, ADR-016 item 6): the same distroless Python base as the pod
# sensor, by digest (pinned in deploy/pins.json), the stopper file alone, no shell. The pod sets
# the user, the target container's UID and GID; the image's own is the base's nonroot user. The
# entrypoint is fixed and there is no default argument: the container's args are exactly
# ["stop"] or ["cont"]. Build it with scripts/build_images.py --stopper (reproducible).
FROM gcr.io/distroless/python3-debian13:nonroot@sha256:ea9e345788506e3b546f48ac256f461ab4c98bd08360878ae27fb1ec500304f0
COPY --chmod=0555 src/bladerunner/podstopper/stopper.py /opt/bladerunner/podstopper.py
USER 65532:65532
ENTRYPOINT ["/usr/bin/python3.13", "-I", "-B", "/opt/bladerunner/podstopper.py"]
