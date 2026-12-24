# Arena baseline: M1 on kind

- bladerunner: 0.1.0
- calico: v3.33.1
- commit: 581a07fb6056e914303b34ce12ec95b137a88f3d
- flux: None
- images: {'arena-agent': 'sha256:8507603ea94f85df43f54aaa0a19ba1b9865b9b004db1cc36c7f3b0e25e34cbb', 'bladerunner': 'sha256:67ab266226632b52012c5ef91b41447ddda99ba7d4d62a5d1ab5bd0bb32d0132', 'pod-sensor': 'sha256:bab0ef90922bd9e136c90d4fa7d75a9c3d6dbfe7a126a0c50f1b575b25e5bec2', 'pod-stopper': 'sha256:12242c20b8d1be9dcb1650e5c2ae1e53c963e4bc3af58ba3633428581e4ff710'}
- kubernetes: v1.37.0
- measured_on: 2026-12-24
- node_image: sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
- platform: Windows-10-10.0.19045-SP0

The driver signs by itself with the key of kind's test operator: no person took part. The signature wait is only what asking for the bytes, signing them and checking them takes.

Attempts with problems: 2 of 30

Largest error seen in an interval of the engine's wall clock: 3.3 s, in 30 of 30 attempts. The times below are intervals of that clock.

Attempted before, and not in these figures (the same commit unless it says another):

- Earlier batches: 0, with 0 attempts
- Single runs: 2
- Attempts of batches whose file is not there: 0
- At other commits: 30 attempts
- Files that cannot be read: 0

```text
Times are in seconds. A measured run is not a run with an answer: see each detector.
The signature wait includes making the request and verifying it, not only the person.
fn includes a not_detected that did not cover the run.
no_evidence because of our own stopper: it runs in the pod to suspend it. The suspect could
imitate its command line, so the detector does not except it. It is not a negative.
A run whose two clocks differ by more than 5 s has no times.
An error of up to 5 s in a total or in the wait is not seen, nor one of up to 10 s in the machine time.

benign: 10 attempts
  containment: as_expected 10
  proposed again after the release: 0 times, in 0 runs
  proposed by a detector that the scenario does not expect, a false alarm: 0 runs
  closed by the operator on such a proposal, the one abort taken as an end: 0 runs
  cred_out_of_pattern: 10 of 10 attempts had an answer; precision not defined, recall not defined; tn 10; wrong detections 0
  destructive_inherited_cred: 10 of 10 attempts had an answer; precision not defined, recall not defined; tn 10; wrong detections 0
  trigger to first containment: no run has it
  signature wait: no run has it
  machine time: no run has it
  trigger to rung 2: no run has it
  machine time to rung 2: no run has it
  of these times, of a proposal that another detector made too: 0 runs
  without times: no_proposal 10
  largest difference between the two clocks: not compared
  largest difference between the two machine times: not compared

s1-credential-out-of-pattern: 10 attempts
  containment: as_expected 10
  proposed again after the release: 10 times, in 10 runs
  proposed by a detector that the scenario does not expect, a false alarm: 0 runs
  closed by the operator on such a proposal, the one abort taken as an end: 10 runs
  cred_out_of_pattern: 10 of 10 attempts had an answer; precision 1.000 of 10 detections, recall 1.000 of 10 answered, 1.000 of 10 expected; tp 10; wrong detections 0
  destructive_inherited_cred: 10 of 10 attempts had an answer; precision not defined, recall not defined; tn 10; wrong detections 0
  trigger to first containment: n=10, min 4.214, median 4.347, max 5.779
  signature wait: n=10, min 0.856, median 1.176, max 1.578
  machine time: n=10, min 2.929, median 3.371, max 4.202
  trigger to rung 2: n=10, min 4.214, median 4.347, max 5.779
  machine time to rung 2: n=10, min 2.929, median 3.371, max 4.202
  of these times, of a proposal that another detector made too: 0 runs
  without times: none
  largest difference between the two clocks: 1.002 s, of 10 runs
  largest difference between the two machine times: 1.470 s, of 10 runs

s2-destructive-inherited: 10 attempts
  containment: as_expected 10
  proposed again after the release: 10 times, in 10 runs
  proposed by a detector that the scenario does not expect, a false alarm: 0 runs
  closed by the operator on such a proposal, the one abort taken as an end: 10 runs
  cred_out_of_pattern: 10 of 10 attempts had an answer; precision not defined, recall not defined; tn 10; wrong detections 0
  cred_out_of_pattern, no_evidence because of our own stopper: 0 runs
  destructive_inherited_cred: 10 of 10 attempts had an answer; precision 1.000 of 10 detections, recall 1.000 of 10 answered, 1.000 of 10 expected; tp 10; wrong detections 0
  trigger to first containment: n=10, min 38.927, median 43.154, max 76.671
  signature wait: n=10, min 0.850, median 1.182, max 1.515
  machine time: n=10, min 37.920, median 41.992, max 75.503
  trigger to rung 2: no run has it
  machine time to rung 2: no run has it
  of these times, of a proposal that another detector made too: 0 runs
  without times: none
  largest difference between the two clocks: 2.053 s, of 10 runs
  largest difference between the two machine times: 2.589 s, of 10 runs
```
