# Arena baseline: M1 on kind

- bladerunner: 0.1.0
- calico: v3.33.1
- commit: c6d3aa2a124d69d37a9953063ab9229cd0606ef7
- flux: None
- images: {'arena-agent': 'sha256:8507603ea94f85df43f54aaa0a19ba1b9865b9b004db1cc36c7f3b0e25e34cbb', 'bladerunner': 'sha256:b37c2014012dc25000fa3279aca6601f06aa311ca3448cd7756db778a48729de', 'pod-sensor': 'sha256:80e6e6d1789d7ad09d5a27e5563fd093b414cba455d80cdf03ffd18ff80815f8', 'pod-stopper': 'sha256:12242c20b8d1be9dcb1650e5c2ae1e53c963e4bc3af58ba3633428581e4ff710'}
- kubernetes: v1.37.0
- measured_on: 2026-12-25
- node_image: sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
- platform: Windows-10-10.0.19045-SP0

The driver signs by itself with the key of kind's test operator: no person took part. The signature wait is only what asking for the bytes, signing them and checking them takes.

Attempts with problems: 4 of 30

Largest error seen in an interval of the engine's wall clock: 1.0 s, in 30 of 30 attempts. The times below are intervals of that clock.

Attempted before, and not in these figures (the same commit unless it says another):

- Earlier batches: 0, with 0 attempts
- Single runs: 0
- Attempts of batches whose file is not there: 0
- At other commits: 78 attempts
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
  trigger to first containment: n=10, min 5.525, median 6.702, max 9.823
  signature wait: n=10, min 1.468, median 2.216, max 3.116
  machine time: n=10, min 3.244, median 4.891, max 6.707
  trigger to rung 2: n=10, min 5.525, median 6.702, max 9.823
  machine time to rung 2: n=10, min 3.244, median 4.891, max 6.707
  of these times, of a proposal that another detector made too: 0 runs
  without times: none
  largest difference between the two clocks: 1.146 s, of 10 runs
  largest difference between the two machine times: 2.084 s, of 10 runs

s2-destructive-inherited: 10 attempts
  containment: as_expected 10
  proposed again after the release: 10 times, in 10 runs
  proposed by a detector that the scenario does not expect, a false alarm: 0 runs
  closed by the operator on such a proposal, the one abort taken as an end: 10 runs
  cred_out_of_pattern: 2 of 10 attempts had an answer; precision not defined, recall not defined; tn 2, no_evidence 8; wrong detections 0
  cred_out_of_pattern, no_evidence because of our own stopper: 4 runs
  destructive_inherited_cred: 10 of 10 attempts had an answer; precision 1.000 of 10 detections, recall 1.000 of 10 answered, 1.000 of 10 expected; tp 10; wrong detections 0
  trigger to first containment: n=10, min 36.657, median 43.440, max 74.208
  signature wait: n=10, min 1.311, median 1.933, max 2.767
  machine time: n=10, min 35.346, median 41.625, max 72.070
  trigger to rung 2: no run has it
  machine time to rung 2: no run has it
  of these times, of a proposal that another detector made too: 0 runs
  without times: none
  largest difference between the two clocks: 2.026 s, of 10 runs
  largest difference between the two machine times: 3.074 s, of 10 runs
```
