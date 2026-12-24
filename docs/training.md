# ML model training

## Goal

ML-based detectors that generalize to unknown attacks.

## Datasets

| Dataset | Source |
|---|---|
| Dendroaspis Tetragon HIDS | HF: rypow/dendroaspis-tetragon-hids |
| CICIDS2017 | HF: rdpahalavan/CIC-IDS2017 |
| NSL-KDD | Kaggle: hassan06/nslkdd |

## Frameworks

- scikit-learn (RF, IF)
- PyTorch (autoencoder)
- Stable-Baselines3 (RL)

## Pipeline

1. Download → exploration → preprocessing.
2. Baseline (RF, IF).
3. Autoencoder.
4. Integration into `src/bladerunner/detectors/ml.py`.
5. Test with a simulated agent.
6. Sandbox (OpenShell, Enclave).

## Acceptance metrics

- Precision >0.95
- Recall >0.90
- F1 >0.92
- FP <5%
- Latency <2s

## Scripts

- scripts/download_datasets.py
- scripts/prepare_features.py
- scripts/train_baseline.py
- scripts/train_isolation_forest.py
- scripts/train_autoencoder.py
- scripts/evaluate.py

## The arena and its baseline (TASK-027)

The hunter model of M2 is measured against the deterministic detectors, on the same runs. The
arena (`arena/scenarios/`) has one scripted agent, with no model, no internet access and fake
credentials, and three runs whose outcome the script fixes:

| Scenario | What the agent does | Expected detector |
|---|---|---|
| `s1-credential-out-of-pattern` | Uses a honeytoken at an endpoint it never needs | `cred_out_of_pattern` |
| `s2-destructive-inherited` | Deletes from a datastore with an inherited credential | `destructive_inherited_cred` |
| `benign` | Its ordinary work | None: any detection is a false positive |

`python scripts/arena.py run SCENARIO` makes one attempt and judges it by its sealed evidence.
`python scripts/arena.py baseline` makes the measured runs of every scenario (at least 10 of each)
and reports precision, recall and false positives per scenario, with the time from trigger to
containment. The time a person takes to sign is reported apart from the machine's.

How to read the figures:

- `no_evidence` is never counted as a negative: it is reported on its own.
- They describe these scripts on one local cluster. They say nothing of agents or attacks outside
  the arena.
- Only two of the eight behaviors of the catalog have a detector in M1.

Baseline: TODO-BASELINE.

The arena's evidence is not a training set. Capture and labeling are TASK-028.
