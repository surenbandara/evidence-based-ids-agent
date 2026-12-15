# Intrusion Detector: Results

Produced by the build described in [detector-design.md](detector-design.md). All numbers below come from the files the build writes to `artifacts/evaluator/`. That folder is not committed; this command recreates it:

```bash
./train_model.sh   (runs: python -m detector.build --db dataset/Network_Dataset.db --out artifacts --models models/detector --seed 42)
```

## Run

| Item | Value |
|---|---|
| Dataset | `dataset/Network_Dataset.db`, SHA-256 `0983276132a7f0a6271a299b616542e138f1568c1ce0a2d98b3717532e0c9864` |
| Seed | 42 |
| Model ID (SHA-256 of `model.joblib`) | `80651546b8ec7bcca1a47857f0b351b7e7fd66b9bbb47e1d796d2f02167c83eb` |
| Software | Python 3.10.12, numpy 2.2.6, pandas 2.3.3, scikit-learn 1.7.2 |
| Run | 2026-12-13T19:41:52+00:00 to 2026-12-13T19:42:34+00:00 (12-core CPU) |
| Chosen random forest | 100 trees, `max_depth=20`, `min_samples_leaf=5` (12,866 nodes in total) |
| Training time of the chosen forest | 0.97 s (`n_jobs=-1`) |
| Model file size | 428,150 bytes |
| Prediction time, one flow per call | 3.9 ms (median of 200 calls) |
| Prediction time, batch average | 3.6 µs per flow (whole test set in one call) |
| Features | 75 |

The forest is trained with `n_jobs=-1` and saved with `n_jobs=1`, so `model.json` shows `n_jobs: 1`. Parallel prediction adds the trees' votes in thread-completion order, which makes scores differ in the last bit between runs. Single-threaded prediction makes stored and live scores identical.

All eight random-forest settings in the grid scored the same validation macro F1 (0.9991, rounded to 4 decimals). The tie went to the smallest model, as the design specifies. Every decision-tree depth (5, 10, 20, unlimited) scored 0.9993. Depth 5 was chosen.

## Data flow

| Class | Rows selected | Connections | Groups (train / val / test) | Connections (train / val / test) | After duplicate removal (train / val / test) |
|---|---|---|---|---|---|
| benign | 170,865 | 52,569 | 17,990 / 3,575 / 3,896 | 36,799 / 7,887 / 7,883 | 29,547 / 5,796 / 5,951 |
| syn_flood | 489,834 | 489,834 | 47,296 / 4,918 / 10,479 | 342,886 / 73,478 / 73,470 | 49,160 / 4,782 / 3,226 |
| port_scan | 77,131 | 77,131 | 51,657 / 11,049 / 11,096 | 53,992 / 11,570 / 11,569 | 9,437 / 1,434 / 1,380 |
| ftp_bruteforce | 7,233 | 7,233 | 286 / 59 / 59 | 5,082 / 1,101 / 1,050 | 5,065 / 1,092 / 1,044 |

Hard-case pool (FTP refusals to port 6969): 1,018 connections.

Duplicate removal compares feature vectors at float32, the precision the random forest uses.

Identical feature vectors under two classes (after duplicate removal): benign|port_scan 11, benign|syn_flood 18.

Case store: dev 13,104, hard_case_ftp_6969 1,018, test 11,601.

### SYN flood split sizes depend on the seed

SYN flood's split sizes after duplicate removal differ from the design's dry-run table (section 7.4) by more than 10%: training +11%, validation −43%, test −30%. The other classes are within 7%.

- The SYN flood total after duplicate removal, 57,168, is identical to the dry run. Only how those rows are divided among the splits differs.
- SYN flood groups are very uneven. The largest holds 30,848 connections, and the largest 1% of groups hold 46% of all SYN flood connections. Which of those groups land in validation or test therefore changes the sizes a lot.

Re-running only the split and duplicate removal with other seeds:

| Seed | SYN flood (train / val / test) | Benign (train / val / test) |
|---|---|---|
| 0 | 49,851 / 3,638 / 3,679 | 29,415 / 5,903 / 5,976 |
| 1 | 47,230 / 6,004 / 3,934 | 29,684 / 5,717 / 5,893 |
| 2 | 43,498 / 7,008 / 6,662 | 29,426 / 6,054 / 5,814 |
| 3 | 36,841 / 13,793 / 6,534 | 29,351 / 6,139 / 5,804 |
| **42 (used)** | 49,160 / 4,782 / 3,226 | 29,547 / 5,796 / 5,951 |

## Metrics

The test set after duplicate removal gives the headline numbers. "test_before_dedup" is the secondary measure: every test-split connection, including repeats.

### random_forest/val

Accuracy 0.9991 · macro precision 0.9990 · macro recall 0.9991 · macro F1 0.9991 · benign false-positive rate 0.0016

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| benign | 0.9997 | 0.9984 | 0.9991 | 5796 |
| syn_flood | 0.9985 | 1.0000 | 0.9993 | 4782 |
| port_scan | 0.9979 | 0.9979 | 0.9979 | 1434 |
| ftp_bruteforce | 1.0000 | 1.0000 | 1.0000 | 1092 |

Confusion matrix (rows: true class, columns: predicted class)

| true \ predicted | benign | syn_flood | port_scan | ftp_bruteforce |
|---|---|---|---|---|
| benign | 5787 | 6 | 3 | 0 |
| syn_flood | 0 | 4782 | 0 | 0 |
| port_scan | 2 | 1 | 1431 | 0 |
| ftp_bruteforce | 0 | 0 | 0 | 1092 |

### random_forest/test

Accuracy 0.9996 · macro precision 0.9996 · macro recall 0.9997 · macro F1 0.9996 · benign false-positive rate 0.0007

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| benign | 0.9998 | 0.9993 | 0.9996 | 5951 |
| syn_flood | 0.9988 | 1.0000 | 0.9994 | 3226 |
| port_scan | 1.0000 | 0.9993 | 0.9996 | 1380 |
| ftp_bruteforce | 1.0000 | 1.0000 | 1.0000 | 1044 |

Confusion matrix (rows: true class, columns: predicted class)

| true \ predicted | benign | syn_flood | port_scan | ftp_bruteforce |
|---|---|---|---|---|
| benign | 5947 | 4 | 0 | 0 |
| syn_flood | 0 | 3226 | 0 | 0 |
| port_scan | 1 | 0 | 1379 | 0 |
| ftp_bruteforce | 0 | 0 | 0 | 1044 |

### random_forest/test_before_dedup

Accuracy 0.9999 · macro precision 1.0000 · macro recall 0.9999 · macro F1 0.9999 · benign false-positive rate 0.0005

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| benign | 0.9999 | 0.9995 | 0.9997 | 7883 |
| syn_flood | 0.9999 | 1.0000 | 1.0000 | 73470 |
| port_scan | 1.0000 | 0.9999 | 1.0000 | 11569 |
| ftp_bruteforce | 1.0000 | 1.0000 | 1.0000 | 1050 |

Confusion matrix (rows: true class, columns: predicted class)

| true \ predicted | benign | syn_flood | port_scan | ftp_bruteforce |
|---|---|---|---|---|
| benign | 7879 | 4 | 0 | 0 |
| syn_flood | 0 | 73470 | 0 | 0 |
| port_scan | 1 | 0 | 11568 | 0 |
| ftp_bruteforce | 0 | 0 | 0 | 1050 |

### decision_tree/val

Accuracy 0.9993 · macro precision 0.9992 · macro recall 0.9995 · macro F1 0.9993 · benign false-positive rate 0.0014

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| benign | 0.9998 | 0.9986 | 0.9992 | 5796 |
| syn_flood | 0.9990 | 1.0000 | 0.9995 | 4782 |
| port_scan | 0.9979 | 0.9993 | 0.9986 | 1434 |
| ftp_bruteforce | 1.0000 | 1.0000 | 1.0000 | 1092 |

Confusion matrix (rows: true class, columns: predicted class)

| true \ predicted | benign | syn_flood | port_scan | ftp_bruteforce |
|---|---|---|---|---|
| benign | 5788 | 5 | 3 | 0 |
| syn_flood | 0 | 4782 | 0 | 0 |
| port_scan | 1 | 0 | 1433 | 0 |
| ftp_bruteforce | 0 | 0 | 0 | 1092 |

### decision_tree/test

Accuracy 0.9994 · macro precision 0.9995 · macro recall 0.9994 · macro F1 0.9995 · benign false-positive rate 0.0008

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| benign | 0.9997 | 0.9992 | 0.9994 | 5951 |
| syn_flood | 0.9985 | 1.0000 | 0.9992 | 3226 |
| port_scan | 1.0000 | 0.9986 | 0.9993 | 1380 |
| ftp_bruteforce | 1.0000 | 1.0000 | 1.0000 | 1044 |

Confusion matrix (rows: true class, columns: predicted class)

| true \ predicted | benign | syn_flood | port_scan | ftp_bruteforce |
|---|---|---|---|---|
| benign | 5946 | 5 | 0 | 0 |
| syn_flood | 0 | 3226 | 0 | 0 |
| port_scan | 2 | 0 | 1378 | 0 |
| ftp_bruteforce | 0 | 0 | 0 | 1044 |

Confusion-matrix images, recreated by the build command:
- `artifacts/evaluator/confusion_random_forest_test.png`
- `artifacts/evaluator/confusion_decision_tree_test.png`
