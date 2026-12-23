# Machine Learning for Cybersecurity: companion kit

Command-line starting points for the book. They write review files and proposals. **Nothing here can change a system.**

## Start

```powershell
pip install -r requirements.txt
python scripts/edr_isolation_forest.py
```

Results go to `reports/`. All sample data is synthetic; `python scripts/make_sample_data.py` recreates it.

| Script | Does | Chapter |
|---|---|---|
| `edr_isolation_forest.py` | Flags unusual processes for the host's role, with a reason | 4 |
| `dga_lexical_classifier.py` | Flags domain names that look generated | 6 |
| `flow_model_training.py` | Classifies network flows from metadata | 8 |
| `vulnerability_prioritizer.py` | Gives each finding a deadline and a reason | 10 |
| `propose_block.py` | Proposes blocking one address | 11 |
| `propose_quarantine.py` | Proposes isolating one VM | 11 |
| `model_monitoring.py` | Compares two score reports for drift | 13 |

`policies/` holds a blank model card, an approval runbook, and the legal scope.

## Results on the sample data

| Script | Precision | Recall | False positive rate |
|---|---|---|---|
| Endpoint | 0.57 | 0.67 | 0.008 |
| DGA | 0.95 | 0.99 | 0.017 |
| Flow | 0.80 | 0.73 | 0.010 |

These show that the scripts work, not how they will do on your network. They also move with the sample: flow recall ranged from 0.73 to 0.83 across versions of this data. The DGA result is flattering: training and test names come from the same generators, and 20 of the 200 CDN-style names were still flagged.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Finished |
| 1 | `model_monitoring.py` only: drift needs a review |
| 2 | No result. A library, column, or value is wrong, and the message says which |

## Before production

- Replace the sample data with approved exports. For the endpoint script, `--baseline` must be an earlier and mostly clean period.
- Replace the examples in `config/protected_targets.txt`.
- Complete the model card and the approval runbook.
