# Model card: endpoint process anomaly (worked example)

This card is filled in with Lab 1 results, which come from synthetic data. Copy it and replace every value.

| Item | Value |
|---|---|
| Decision supported | Which process windows an analyst reviews first |
| Decision not supported | Stopping processes, isolating hosts, or judging a user |
| Model | Isolation Forest, 100 trees, 256 samples per tree, one per host role |
| Training data | 6,000 synthetic windows, 2,000 per role, no attacks |
| Test data | 6,000 separate synthetic windows, 60 of them attacks |
| Review budget | 60 windows |
| Precision at budget | 0.62 |
| Recall at budget | 0.62 (37 of 60) |
| Comparison | One global model: 0.43 precision, 0.43 recall |
| Stability | Recall was 0.43 to 0.62 across six random seeds; report a range, not one run |
| Weakest area | Build hosts: 9 of 20 attacks caught |

**Known gaps**
- Attacks that look normal for the role, such as a miner on a build host that already runs hot.
- Hosts with no role, or the wrong role, in inventory.
- Attack activity that made up a large share of the baseline period. In Lab 9, detection fell sharply once it reached 20%.

**Before production**
- [ ] Repeat the evaluation on approved internal data, split by time
- [ ] Privacy review of the fields in the data contract
- [ ] Named owner, and a named person who can switch the model off
- [ ] Rollback tested, with the date recorded
- [ ] Drift checks running, with someone assigned to respond
