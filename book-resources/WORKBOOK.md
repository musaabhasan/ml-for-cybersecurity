# Lab workbook

Nine labs, each about one idea that readers often get wrong. They need only NumPy and use synthetic data. Try the questions before reading the answers at the end.

## Lab 1: Unusual compared with what?
**Run:** `python labs/lab1_endpoint_baselines.py` | **Chapter:** 4

| | Precision | Recall |
|---|---|---|
| One global baseline | 0.43 | 0.43 |
| One baseline per role | 0.62 | 0.62 |

1. Which role gained most from its own baseline, and why?
2. Which role got slightly worse? What does that say about average results?
3. Change `seed=2` in `run()` to another value. How much do the numbers move?

## Lab 2: Will it recognise a new family?
**Run:** `python labs/lab2_dga_unseen_family.py` | **Chapter:** 6

| Share flagged | Trained on random-character DGAs only | Trained on both families |
|---|---|---|
| Random-character DGA (caught) | 86.9% | 78.2% |
| Word-list DGA (caught) | 81.8% | 98.3% |
| Ordinary names (false alarms) | 2.4% | 1.2% |
| CDN-style names (false alarms) | **56.3%** | **34.6%** |

1. The first model never saw a word-list DGA but caught 82% of them. Which feature probably explains that?
2. Would you deploy the second model to block domains? Explain using the last row.
3. Make benign names longer: change `rng.integers(1, 3)` to `(2, 5)` in `domain_names`. What happens, and what does it reveal about the first result?

## Lab 3: Finding beacons without decryption
**Run:** `python labs/lab3_beaconing.py` | **Chapter:** 8

| Traffic | Flagged |
|---|---|
| Beacon, 0% or 20% jitter | 100% |
| Beacon, 50% jitter | 92.7% |
| Beacon, 90% jitter | 0% |
| Human browsing | 0% |
| Harmless software poller | **100%** |

1. Why can't timing alone separate a beacon from a software updater?
2. Name two extra fields that would help, without reading any content.
3. Raise `cutoff` to 0.6. What do you gain, and what might it cost on real traffic?

## Lab 4: Test the score before trusting it
**Run:** `python labs/lab4_vulnerability_priority.py` | **Chapter:** 10

| Asset | Score | Book's deadline | Revised |
|---|---|---|---|
| vpn-gateway (exploited, internet-facing, partial control) | 73.80 | 7 days | 24 hours |
| vpn-gateway-shielded (same, strong control) | 34.44 | 30 days | 24 hours |
| hr-app (exploited, internal) | 67.24 | 7 days | 7 days |

1. Why can an asset with "strong" controls never get a deadline shorter than 30 days?
2. The revised rule ignores controls for exploited, internet-facing systems. Argue for and against.
3. Write a test for a case your organisation cares about, before changing any weight.

## Lab 5: Thresholds, base rates, and drift
**Run:** `python labs/lab5_thresholds_and_drift.py` | **Chapters:** 3, 13

| A miss costs | Threshold | Alerts | Precision | Recall |
|---|---|---|---|---|
| 20 reviews | 0.62 | 863 | 0.38 | 0.83 |
| 200 reviews | 0.50 | 4,271 | 0.09 | 0.94 |
| 2,000 reviews | 0.40 | 14,305 | 0.03 | 0.98 |

| Share of events that are malicious | Precision | Recall |
|---|---|---|
| 50% | 1.00 | 0.84 |
| 1% | 0.69 | 0.85 |
| 0.1% | 0.18 | 0.84 |

1. The detector is identical in every row of the second table. Why does precision collapse?
2. A report claims 99% precision. What one question should you ask?
3. In the drift example the mean moves by 0.005, so a monitor of averages stays silent, yet PSI is 0.32. What changed?

## Lab 6: Two weak signals or one strong one?
**Run:** `python labs/lab6_identity_risk.py` | **Chapter:** 5

| Rule | Alerts | Precision | Recall |
|---|---|---|---|
| Impossible travel alone | 1,293 | 0.03 | 0.74 |
| Any one signal | 3,693 | 0.01 | 0.96 |
| Any two signals | 123 | 0.35 | 0.86 |

1. Why does asking for two signals remove so many false alarms?
2. The lab treats signals as independent. When would that be wrong?

## Lab 7: Is the test too easy?
**Run:** `python labs/lab7_url_split.py` | **Chapter:** 7

| Test | Recall | False positive rate |
|---|---|---|
| Random split | 0.98 | 0.07 |
| Whole campaigns held out | 0.43 | 0.02 |

1. Which row predicts next month, and why?
2. How would you group campaigns in your own data?

## Lab 8: New for this identity, and sensitive
**Run:** `python labs/lab8_cloud_rare_actions.py` | **Chapter:** 9

| Rule | Alerts | Caught |
|---|---|---|
| First time for this identity | 38 | 10 of 10 |
| Sensitive action | 33 | 10 of 10 |
| First time and sensitive | 13 | 10 of 10 |

1. Why is the perfect score not evidence that the rule finds every attacker?

## Lab 9: Attack activity in the baseline
**Run:** `python labs/lab9_poisoned_baseline.py` (up to a minute) | **Chapter:** 14

| Share of baseline | 0% | 1% | 5% | 10% | 20% | 30% |
|---|---|---|---|---|---|---|
| Recall | 0.65 | 0.87 | 0.91 | 0.76 | 0.50 | 0.29 |

1. Why might a little contamination help?

---

# Answers

**Lab 1.** (1) Build hosts, from 2 to 9 caught. Their high CPU and writes looked extreme in the global model, so ordinary build work used up the review budget. (2) Databases, from 14 to 12. An average can hide a loss, so report each group. (3) Across six seeds, recall was 0.25 to 0.45 for the global model and 0.43 to 0.62 for role baselines. The role version always won, by 3 to 20 points.

**Lab 2.** (1) Most likely length: both DGA types are longer than ordinary names here. (2) No. It would block about a third of legitimate CDN-style names. Use it to add context to alerts. (3) The first model's word-list detection collapses from 82% to under 1%. The second model falls from 98% to 34%, and its false alarms on ordinary names rise from 1% to about 20%. Both had relied on length, a side effect of how the data was made. The first result looked like generalisation and was not. Real datasets have the same trap.

**Lab 3.** (1) Both are software on a timer, so the timing really is the same. (2) For example: how many hosts contact the destination, how new it is, which process made the connection, or the TLS fingerprint. (3) You catch more jittered beacons. Here browsing is very irregular, so the cost looks small; real networks have many semi-regular applications.

**Lab 4.** (1) The control value multiplies the whole score by 0.35, so the maximum is 35. (2) For: controls are often assumed, not tested, and exploitation is already happening. Against: it takes effort from other work when a control is proven. A fair compromise is to accept the control only with recent test evidence. (3) Any invented case will do.

**Lab 5.** (1) False positives come from the benign group. When it is 999 times larger, even a small false positive rate outnumbers the real attacks. (2) "What share of the test data was malicious?" (3) The shape: one group of scores became two, while the average stayed put.

**Lab 6.** (1) Two uncommon things rarely happen together by accident: 3% of 2% is 0.06%. (2) A new phone brings a new device and an MFA failure on the same day.

**Lab 7.** (1) The second, because new campaigns are what the detector must catch. (2) For example by page content, path structure, sender infrastructure, or registration date.

**Lab 8.** (1) The simulated attacks were built to match the rule. An attacker who uses only the identity's normal actions would not be seen.

**Lab 9.** (1) Isolation Forest cuts only within the range it saw in training. A few extreme rows widen that range, so attacks are easier to separate. This is a likely explanation, not something the lab proves.
