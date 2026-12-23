# Instructor guide

For a university module or an in-house course. Students need basic Python and some security operations knowledge.

## Eight-session plan

| Session | Topic | Chapters | Activity |
|---|---|---|---|
| 1 | What ML can and cannot decide; data contracts | 1, 2 | Adapt `templates/data_contract.yaml` to a log source |
| 2 | Evaluation and base rates | 3 | Lab 5, first two tables |
| 3 | Endpoint and identity | 4, 5 | Labs 1 and 6 |
| 4 | Domains, phishing, and fair tests | 6, 7 | Labs 2 and 7 |
| 5 | Network and cloud | 8, 9 | Labs 3 and 8 |
| 6 | Priority, patching, and containment | 10, 11 | Lab 4 |
| 7 | SOC, incidents, monitoring, and release | 12, 13 | Lab 5 drift example; tabletop exercise |
| 8 | Attacks on models, privacy, governance | 14 | Lab 9; project presentations |

## Project

Students choose one detection problem and deliver a data contract, a simple baseline, a model, a completed model card, and a one-page recommendation to deploy or not. **"Do not deploy" can earn full marks.**

| Criterion | Marks | Full marks look like |
|---|---|---|
| Problem and decision | 15 | Names who decides what, using the output |
| Data | 20 | Contract complete; sensitive fields justified |
| Evaluation | 30 | Separate test data, compared with a baseline, broken down by group |
| Failure analysis | 20 | Shows real misses and explains them |
| Recommendation | 15 | Follows from the evidence |

## Questions

1. A detector is 99.9% accurate and 0.1% of events are malicious. Is it useful?
2. Why can a random train/test split flatter a security model?
3. What does Isolation Forest measure, and what does it not know?
4. Why is a high anomaly score not a probability of attack?
5. A script silently uses a backup formula when its model fails to load. Why is that dangerous?
6. How do KEV and EPSS differ?
7. Alerts double overnight. List three causes that are not attackers.
8. Why is it unsafe to retrain automatically on analyst labels?
9. When is automatic containment reasonable?
10. What should a rollback plan for a model include?

## Answers

1. Not necessarily. Flagging nothing at all would also be 99.9% accurate. Ask for precision and recall.
2. Near-identical events from one campaign or rollout land on both sides, so the model is tested on what it has already seen.
3. How easily a row is separated by random cuts. It does not know whether rare means harmful.
4. It only ranks rows. Probabilities need labelled data and calibration.
5. The team believes the model is watching when it is not. It should stop, or announce clearly that it is degraded.
6. KEV lists vulnerabilities known to have been exploited. EPSS estimates the probability of exploitation activity in the next 30 days.
7. For example: a parser change, a software rollout, duplicate events, a new office, or a changed threshold.
8. Wrong or manipulated labels could teach the model to ignore real attacks. Have a person review what changed first.
9. When the action is reversible and narrow, precision is proven on real data, critical systems are excluded, and a named person can stop it.
10. The previous version and its threshold, the trigger, who decides, how to switch, and the date it was last tested.
