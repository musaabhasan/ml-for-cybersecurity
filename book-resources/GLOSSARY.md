# Glossary

| Term | Meaning |
|---|---|
| **Alert economics** | Choosing a threshold by weighing the cost of reviews against the cost of misses |
| **Anomaly detection** | Finding rows unlike the rest; unusual does not mean malicious |
| **Base rate** | The share of all events that are truly malicious |
| **Baseline** | Either normal behaviour used for comparison, or a simple method a model must beat |
| **Beaconing** | Regular contact from a compromised host to an attacker's server |
| **Calibration** | How well scores match reality: of events scored 0.8, about 80% should be malicious |
| **Compensating control** | Protection used when the preferred fix, such as a patch, is not possible |
| **CVSS** | A 0-10 rating of how severe a vulnerability is; not how likely it is to be used |
| **Data contract** | A written agreement on a dataset's fields, units, quality, and owner |
| **DGA** | Domain generation algorithm: malware code that creates many domain names to contact |
| **Drift** | Change over time in the data, or in the link between data and outcome |
| **Dry run** | Showing what an action would do without doing it |
| **EPSS** | Estimated probability that a vulnerability will see exploitation activity in the next 30 days |
| **Entropy** | A measure of how unpredictable the characters in a string are |
| **Evasion** | Changing behaviour so that a model does not flag it |
| **False positive rate** | Share of benign events that are flagged |
| **Isolation Forest** | An anomaly detector that scores rows by how few random cuts separate them |
| **Jitter** | Random variation an attacker adds to beacon timing |
| **KEV** | CISA's catalog of vulnerabilities known to have been exploited |
| **Leakage** | Information in training data that would not be available in real use |
| **Model card** | A short document on a model's purpose, data, results, and limits |
| **Poisoning** | Corrupting training data or labels to change what a model learns |
| **Precision** | Share of alerts that are correct |
| **PSI** | Population Stability Index: how far a distribution has moved. Above 0.25 is a common rule of thumb for a large change |
| **Recall** | Share of real attacks that are caught |
| **Threshold** | The score at which an alert is raised |
| **Time split** | Training on earlier data and testing on later data |
