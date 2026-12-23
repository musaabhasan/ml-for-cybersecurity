# Machine Learning for Cybersecurity

[![Tests](https://github.com/musaabhasan/ml-for-cybersecurity/actions/workflows/tests.yml/badge.svg)](https://github.com/musaabhasan/ml-for-cybersecurity/actions/workflows/tests.yml)

Labs, scripts, and templates for the book ***Machine Learning for Cybersecurity: A Practitioner's Cookbook for Detection, Decision, and Safe Response*** by Musaab Hasan.

Each lab takes one idea that security teams often get wrong, measures it, and shows where the method fails.

## Where to start

| You want to | Go to |
|---|---|
| Learn by running experiments | [Lab workbook](book-resources/WORKBOOK.md) |
| Try the methods on your own data | [Companion kit](ml-cybersecurity-kit/README.md) |
| Teach a course | [Instructor guide](book-resources/INSTRUCTOR_GUIDE.md) |
| Look up a term | [Glossary](book-resources/GLOSSARY.md) |
| Find the files for a chapter | [Chapter map](book-resources/CHAPTER_MAP.md) |

## Run your first lab

You need Python 3.10 or later.

```bash
git clone https://github.com/musaabhasan/ml-for-cybersecurity.git
cd ml-for-cybersecurity/book-resources
pip install -r requirements.txt
python labs/lab1_endpoint_baselines.py
```

## The labs

| Lab | Question | Result |
|---|---|---|
| 1 | Does one endpoint baseline fit every host? | A baseline per role raised recall from 0.43 to 0.62 |
| 2 | Will a DGA detector recognise a new family? | It seemed to, until name length stopped giving it away |
| 3 | Can timing alone reveal a beacon? | Yes, but it flags every software updater too |
| 4 | Can you trust a vulnerability score? | A plain formula gave an exploited gateway 7 days |
| 5 | Why does "99% precision" disappoint? | Precision fell from 1.00 to 0.18 as attacks became rarer |
| 6 | Is impossible travel enough? | Any two weak signals beat it, with 90% fewer alerts |
| 7 | Is your phishing test too easy? | Recall fell from 0.98 to 0.43 on unseen campaigns |
| 8 | Which cloud actions deserve an alert? | New *and* sensitive cut false alarms from more than 20 to 3 |
| 9 | What if attackers are in the baseline? | A little helped; a lot made it miss most attacks |

All data is synthetic. The results show how methods behave, not how they will perform on your network.

## Safe use

Everything here is for defending systems you own or are authorised to protect. The scripts write reports and proposals, and never block or isolate anything. Nothing here can change a system.

Nothing here is legal advice. Get legal and privacy approval before collecting data about people. All names, hosts, and domains in the data are computer-generated, and any resemblance to real ones is a coincidence.

Product and organisation names belong to their owners. This project is independent, and none of them has sponsored or approved it.

## Questions and corrections

[Open an issue](https://github.com/musaabhasan/ml-for-cybersecurity/issues). Please do not include real logs, addresses, or names.

## Licence and citation

The code is under the [MIT licence](LICENSE). That covers the Python files, the configuration files, and the sample data. The written material (the Markdown files) is © 2026 Musaab Hasan: you may read it, link to it, and use it for teaching with credit. Please ask before republishing it.

To cite this work, use **Cite this repository** on the right.
