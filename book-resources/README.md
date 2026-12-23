# Book resources: Machine Learning for Cybersecurity

| Start here if you are | Open |
|---|---|
| A reader | [WORKBOOK.md](WORKBOOK.md) and [GLOSSARY.md](GLOSSARY.md) |
| A teacher | [INSTRUCTOR_GUIDE.md](INSTRUCTOR_GUIDE.md) |
| Looking for one chapter | [CHAPTER_MAP.md](CHAPTER_MAP.md) |

`templates/` holds a data contract, a completed model card, and a weekly review sheet.

## Run the labs

Run these from this folder:

```powershell
pip install -r requirements.txt
python labs/lab1_endpoint_baselines.py
python -m pytest tests
```

Most labs take seconds; Lab 9 takes up to a minute. All data is synthetic, and the domains use the reserved `.example` ending.

The lab models are written for learning. Results on synthetic data show how a method behaves; they do not predict its performance on your network. Use the labs only for defensive work on systems you are authorised to protect.
