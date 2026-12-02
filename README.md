# 🛡️ PII Redactor

English | [Français](README.fr.md)

PII Redactor is a tool which applies protections on csv files. It detects sensitive columns, then applies a protection plan per column - masking, generalization, deterministic tokenization, deterministic pseudonymization, row suppression or column drop - and enforces a k-anonymity target on quasi-identifiers by progressive generalization.

![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat&logo=python&logoColor=white)
![Streamlit 1.44+](https://img.shields.io/badge/Streamlit-1.44%2B-FF4B4B?style=flat&logo=streamlit&logoColor=white)
![pandas 2.2+](https://img.shields.io/badge/pandas-2.2%2B-150458?style=flat&logo=pandas&logoColor=white)
![charset-normalizer 3.3.2+](https://img.shields.io/badge/charset--normalizer-3.3.2%2B-4B8BBE?style=flat&logo=python&logoColor=white)
![pytest 8.0+](https://img.shields.io/badge/pytest-8.0%2B-0A9EDC?style=flat&logo=pytest&logoColor=white)
![pytest-cov 5.0+](https://img.shields.io/badge/pytest--cov-5.0%2B-0A9EDC?style=flat&logo=pytest&logoColor=white)

![overview](assets/screenshots/overview.png)

## Capabilities

- Import a CSV with automatic encoding and delimiter detection.
- Detect sensitive columns with the privacy-risk-lens heuristics: emails, phones, names, addresses, national identifiers, health data, quasi-identifiers (postal code, birth date, age, city...).
- Apply one technique per column:
  - **masking** - type-aware partial masking (j***@***.fr, 06*****678, P***)
  - **generalization** - coarser but useful values (postal code -> department, birth date -> year, age -> 10-year band, address -> street type)
  - **tokenization** - deterministic salted SHA-256 tokens (equal values give equal tokens: the data stays joinable)
  - **pseudonymization** - deterministic realistic fakes (names, emails, phones, addresses) built without external dependencies
  - **row suppression** - remove rows carrying a direct identifier
  - **column drop** - remove a column entirely
- Enforce a k-anonymity target: quasi-identifiers are progressively generalized (two levels) until k_min reaches the target, or the achieved k is reported honestly.
- Compare before/after: detections remaining, k-anonymity before/after, transformation log, protected dataset preview.
- Export the protected CSV, the protection plan and the compliance report (JSON, Markdown, HTML).
- Switch the interface between French and English.

## Live demo

Try the app online:

<p align="left">
  <a href="https://csv-pii-redactor.streamlit.app/" target="_blank">
    <img src="https://img.shields.io/badge/Open_Streamlit_Cloud-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white" alt="Open Streamlit Cloud" />
  </a>
</p>

## Run locally

```bash
git clone https://github.com/maxin-dac/pii-redactor.git
cd pii-redactor
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

## Docker

```bash
docker build -t pii-redactor .
docker run -p 8501:8501 pii-redactor
```

## How it works

- Detection reuses the privacy-risk-lens profiles (including the ISO-datetime exclusion on phone regexes) and adds a suggested technique per category.
- Every technique is deterministic: the same input value plus the same salt always produces the same output, so redacted datasets stay joinable across runs and columns.
- k-anonymity is measured on the quasi-identifier set (same semantics as privacy-risk-lens: worst combinations reported as real value tuples); enforcement generalizes level by level (fine, then coarse) and stops as soon as k_min reaches the target. When the target cannot be reached, the achieved k is reported and row suppression is recommended.

## Data handling and limitations

- Files are processed entirely in memory; nothing is uploaded anywhere.
- Deterministic tokenization and pseudonymization do NOT provide cryptographic guarantees by themselves: keep the salt secret and treat the mapping as sensitive data.
- A k-anonymity report does not cover l-diversity or t-closeness; an attacker with auxiliary knowledge may still re-identify rows.
- The compliance report is a decision-support artifact, not a legal certification (RGPD or otherwise).

## Project structure

```
app.py                  # entry point + ROUTES
core/
  detection.py          # PII detection (privacy-risk-lens heuristics)
  redaction.py          # masking / generalization / tokenization / pseudonymization
  k_anonymity.py        # k measurement + progressive generalization
  io.py                 # CSV reading (encoding/delimiter detection)
report/exporters.py     # compliance report exporters
ui/                     # theme, nav, components
i18n/                   # FR/EN catalogs
tests/                  # unit tests
```

## License

MIT - see [LICENSE](LICENSE).

## Author

Maxime NDACLEU - Data Analyst & BI

![GitHub](https://img.shields.io/badge/GitHub-maxin--dac-181717?style=flat&logo=github&logoColor=white)
![LinkedIn](https://img.shields.io/badge/LinkedIn-maximendacleu-0A66C2?style=flat&logo=linkedin&logoColor=white)
