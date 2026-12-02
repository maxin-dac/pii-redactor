# 🛡️ PII Redactor

[Français] | [English](README.md)

PII Redactor est un outil qui applique des protections sur un fichier csv. Il détecte les colonnes sensibles, applique un plan de protection par colonne - masquage, généralisation, tokenization déterministe, pseudonymisation déterministe, suppression de lignes ou de colonnes - et garantit une cible de k-anonymité sur les quasi-identifiants par généralisation progressive.

![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat&logo=python&logoColor=white)
![Streamlit 1.44+](https://img.shields.io/badge/Streamlit-1.44%2B-FF4B4B?style=flat&logo=streamlit&logoColor=white)
![pandas 2.2+](https://img.shields.io/badge/pandas-2.2%2B-150458?style=flat&logo=pandas&logoColor=white)
![charset-normalizer 3.3.2+](https://img.shields.io/badge/charset--normalizer-3.3.2%2B-4B8BBE?style=flat&logo=python&logoColor=white)
![pytest 8.0+](https://img.shields.io/badge/pytest-8.0%2B-0A9EDC?style=flat&logo=pytest&logoColor=white)
![pytest-cov 5.0+](https://img.shields.io/badge/pytest--cov-5.0%2B-0A9EDC?style=flat&logo=pytest&logoColor=white)

![aperçu](assets/screenshots/aperçu.png)

## Fonctionnalités

- Import d’un CSV avec détection automatique de l’encodage et du séparateur.
- Détection des colonnes sensibles avec les heuristiques de privacy-risk-lens : emails, téléphones, noms, adresses, identifiants nationaux, données de santé, quasi-identifiants (code postal, date de naissance, âge, ville…).
- Application d’une technique par colonne :
  - **masquage** — masquage partiel conscient du type (j***@***.fr, 06*****678, P***)
  - **généralisation** — valeurs plus grossières mais utiles (code postal -> département, date de naissance -> année, âge -> tranche de 10 ans, adresse -> type de voie)
  - **tokenization** — jetons SHA-256 salés déterministes (valeurs égales -> jetons égaux : les données restent joignables)
  - **pseudonymisation** — fausses valeurs réalistes déterministes (noms, emails, téléphones, adresses) sans dépendance externe
  - **suppression de lignes** — retirer les lignes portant un identifiant direct
  - **suppression de colonne** — retirer la colonne entièrement
- Application d’une cible de k-anonymité : les quasi-identifiants sont généralisés progressivement (deux niveaux) jusqu’à ce que k_min atteigne la cible, sinon le k atteint est rapporté honnêtement.
- Comparaison avant/après : détections restantes, k-anonymité avant/après, journal des transformations, aperçu du dataset protégé.
- Export du CSV protégé, du plan de protection et du justificatif (JSON, Markdown, HTML).
- Interface commutable entre français et anglais.

## Démo en ligne

Tester l'application en ligne :

<p align="left">
  <a href="https://csv-pii-redactor.streamlit.app/" target="_blank">
    <img src="https://img.shields.io/badge/Ouvrir_Streamlit_Cloud-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white" alt="Ouvrir Streamlit Cloud" />
  </a>
</p>

## Exécution en local

```bash
git clone https://github.com/maxin-dac/pii-redactor.git
cd pii-redactor
python -m venv .venv
source .venv/bin/activate  # Windows : .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

## Docker

```bash
docker build -t pii-redactor .
docker run -p 8501:8501 pii-redactor
```

## Fonctionnement

- La détection réutilise les profils de privacy-risk-lens (y compris l’exclusion des datetimes ISO sur les regex téléphone) et ajoute une technique suggérée par catégorie.
- Toutes les techniques sont déterministes : la même valeur avec le même sel produit toujours la même sortie, les données protégées restent joignables entre exécutions et entre colonnes.
- La k-anonymité est mesurée sur l’ensemble des quasi-identifiants (mêmes sémantiques que privacy-risk-lens : pires combinaisons rapportées avec les vrais tuples de valeurs) ; l’application généralise niveau par niveau (fin puis grossier) et s’arrête dès que k_min atteint la cible. Si la cible est inatteignable, le k atteint est rapporté et la suppression de lignes est recommandée.

## Données et limites

- Les fichiers sont traités entièrement en mémoire ; rien n’est envoyé nulle part.
- La tokenization et la pseudonymisation déterministes n’apportent PAS de garanties cryptographiques par elles-mêmes : gardez le sel secret et traitez la correspondance comme une donnée sensible.
- Un rapport de k-anonymité ne couvre ni la l-diversité ni la t-closeness ; un attaquant avec des connaissances auxiliaires peut encore réidentifier des lignes.
- Le justificatif est une aide à la décision, pas une certification juridique (RGPD ou autre).

## Structure du projet

```
app.py                  # point d'entrée + ROUTES
core/
  detection.py          # détection PII (heuristiques privacy-risk-lens)
  redaction.py          # masquage / généralisation / tokenization / pseudonymisation
  k_anonymity.py        # mesure k + généralisation progressive
  io.py                 # lecture CSV (détection encodage/séparateur)
report/exporters.py     # exporteurs du justificatif
ui/                     # thème, navigation, composants
i18n/                   # catalogues FR/EN
tests/                  # tests unitaires
```

## Licence

MIT — voir [LICENSE](LICENSE).

## Auteur

Maxime NDACLEU - Data Analyst & BI

![GitHub](https://img.shields.io/badge/GitHub-maxin--dac-181717?style=flat&logo=github&logoColor=white)
![LinkedIn](https://img.shields.io/badge/LinkedIn-maximendacleu-0A66C2?style=flat&logo=linkedin&logoColor=white)
