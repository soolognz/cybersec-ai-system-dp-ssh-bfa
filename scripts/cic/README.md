# CIC-IDS-2017 processing scripts

Adapted from \`cybersec-capst/src/{data_collection,feature_engineering}/\`.

| Script | Purpose |
|---|---|
| cic_loader.py | Load CIC-IDS-2017 CSVs, filter SSH-Patator flows, label |
| cic_features.py | Extract network-flow features (10 selected for modeling) |

These are utility modules — they expect the cybersec-capst project conventions
(\`from src.utils.logger import setup_logger\` etc.). To run standalone, either:
1. Pip-install cybersec-capst as a package, OR
2. Inline the small dependencies (logger, paths)

The current results in \`/opt/ssh-ai/results/cic_ids_2017/\` were produced by running these
scripts inside the cybersec-capst environment. Re-running them on \`/opt/ssh-ai\` requires
adapting the import paths.
