# cybersec-ai-system-dp-ssh-bfa

**AI-Driven SSH Brute-Force Detection &amp; Prevention System with Early Warning**

Capstone project — FPT University, IAP491 (Information Assurance).
Combines Isolation Forest anomaly detection with a novel three-factor dynamic threshold (graduated cumulative-fails · adaptive trust · EWMA pressure) and a five-layer graduated decision engine, deployed against a live Internet-facing VPS with Fail2Ban enforcement and an ELK telemetry stack.

- Median detection latency: **4.56 min (early warning) / 7.92 min (block)** over 625 unique attacker IPs
- Production telemetry: **100 % of blocking decisions** made by AI-driven layers; the static safety-net has never fired
- Fair three-model comparison (IF / OCSVM / LOF): all pairs statistically equivalent (McNemar p > 0.09)

See `docs/thesis/docx/thesis_report.md` (EN) or `thesis_report-vn.md` (VN) for the full write-up, and `docs/architect/` for the system-architecture diagrams (SVG).

---

## Repository layout

```
.
├── archive/              historical backups (.bak files cleaned, reset logs kept)
├── attempt-model/        fair-comparison JSON artefacts (Chapter 4 ground truth)
├── dashboard/            Sentinel FastAPI web dashboard (/overview, /watchlist, ...)
├── data/                 feature + config JSON (raw CSV excluded — see dataset/ README)
├── dataset/              CIC-IDS-2017 placeholder (download instructions only)
├── deploy/               systemd units, nginx, Kibana dashboard export, ELK config
├── docs/                 thesis (EN + VN), architecture SVG diagrams, references
├── docker-compose.yml    ELK stack + Kibana composition
├── elk/                  Logstash pipeline (ssh-ai.conf)
├── external_test/        external evaluation scripts (raw CSV excluded)
├── fail2ban/             sshd-ai jail configuration
├── models/               trained artefacts (Isolation Forest .joblib, StandardScaler, threshold config)
├── pipeline/             detection daemon, feature extraction, realtime monitor, evaluation scripts
├── results/              evaluation outputs (plots, metric CSVs, SHAP figures)
└── scripts/              utility scripts (benchmarking, reset, thesis-table generation)
```

## Quickstart

```bash
# 1. Clone the repo and install dependencies
git clone https://github.com/soolognz/cybersec-ai-system-dp-ssh-bfa.git
cd cybersec-ai-system-dp-ssh-bfa
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt         # scikit-learn, FastAPI, ...

# 2. Download CIC-IDS-2017 (see dataset/CIC-IDS-2017/README.md)

# 3. Launch the ELK + Kibana stack
docker compose up -d                    # requires docker + docker-compose

# 4. Configure Fail2Ban jail (optional, for real enforcement)
sudo cp fail2ban/jail.d/sshd-ai.conf /etc/fail2ban/jail.d/
sudo cp fail2ban/filter.d/sshd-ai.conf /etc/fail2ban/filter.d/
sudo systemctl restart fail2ban

# 5. Run the realtime monitor (requires root for /var/log/auth.log access)
export SSHAI_WHITELIST_IPS="127.0.0.1,::1,<your trusted IPs, comma-separated>"
sudo python3 pipeline/06_realtime_monitor.py --mode realtime --logfile /var/log/auth.log

# 6. Launch the Sentinel dashboard
python3 dashboard/run.py                # http://localhost:8000
```

## Configuration

Environment variables consumed by the monitor and dashboard:

| Variable | Default | Purpose |
|----------|---------|---------|
| `SSHAI_WHITELIST_IPS` | `127.0.0.1,::1` | Comma-separated admin IPs never blocked |
| `SENTINEL_SMTP_HOST` | _unset_ | SMTP host for alert emails (TLS-only) |
| `SENTINEL_SMTP_PORT` | `465` | SMTP port |
| `SENTINEL_SMTP_USER` | `""` | SMTP login user |
| `SENTINEL_SMTP_PASS` | `""` | SMTP login password |

No credentials are committed to the repo — provide them via environment at runtime.

## Reproducibility

All experimental results in the thesis can be reproduced by re-running the scripts in `pipeline/` and `scripts/`. Ground-truth JSON artefacts are committed:

- `attempt-model/fair_comparison_results.json` — Chapter 4.2 metrics
- `attempt-model/detection_latency_results.json` — Chapter 4.4 MTTD numbers
- `pipeline/results_statistical/cic_fixed_evaluation_results.json` — Chapter 4.3

## Security notes for contributors

- **Never commit real attacker IPs or admin IPs.** Use the env-var pattern from `pipeline/06_realtime_monitor.py`.
- **Never commit credentials.** `.env` files, `*.key`, `*.pem` are excluded by `.gitignore` by policy.
- **Never commit logs.** Live `logs/*.jsonl`, `*.log` are excluded.
- The hostname / public IP of any production deployment has been redacted to `<YOUR_VPS_HOSTNAME>` / `<YOUR_VPS_PUBLIC_IP>` in this repo. Replace with your own at deployment time.

## References

Full thesis with 89 open-access references: `docs/thesis/docx/thesis_report.md`.
Key citations: Liu, Ting, Zhou (2008) Isolation Forest; Roberts (1959) EWMA; Jøsang, Ismail, Boyd (2007) trust surveys; Arp et al. (2022) ML-security pitfalls; NIST SP 800-61 / SP 800-92 / SP 800-94.

## License

Research code — MIT License (see `LICENSE`).

## Contact

FPT University IA student · 2026.
Issues welcome on [GitHub Issues](https://github.com/soolognz/cybersec-ai-system-dp-ssh-bfa/issues).
