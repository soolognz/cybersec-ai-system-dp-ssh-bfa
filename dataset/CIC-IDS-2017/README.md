# CIC-IDS-2017 dataset

The raw `*.pcap_ISCX.csv` files (total ~844 MB) are **not committed** to this repo because of GitHub file-size limits.

To reproduce the Chapter 4.3 evaluation you need to download them yourself from the
University of New Brunswick Canadian Institute for Cybersecurity (free, registration required):

- https://www.unb.ca/cic/datasets/ids-2017.html

Expected files (place them in this folder):

```
Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv       ( 74 MB)
Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv  ( 74 MB)
Friday-WorkingHours-Morning.pcap_ISCX.csv             ( 56 MB)
Monday-WorkingHours.pcap_ISCX.csv                     (169 MB)
Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv (80 MB)
Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv (50 MB)
Tuesday-WorkingHours.pcap_ISCX.csv                    (129 MB)
Wednesday-workingHours.pcap_ISCX.csv                  (215 MB)
```

Citation:
I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization," in *Proc. ICISSP*, 2018.

Once downloaded, run `pipeline/09_cic_fixed_evaluation.py` to reproduce the
per-model metrics committed in `pipeline/results_statistical/cic_fixed_evaluation_results.json`.
