# SSH-AI: Architecture & Flow Diagrams

## DIAGRAM 1: SYSTEM ARCHITECTURE (Component-Level)

Reference Framework: NIDS Architecture - Patcha & Park (2007), "Intrusion Detection: A Survey"
Reference: ELK Stack - Elastic N.V. Official Architecture

```
+===========================================================================+
|                        SSH-AI DETECTION SYSTEM                            |
|                   Ubuntu 24.04 / Kernel 6.8.0-90                          |
+===========================================================================+
|                                                                           |
|  +-----------------+         +----------------------------------------+   |
|  |   SSH Server    |         |     DETECTION ENGINE (Python 3.12)     |   |
|  |   (OpenSSH)     |         |     06_realtime_monitor.py             |   |
|  |                 |  tail   |                                        |   |
|  | /var/log/       |-------->|  +----------------------------------+  |   |
|  |  auth.log       |  -f     |  | Log Parser                      |  |   |
|  |                 |         |  | (Regex: SSHD_ISO + SYSLOG)       |  |   |
|  +-----------------+         |  +-----------------|----------------+  |   |
|        ^                     |                    |                    |   |
|        |                     |                    v                    |   |
|  +-----|-----+               |  +----------------------------------+  |   |
|  | Attacker  |               |  | Feature Extractor               |  |   |
|  | / User    |               |  | (14 features, 2-min window)     |  |   |
|  | SSH conn  |               |  | Ref: Sperotto et al. 2009       |  |   |
|  +-----------+               |  +-----------------|----------------+  |   |
|                              |                    |                    |   |
|                              |                    v                    |   |
|                              |  +----------------------------------+  |   |
|                              |  | Isolation Forest Model           |  |   |
|                              |  | (scikit-learn, contamination=2%) |  |   |
|                              |  | AUC-ROC: 0.9832                 |  |   |
|                              |  | Ref: Liu, Ting, Zhou 2008       |  |   |
|                              |  +-----------------|----------------+  |   |
|                              |                    |                    |   |
|                              |                    v                    |   |
|                              |  +----------------------------------+  |   |
|                              |  | Graduated Dynamic Threshold      |  |   |
|                              |  | + EWMA Smoothing (alpha=0.5)     |  |   |
|                              |  | + Adaptive Trust Score           |  |   |
|                              |  | Ref: Sommer & Paxson 2010       |  |   |
|                              |  |      Lucas & Saccucci 1990       |  |   |
|                              |  |      Josang et al. 2007          |  |   |
|                              |  +------|-------------|------------+   |   |
|                              |         |             |                |   |
|                              |    CRITICAL       WARNING              |   |
|                              |         |             |                |   |
|                              +---------|-------------|----------------+   |
|                                        |             |                    |
|                 +----------------------+             |                    |
|                 |                                    |                    |
|                 v                                    v                    |
|  +-----------------------------+    +------------------------------+     |
|  |  RESPONSE: Fail2Ban         |    |  LOGGING: JSONL Output       |     |
|  |  Jail: sshd-ai              |    |                              |     |
|  |  bantime: 7200s (2h)        |    |  alerts.jsonl ---+           |     |
|  |  action: iptables DROP      |    |  es_events.jsonl-|--+        |     |
|  |  Ref: Patcha & Park 2007    |    |                  |  |        |     |
|  |  (Hybrid IDS approach)      |    +------------------|--|--------+     |
|  +-----------------------------+                       |  |              |
|                                                        |  |              |
|  +-----------------------------------------------------|--|----------+   |
|  |              ELK STACK (Docker Compose)              |  |          |   |
|  |                                                      v  v          |   |
|  |  +------------------+   +-----------+   +-------------------+     |   |
|  |  | Logstash 8.12    |-->| Elastic-  |-->| Kibana 8.12       |     |   |
|  |  | - File input     |   | search    |   | - 4 Dashboards    |     |   |
|  |  | - GeoIP filter   |   | 8.12      |   | - IP Summary      |     |   |
|  |  | - JSON codec     |   | (1 node)  |   | - Charts          |     |   |
|  |  +------------------+   +-----------+   | - Realtime        |     |   |
|  |                                         +-------------------+     |   |
|  +-------------------------------------------------------------------+   |
|                                        |                                  |
|  +-------------------------------------|------+                           |
|  |  Nginx Reverse Proxy (port 8443)    |      |                           |
|  |  - Basic Auth                       |      |                           |
|  |  - Proxy to Kibana :5601            |      |                           |
|  +-------------------------------------|------+                           |
|                                        |                                  |
+===========================================================================+
                                         |
                                         v
                                   [ Admin/User ]
                                   Browser :8443
```


## DIAGRAM 2: ML PIPELINE (Training Phase)

Reference Framework: CRISP-DM (Cross Industry Standard Process for Data Mining)
Reference: Wirth & Hipp (2000), "CRISP-DM: Towards a Standard Process Model for Data Mining"

```
+==========================================================================+
|               ML PIPELINE - CRISP-DM Framework                           |
|               (Offline Training Phase)                                   |
+==========================================================================+
|                                                                          |
|  PHASE 1: DATA COLLECTION & UNDERSTANDING                               |
|  +--------------------------------------------------------------------+  |
|  |  honeypot_auth.log (14.4 MB)    simulation_auth.log (5.8 MB)      |  |
|  |  (Real SSH attack data from     (Simulated normal + attack         |  |
|  |   honeypot server)               patterns)                         |  |
|  +------------------------------|-------|----------------------------+  |
|                                 |       |                              |
|                                 v       v                              |
|  PHASE 2: DATA PREPARATION                                            |
|  +--------------------------------------------------------------------+  |
|  |  01_parse_and_label.py                                             |  |
|  |  - Parse syslog + ISO 8601 timestamps                             |  |
|  |  - Extract events: accepted, failed, invalid_user, disconnect,    |  |
|  |    pam_auth_failure, max_retries, connection                      |  |
|  |  - Label: normal vs attack (based on known patterns)              |  |
|  +------------------------------|-------------------------------------+  |
|                                 |                                        |
|                                 v                                        |
|  PHASE 3: FEATURE ENGINEERING                                           |
|  +--------------------------------------------------------------------+  |
|  |  02_feature_engineering.py                                         |  |
|  |  Ref: Sperotto et al. 2009; Lakhina et al. 2005                  |  |
|  |                                                                    |  |
|  |  14 Features (2-minute sliding window per IP):                    |  |
|  |  +----------------------------+---------------------------------+ |  |
|  |  | Feature                    | Scientific Basis                | |  |
|  |  |----------------------------|-------- ------------------------| |  |
|  |  | fail_count                 | Sperotto 2009 - primary         | |  |
|  |  | unique_usernames           | Sperotto 2009 - credential enum | |  |
|  |  | fail_rate                  | Sperotto 2009 - ratio metric    | |  |
|  |  | avg_time_between_events    | Hofstede 2014 - timing          | |  |
|  |  | min_time_between_events    | Hofstede 2014 - burst detect    | |  |
|  |  | invalid_user_count         | Sperotto 2009 - invalid enum    | |  |
|  |  | unique_ports               | Hofstede 2014 - port diversity  | |  |
|  |  | max_retries_flag           | PAM config indicator            | |  |
|  |  | event_density              | Hofstede 2014 - rate metric     | |  |
|  |  | username_entropy           | Lakhina 2005 - distribution     | |  |
|  |  | has_accepted               | Session outcome indicator       | |  |
|  |  | pam_fail_count             | Authentication layer metric     | |  |
|  |  | disconnect_count           | Connection behavior metric      | |  |
|  |  | total_events               | Volume metric                   | |  |
|  |  +----------------------------+---------------------------------+ |  |
|  +------------------------------|-------------------------------------+  |
|                                 |                                        |
|                                 v                                        |
|  PHASE 4: MODELING                                                       |
|  +--------------------------------------------------------------------+  |
|  |  03_train_and_evaluate.py                                          |  |
|  |                                                                    |  |
|  |  3 Models Trained & Compared:                                     |  |
|  |  +--------------------+----------+----------+---------+---------+ |  |
|  |  | Model              | AUC-ROC  | F1-Score | Prec.   | Recall  | |  |
|  |  |--------------------|----------|----------|---------|---------|  |  |
|  |  | Isolation Forest   | 0.9832   | 0.9239   | 0.8693  | 0.9979  | |  |
|  |  | One-Class SVM      | 0.9989   | 0.9540   | 0.9161  | 0.9998  | |  |
|  |  | LOF                | 0.9963   | 0.9592   | 0.9250  | 0.9998  | |  |
|  |  +--------------------+----------+----------+---------+---------+ |  |
|  |                                                                    |  |
|  |  Selected: Isolation Forest (Liu et al. 2008)                     |  |
|  |  Reason: Best suited for real-time (O(n) scoring, no need for     |  |
|  |          neighbor computation unlike LOF/SVM)                      |  |
|  |  Params: contamination=0.02                                       |  |
|  +------------------------------|-------------------------------------+  |
|                                 |                                        |
|                                 v                                        |
|  PHASE 5: THRESHOLD CALIBRATION                                         |
|  +--------------------------------------------------------------------+  |
|  |  05_dynamic_threshold.py                                           |  |
|  |  Ref: Siris & Papagalou 2004; Lucas & Saccucci 1990              |  |
|  |                                                                    |  |
|  |  Quantile-based threshold from training scores:                   |  |
|  |  - warning_threshold = quantile(0.03) = +0.0050                  |  |
|  |  - attack_threshold  = quantile(0.005) = -0.0812                 |  |
|  |  - EWMA alpha = 0.5                                              |  |
|  |                                                                    |  |
|  |  Output: dynamic_threshold_config.json                            |  |
|  +------------------------------|-------------------------------------+  |
|                                 |                                        |
|                                 v                                        |
|  PHASE 6: DEPLOYMENT                                                     |
|  +--------------------------------------------------------------------+  |
|  |  Output Artifacts:                                                 |  |
|  |  - isolation_forest_model.pkl  (1.8 MB)                          |  |
|  |  - scaler.pkl                  (919 B)                            |  |
|  |  - dynamic_threshold_config.json                                  |  |
|  |  - feature_cols.json                                              |  |
|  |                                                                    |  |
|  |  Deployed to: /opt/ssh-ai/models/                                 |  |
|  |  Used by: 06_realtime_monitor.py (systemd service)                |  |
|  +--------------------------------------------------------------------+  |
|                                                                          |
+==========================================================================+
```


## DIAGRAM 3: DETECTION FLOW (Real-time Decision Logic)

Reference: EWMA - Lucas & Saccucci 1990; Isolation Forest - Liu et al. 2008
Reference: Graduated Threshold - Sommer & Paxson 2010; Trust - Josang et al. 2007

```
+==========================================================================+
|            REAL-TIME DETECTION FLOW (per SSH event)                      |
+==========================================================================+

  /var/log/auth.log
       |
       v
  +--------------------+
  | 1. PARSE LOG LINE  |     Regex patterns:
  | (parse_log_line)   |     - SSHD_ISO_PATTERN
  |                    |     - SSHD_SYSLOG_PATTERN
  +---------|----------+     - ACCEPTED/FAILED/INVALID_USER/...
            |
            v
  +--------------------+
  | 2. CLASSIFY EVENT  |     event_type:
  |                    |     accepted | failed | invalid_user |
  |                    |     disconnect | connection | pam_fail
  +---------|----------+
            |
            v
  +--------------------+
  | 3. UPDATE STATE    |     Per-IP cumulative counters:
  | (process_event)    |     - ip_total_fails[ip] += 1
  |                    |     - ip_total_events[ip] += 1
  |                    |     - ip_events[ip].append(event)
  +---------|----------+
            |
            v
  +-------------------------+
  | 4. UPDATE TRUST SCORE   |     Ref: Josang et al. 2007
  | (update_trust)          |
  |                         |     if accepted:
  |  trust(ip) in [0, 1.0]  |       trust += 0.25 (max 1.0)
  |                         |       consecutive_fails = 0
  |                         |     if failed:
  |                         |       consecutive_fails += 1
  |                         |       if fails >= 5: trust = 0
  |                         |     decay: -0.05 per 10 min idle
  +-----------|-------------+
              |
              v
  +---------------------------+
  | 5. COMPUTE 14 FEATURES    |     Ref: Sperotto 2009, Hofstede 2014
  | (compute_features_for_ip) |          Lakhina et al. 2005
  |                           |
  | Sliding window: 2 min     |     Features = [fail_count,
  | Per-IP aggregation        |      unique_usernames, fail_rate,
  |                           |      avg_time, min_time,
  |                           |      invalid_user_count, unique_ports,
  |                           |      max_retries_flag, event_density,
  |                           |      username_entropy, has_accepted,
  |                           |      pam_fail_count, disconnect_count,
  |                           |      total_events]
  +-----------|---------------+
              |
              v
  +-------------------------------+
  | 6. ISOLATION FOREST SCORING   |     Ref: Liu, Ting, Zhou 2008
  | (model.decision_function)     |
  |                               |
  | X = scaler.transform(features)|     StandardScaler normalization
  | score = model.score(X)        |     score > 0: normal
  |                               |     score < 0: anomalous
  +-----------|-------------------+
              |
              v
  +-------------------------------+
  | 7. EWMA SMOOTHING             |     Ref: Lucas & Saccucci 1990
  |                                |
  | ewma(t) = 0.5 * score(t)      |     alpha = 0.5
  |         + 0.5 * ewma(t-1)     |     Smooths temporal fluctuations
  |                                |     Prevents single-event false alarms
  +-----------|--------------------+
              |
              v
  +---------------------------------------+
  | 8. GRADUATED DYNAMIC THRESHOLD         |
  |    (get_graduated_threshold)           |     Ref: Sommer & Paxson 2010
  |                                        |          Siris & Papagalou 2004
  |  Formula:                              |
  |  base = attack_threshold               |     attack_threshold = -0.0812
  |       + cumulative_fails * 0.01        |     (from quantile 0.5%)
  |                                        |
  |  trust_factor = 1 + trust * 1.5        |     Ref: Josang et al. 2007
  |  if base < 0:                          |
  |    eff_threshold = base * trust_factor |     Trust makes threshold
  |  else:                                 |     stricter (more negative)
  |    eff_threshold = base                |
  |                                        |
  |  ewma_threshold = eff_threshold * 0.75 |     EWMA is smoother,
  |                                        |     so threshold is 25% relaxed
  |                                        |
  |  Graduated Threshold Table:            |
  |  +-------+-----------+-------------+  |
  |  | Fails | Threshold | Trust=0.5   |  |
  |  |-------|-----------|-------------|  |
  |  |   0   |  -0.0812  |  -0.1218    |  |
  |  |   2   |  -0.0612  |  -0.0918    |  |
  |  |   4   |  -0.0412  |  -0.0618    |  |
  |  |   5   |  -0.0312  |  -0.0468    |  |
  |  |   7   |  -0.0112  |  -0.0168    |  |
  |  |  10   |  +0.0188  |  +0.0188    |  |
  |  +-------+-----------+-------------+  |
  +------------|---------------------------+
               |
               v
  +=========================================+
  |  9. DECISION LOGIC (predict)            |
  |                                         |
  |  +-----------------------------------+  |
  |  | cumulative_fails < 2?             |  |
  |  |   YES -> NORMAL (OK)       [EXIT] |  |
  |  +-----------------------------------+  |
  |                  | NO                   |
  |                  v                      |
  |  +-----------------------------------+  |
  |  | cumulative_fails >= 10?           |  |
  |  | (adjusted by trust)               |  |
  |  |   YES -> CRITICAL (BLOCK)  [EXIT] |  |
  |  +-----------------------------------+  |
  |                  | NO                   |
  |                  v                      |
  |  +-----------------------------------+  |
  |  | cumulative_fails >= 5?            |  |
  |  |   YES -> Check thresholds:        |  |
  |  |     score < eff_threshold?        |  |
  |  |       YES -> CRITICAL (BLOCK)     |  |
  |  |     ewma < ewma_threshold         |  |
  |  |     AND events >= 5?              |  |
  |  |       YES -> CRITICAL (BLOCK)     |  |
  |  |     ELSE -> fall through          |  |
  |  +-----------------------------------+  |
  |                  | NO or fall through   |
  |                  v                      |
  |  +-----------------------------------+  |
  |  | cumulative_fails >= 2?            |  |
  |  | AND (score < eff_threshold        |  |
  |  |   OR ewma < ewma_threshold)?     |  |
  |  |   YES -> WARNING (MONITOR)        |  |
  |  |   NO  -> NORMAL (OK)              |  |
  |  +-----------------------------------+  |
  |                                         |
  +=========================================+
               |
      +--------+--------+
      |                  |
  CRITICAL           WARNING / NORMAL
      |                  |
      v                  v
  +----------------+  +--------------------+
  | 10a. BLOCK IP  |  | 10b. LOG ALERT     |
  |                |  | (alerts.jsonl)     |
  | Fail2Ban:      |  | (es_events.jsonl)  |
  | fail2ban-client|  | Cooldown: 30s/IP   |
  |  set sshd-ai   |  +--------------------+
  |  banip <IP>    |
  |                |
  | iptables DROP  |
  | bantime: 2h    |
  +----------------+
```


## DIAGRAM 4: DATA FLOW (End-to-End)

```
+==========================================================================+
|                    END-TO-END DATA FLOW                                   |
+==========================================================================+

  [Attacker/User]
       |
       | SSH connection (port 22)
       v
  +-----------+        +-----------------+
  |  OpenSSH  |------->| /var/log/       |
  |  Server   | write  | auth.log        |
  +-----------+        +--------|--------+
                                |
                                | tail -f (real-time)
                                v
                  +---------------------------+
                  | ssh-ai-monitor.service    |
                  | (06_realtime_monitor.py)  |
                  |                           |
                  | Parse -> Features ->      |
                  | IF Score -> EWMA ->       |
                  | Graduated Threshold ->    |
                  | Decision                  |
                  +-----|------------|--------+
                        |            |
              +---------+    +-------+--------+
              |              |                |
              v              v                v
     +-------------+  +------------+  +---------------+
     | alerts.jsonl|  | es_events  |  | monitor_state |
     | (CRITICAL + |  | .jsonl     |  | .json         |
     |  WARNING)   |  | (all       |  | (persistent   |
     |             |  |  detections)|  |  IP state)    |
     +------|------+  +------|-----+  +---------------+
            |                |
            |    +-----------+
            |    |
            v    v
     +--------------+      +----------------+
     | Fail2Ban     |      | Logstash 8.12  |
     | (reads       |      | (file input)   |
     | alerts.jsonl |      |                |
     | for CRITICAL)|      | - JSON codec   |
     |              |      | - GeoIP filter |
     | maxretry: 1  |      | - Type routing |
     | bantime: 2h  |      +--------|-------+
     +---------|----+               |
               |                    v
               v           +-----------------+
     +---------------+     | Elasticsearch   |
     | iptables      |     | 8.12            |
     | -A INPUT      |     |                 |
     | -s <IP>       |     | Indices:        |
     | -j DROP       |     | ssh-ai-alerts-* |
     |               |     | ssh-ai-         |
     | (Block SSH    |     |  detections-*   |
     |  traffic)     |     +---------+-------+
     +---------------+               |
                                     v
                              +-------------+
                              | Kibana 8.12 |
                              |             |
                              | Dashboards: |
                              | Tab 1: IPs  |
                              | Tab 2: Chart|
                              | Tab 3: Summ |
                              | Tab 4: Real |
                              +------+------+
                                     |
                                     | Nginx :8443
                                     | (Basic Auth)
                                     v
                              +--------------+
                              | Admin Browser|
                              +--------------+
```


## DIAGRAM 5: GRADUATED DYNAMIC THRESHOLD VISUALIZATION

Reference: Sommer & Paxson 2010 (IEEE S&P) - Multi-factor adaptive thresholds
Reference: Siris & Papagalou 2004 - Adaptive threshold estimation

```
  Anomaly Score
       ^
       |
 +0.02 |                                              . . . . HARD BLOCK zone
       |                                         ....(fails >= 10)
 +0.01 |                                    ....
       |                               ....     Graduated Threshold
  0.00 |---------------------------....------- (trust = 0)
       |                      ....
 -0.01 |                 ....
       |            ....          - - - - - - Graduated Threshold
 -0.02 |       ....                            (trust = 0.5)
       |  ....
 -0.03 |..         <-- 5 fails: threshold = -0.0312
       |                (BLOCK zone begins here)
 -0.04 |  . . . . . . . . . Typical attack scores (-0.03 to -0.07)
       |
 -0.05 |
       |      WARNING zone (2-4 fails)
 -0.06 |  - - - -
       |              <-- 2 fails: threshold = -0.0612
 -0.07 |
       |
 -0.08 |__________  <-- Original attack_threshold = -0.0812
       |              (quantile 0.5% from training data)
 -0.09 |
       +----+----+----+----+----+----+----+----+----+----+----> Cumulative Fails
            0    1    2    3    4    5    6    7    8    9   10
                 |         |         |                   |
              NORMAL    WARNING   BLOCK              HARD BLOCK
              (safe)    (monitor)  (if score < threshold)  (forced)

  Legend:
  ....  = Graduated threshold line (trust=0): -0.0812 + fails * 0.01
  - - - = Graduated threshold line (trust=0.5): threshold * 1.75
  ===== = EWMA threshold: graduated * 0.75 (25% more lenient)

  Three Dynamic Dimensions:
  1. X-axis: Cumulative fails  -> threshold moves UP (more lenient)
  2. Curve shift: Trust score  -> threshold moves DOWN (more strict)
  3. Temporal: EWMA smoothing  -> score smoothed over time (alpha=0.5)
```


## DIAGRAM 6: TRUST SCORE LIFECYCLE

Reference: Josang, Ismail, Boyd 2007 - "A Survey of Trust and Reputation Systems"
Reference: Fung et al. 2009 - "Trust Management for Host-Based Collaborative IDS"

```
  Trust Score
  1.0 |          +0.25    +0.25    +0.25    +0.25
      |            |        |        |        |
      |            v        v        v        v
  0.75|         [login]  [login]  [login]  [login]
      |         success  success  success  success
  0.50|                                       |
      |                                       | decay: -0.05/10min
  0.25|                                       |  (no activity)
      |                                       v
  0.0 |====[new IP]==========================[idle decay]========
      |                    |
      |                    | 5 consecutive fails
      |                    v
      |              [TRUST RESET]
      |              trust -> 0.0
      |
      +--------+--------+--------+--------+--------+-------> Time

  Trust Effect on Graduated Threshold:

  trust=0.0:  eff_threshold = -0.0812 + fails * 0.01
              (standard threshold)

  trust=0.5:  eff_threshold = (-0.0812 + fails * 0.01) * 1.75
              (75% stricter = harder to block)

  trust=1.0:  eff_threshold = (-0.0812 + fails * 0.01) * 2.50
              (150% stricter = very hard to block)

  Example at 5 fails:
  +----------+----------------+-----------------+
  | Trust    | Eff Threshold  | Meaning         |
  |----------|----------------|-----------------|
  | 0.0      | -0.0312        | Standard        |
  | 0.25     | -0.0429        | Slightly harder |
  | 0.50     | -0.0546        | Much harder     |
  | 1.00     | -0.0780        | Very hard       |
  +----------+----------------+-----------------+
```


## REFERENCES

All techniques mapped to peer-reviewed publications:

| Component | Technique | Primary Reference |
|-----------|-----------|-------------------|
| Anomaly Detection | Isolation Forest | Liu, Ting, Zhou. "Isolation Forest." IEEE ICDM 2008 |
| Feature Scaling | StandardScaler | Pedregosa et al. "Scikit-learn." JMLR 2011 |
| Score Smoothing | EWMA | Lucas, Saccucci. "EWMA Control Schemes." Technometrics 1990 |
| Dynamic Threshold | Quantile-based | Siris, Papagalou. "Adaptive Threshold Estimation." IFIP 2004 |
| Graduated Threshold | Multi-factor adaptive | Sommer, Paxson. "Outside the Closed World." IEEE S&P 2010 |
| Trust Score | Adaptive reputation | Josang, Ismail, Boyd. "Trust and Reputation Systems." Elsevier 2007 |
| Feature Design | SSH flow features | Sperotto et al. "SSH Brute-Force Detection." Springer 2009 |
| Feature Design | Entropy features | Lakhina, Crovella, Diot. "Mining Anomalies." ACM SIGCOMM 2005 |
| Feature Design | Timing features | Hofstede et al. "Detecting SSH via NetFlow." Springer 2014 |
| Hybrid IDS | ML + Rule-based | Patcha, Park. "Intrusion Detection: A Survey." Elsevier 2007 |
| False Positive | Min evidence | McHugh. "DARPA Evaluation Analysis." RAID 2000 |
| ML Pipeline | CRISP-DM | Wirth, Hipp. "CRISP-DM." SPSS Workshop 2000 |
