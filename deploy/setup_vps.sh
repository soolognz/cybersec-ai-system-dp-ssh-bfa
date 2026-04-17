#!/bin/bash
# ============================================================
# SETUP SSH AI DETECTION SYSTEM TREN VPS
# Chay voi quyen root tren VPS
# ============================================================

set -e

SSHAI_DIR="/opt/ssh-ai"
DEPLOY_DIR="/opt/ssh-ai/deploy"

echo "============================================"
echo "  SETUP SSH AI BRUTE-FORCE DETECTION"
echo "  VPS: $(hostname)"
echo "============================================"
echo ""

# --- 1. Tao thu muc ---
echo "[1/8] Tao thu muc..."
mkdir -p $SSHAI_DIR/{logs,models,data}
mkdir -p $DEPLOY_DIR/elk/logstash/pipeline
mkdir -p $DEPLOY_DIR/nginx

# --- 2. Cai dat Python venv ---
echo "[2/8] Setup Python environment..."
apt install -y python3-venv python3-pip > /dev/null 2>&1
cd $SSHAI_DIR
python3 -m venv venv
source venv/bin/activate
pip install numpy pandas scikit-learn joblib 2>&1 | tail -3

# --- 3. Cai dat Fail2Ban ---
echo "[3/8] Setup Fail2Ban..."
apt install -y fail2ban > /dev/null 2>&1

# Copy filter
cp $SSHAI_DIR/fail2ban/filter.d/sshd-ai.conf /etc/fail2ban/filter.d/sshd-ai.conf

# Tao jail.local cho VPS
cat > /etc/fail2ban/jail.local << 'JAILEOF'
[DEFAULT]
bantime = 3600
findtime = 600
maxretry = 5
backend = systemd

[sshd]
enabled = true
port = ssh
filter = sshd
logpath = /var/log/auth.log
maxretry = 5
bantime = 3600

[sshd-ai]
enabled = true
port = ssh
filter = sshd-ai
logpath = /opt/ssh-ai/logs/alerts.jsonl
backend = auto
maxretry = 1
bantime = 7200
findtime = 86400
action = %(action_)s
JAILEOF

# Tao file alerts truoc
touch $SSHAI_DIR/logs/alerts.jsonl
touch $SSHAI_DIR/logs/es_events.jsonl

systemctl restart fail2ban
echo "  Fail2Ban OK"

# --- 4. Setup Nginx reverse proxy ---
echo "[4/8] Setup Nginx reverse proxy cho Kibana..."

# Tao HTTP Basic Auth password
apt install -y apache2-utils > /dev/null 2>&1
htpasswd -bc /etc/nginx/.sshai_htpasswd admin SshAi@2026 > /dev/null 2>&1
echo "  Kibana login: admin / SshAi@2026"

# Copy nginx config
cp $DEPLOY_DIR/nginx/sshai-kibana.conf /etc/nginx/sites-enabled/sshai-kibana.conf

# Test va reload nginx
nginx -t && systemctl reload nginx
echo "  Nginx OK"

# --- 5. Update 06_realtime_monitor.py ---
echo "[5/8] Update AI Monitor config..."
sed -i 's|BASE_DIR = "/home/quocphuc/Duan"|BASE_DIR = "/opt/ssh-ai"|' $SSHAI_DIR/pipeline/06_realtime_monitor.py
echo "  Monitor config updated"

# --- 6. Copy docker-compose va pipeline ---
echo "[6/8] Setup ELK Stack..."
cp $DEPLOY_DIR/docker-compose.yml $SSHAI_DIR/docker-compose.yml
cp -r $DEPLOY_DIR/elk/* $SSHAI_DIR/elk/ 2>/dev/null
mkdir -p $SSHAI_DIR/elk/logstash/pipeline
cp $DEPLOY_DIR/elk/logstash/pipeline/ssh-ai.conf $SSHAI_DIR/elk/logstash/pipeline/ssh-ai.conf

# --- 7. Start ELK ---
echo "[7/8] Starting ELK Stack (mat vai phut)..."
cd $SSHAI_DIR
docker compose up -d 2>&1 | tail -5

# Doi ES healthy
echo "  Doi Elasticsearch khoi dong..."
for i in $(seq 1 60); do
    if curl -s http://localhost:9200/_cluster/health 2>/dev/null | grep -q '"status":"green"\|"status":"yellow"'; then
        echo "  Elasticsearch OK!"
        break
    fi
    sleep 5
done

# --- 8. Tao Elasticsearch index template ---
echo "[8/8] Tao index templates..."
curl -s -X PUT "http://localhost:9200/_index_template/ssh-ai-detections-template" \
  -H 'Content-Type: application/json' -d '{
  "index_patterns": ["ssh-ai-detections-*"],
  "priority": 10,
  "template": {
    "settings": { "number_of_shards": 1, "number_of_replicas": 0 },
    "mappings": {
      "properties": {
        "@timestamp": { "type": "date" },
        "source_ip": { "type": "ip" },
        "alert_level": { "type": "keyword" },
        "detection_label": { "type": "keyword" },
        "anomaly_score": { "type": "float" },
        "ewma_score": { "type": "float" },
        "fail_count": { "type": "integer" },
        "unique_usernames": { "type": "integer" },
        "event_density": { "type": "float" },
        "event_type": { "type": "keyword" },
        "geoip": {
          "properties": {
            "location": { "type": "geo_point" },
            "country_name": { "type": "keyword" },
            "city_name": { "type": "keyword" },
            "region_name": { "type": "keyword" }
          }
        }
      }
    }
  }
}' > /dev/null

curl -s -X PUT "http://localhost:9200/_index_template/ssh-ai-alerts-template" \
  -H 'Content-Type: application/json' -d '{
  "index_patterns": ["ssh-ai-alerts-*"],
  "priority": 10,
  "template": {
    "settings": { "number_of_shards": 1, "number_of_replicas": 0 },
    "mappings": {
      "properties": {
        "@timestamp": { "type": "date" },
        "ip": { "type": "ip" },
        "alert_level": { "type": "keyword" },
        "label": { "type": "keyword" },
        "anomaly_score": { "type": "float" },
        "ewma_score": { "type": "float" },
        "action": { "type": "keyword" },
        "geoip": {
          "properties": {
            "location": { "type": "geo_point" },
            "country_name": { "type": "keyword" },
            "city_name": { "type": "keyword" },
            "region_name": { "type": "keyword" }
          }
        }
      }
    }
  }
}' > /dev/null

echo ""
echo "  Index templates created!"

# --- Tao systemd service cho AI Monitor ---
cat > /etc/systemd/system/ssh-ai-monitor.service << 'SVCEOF'
[Unit]
Description=SSH AI Brute-force Detection Monitor
After=network.target fail2ban.service

[Service]
Type=simple
User=root
WorkingDirectory=/opt/ssh-ai
ExecStart=/opt/ssh-ai/venv/bin/python3 /opt/ssh-ai/pipeline/06_realtime_monitor.py --mode realtime --logfile /var/log/auth.log
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
SVCEOF

systemctl daemon-reload
echo "  Systemd service created (ssh-ai-monitor)"

# --- Open firewall port ---
ufw allow 8443/tcp > /dev/null 2>&1

echo ""
echo "============================================"
echo "  SETUP HOAN TAT!"
echo "============================================"
echo ""
echo "  Dang nhap Kibana:"
echo "    URL:  http://<YOUR_VPS_PUBLIC_IP>:8443/kibana"
echo "    User: admin"
echo "    Pass: SshAi@2026"
echo ""
echo "  Quan ly AI Monitor:"
echo "    Start:  systemctl start ssh-ai-monitor"
echo "    Stop:   systemctl stop ssh-ai-monitor"
echo "    Status: systemctl status ssh-ai-monitor"
echo "    Log:    journalctl -u ssh-ai-monitor -f"
echo ""
echo "  Quan ly ELK:"
echo "    cd /opt/ssh-ai && docker compose ps"
echo "    cd /opt/ssh-ai && docker compose logs -f"
echo ""
echo "  Reset truoc khi test:"
echo "    bash /opt/ssh-ai/scripts/reset_test.sh"
echo "============================================"
