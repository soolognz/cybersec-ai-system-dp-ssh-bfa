#!/bin/bash
# ============================================================
# TAO KIBANA DATA VIEWS VA DASHBOARD CHUYEN NGHIEP
# Chay sau khi ELK da khoi dong
# ============================================================

KIBANA_URL="http://localhost:5601/kibana"
ES_URL="http://localhost:9200"

echo "============================================"
echo "  SETUP KIBANA DASHBOARD"
echo "============================================"

# Doi Kibana san sang
echo "[*] Doi Kibana san sang..."
for i in $(seq 1 60); do
    if curl -s "$KIBANA_URL/api/status" 2>/dev/null | grep -q '"overall":{"level":"available"'; then
        echo "  Kibana OK!"
        break
    fi
    sleep 5
    echo "  Doi... ($i)"
done

# --- Tao Data Views ---
echo "[1/3] Tao Data Views..."

# Data View: Alerts
curl -s -X POST "$KIBANA_URL/api/data_views/data_view" \
  -H 'kbn-xsrf: true' \
  -H 'Content-Type: application/json' \
  -d '{
    "data_view": {
      "title": "ssh-ai-alerts-*",
      "name": "SSH AI Alerts",
      "timeFieldName": "@timestamp"
    }
  }' > /dev/null 2>&1

# Data View: Detections
curl -s -X POST "$KIBANA_URL/api/data_views/data_view" \
  -H 'kbn-xsrf: true' \
  -H 'Content-Type: application/json' \
  -d '{
    "data_view": {
      "title": "ssh-ai-detections-*",
      "name": "SSH AI Detections",
      "timeFieldName": "@timestamp"
    }
  }' > /dev/null 2>&1

echo "  Data Views created!"

# --- Tao Dashboard bang Saved Objects API ---
echo "[2/3] Tao Dashboard panels..."

# Import dashboard via saved objects
curl -s -X POST "$KIBANA_URL/api/saved_objects/_import?overwrite=true" \
  -H 'kbn-xsrf: true' \
  --form file=@/opt/ssh-ai/deploy/elk/kibana/dashboard.ndjson > /dev/null 2>&1

echo "  Dashboard imported!"

echo "[3/3] Hoan tat!"
echo ""
echo "  Truy cap dashboard:"
echo "  http://<YOUR_VPS_PUBLIC_IP>:8443/kibana/app/dashboards"
echo "============================================"
