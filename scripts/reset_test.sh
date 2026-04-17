#!/bin/bash
# Reset trang thai truoc moi lan test tren VPS

echo "============================================"
echo "  RESET TRANG THAI HE THONG (VPS)"
echo "============================================"

# 1. Unban tat ca IP
echo "[1/5] Reset Fail2Ban..."
for jail in sshd sshd-ai; do
    BANNED=$(fail2ban-client status $jail 2>/dev/null | grep "Banned IP" | sed 's/.*://;s/^ *//')
    if [ -n "$BANNED" ]; then
        for ip in $BANNED; do
            fail2ban-client set $jail unbanip $ip 2>/dev/null
            echo "  Unbanned: $ip ($jail)"
        done
    fi
done

# 2. Xoa log files
echo "[2/5] Xoa log files..."
for f in alerts.jsonl es_events.jsonl realtime_monitor.log ban_list.txt; do
    > /opt/ssh-ai/logs/$f 2>/dev/null
done
echo "  Done"

# 3. Xoa sincedb
echo "[3/5] Reset Logstash sincedb..."
docker exec sshai-logstash rm -f /tmp/sincedb_es_events /tmp/sincedb_alerts 2>/dev/null
echo "  Done"

# 4. Xoa ES indices
echo "[4/5] Xoa Elasticsearch data cu..."
curl -s -X DELETE "http://localhost:9200/ssh-ai-*" > /dev/null 2>&1
echo "  Done"

# 5. Restart services
echo "[5/5] Restart services..."
cd /opt/ssh-ai && docker compose restart logstash 2>/dev/null
systemctl restart fail2ban
systemctl restart ssh-ai-monitor 2>/dev/null
echo "  Done"

echo ""
echo "  RESET HOAN TAT! He thong san sang test."
echo "============================================"
