#!/bin/bash
# ============================================================
#  SSH AI - Unban IP Tool
#  Usage: bash /opt/ssh-ai/unban.sh
# ============================================================

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

echo -e "============================================"
echo -e "   SSH AI - Unban IP Tool"
echo -e "============================================"
echo ""

# Show currently banned IPs
echo -e "IP dang bi ban:"
BANNED=$(sudo fail2ban-client status sshd-ai 2>/dev/null | grep 'Banned IP' | sed 's/.*Banned IP list:\s*//')
if [ -z "$BANNED" ]; then
    echo -e "  (Khong co IP nao bi ban)"
    echo ""
    exit 0
fi
echo -e "  ${BANNED}"
echo ""

# Ask for IP
read -p "Nhap IP can unban (hoac 'all' de unban tat ca): " IP_INPUT

if [ -z "$IP_INPUT" ]; then
    echo -e "Khong nhap IP. Thoat."
    exit 1
fi

if [ "$IP_INPUT" = "all" ]; then
    for ip in $BANNED; do
        ip=$(echo "$ip" | tr -d ',')
        sudo fail2ban-client set sshd-ai unbanip "$ip" >/dev/null 2>&1
        echo -e "  ✓ Unban: $ip"
    done
    echo ""
    echo -e "Da unban tat ca IP."
else
    sudo fail2ban-client set sshd-ai unbanip "$IP_INPUT" >/dev/null 2>&1
    if [ $? -eq 0 ]; then
        echo -e "✓ Da unban thanh cong: $IP_INPUT"
    else
        echo -e "✗ Khong the unban $IP_INPUT (co the IP khong nam trong danh sach ban)"
    fi
fi

echo ""
echo -e "Danh sach ban hien tai:"
REMAINING=$(sudo fail2ban-client status sshd-ai 2>/dev/null | grep 'Banned IP' | sed 's/.*Banned IP list:\s*//')
if [ -z "$REMAINING" ]; then
    echo -e "  (Khong con IP nao bi ban)"
else
    echo -e "  ${REMAINING}"
fi
