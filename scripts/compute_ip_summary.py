#!/usr/bin/env python3
import json, urllib.request, urllib.error
from datetime import datetime, timezone

ES = 'http://localhost:9200'
OUT_IDX = 'ssh-ai-ip-summary'

def es_query(path, body=None):
    data = json.dumps(body).encode() if body else None
    req = urllib.request.Request(ES + path, data=data, method='POST' if data else 'GET',
        headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read())

def es_put(path, body):
    data = json.dumps(body).encode()
    req = urllib.request.Request(ES + path, data=data, method='PUT',
        headers={'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError:
        pass

def calc_speed(attempts, first_str, last_str):
    """Tinh toc do tan cong: so lan / gio (don vi dong nhat)"""
    try:
        t1 = datetime.fromisoformat(first_str.replace('Z', '+00:00'))
        t2 = datetime.fromisoformat(last_str.replace('Z', '+00:00'))
        hours = max((t2 - t1).total_seconds() / 3600, 1)
        return round(attempts / hours, 2)
    except Exception:
        return 0

def get_alerts_data():
    body = {'size': 0, 'aggs': {'ips': {'terms': {'field': 'ip', 'size': 10000}, 'aggs': {
        'total_fails': {'max': {'field': 'total_fails'}},
        'max_trust': {'max': {'field': 'trust_score'}},
        'min_anomaly': {'min': {'field': 'anomaly_score'}},
        'last_seen': {'max': {'field': '@timestamp'}},
        'first_seen': {'min': {'field': '@timestamp'}},
        'critical_cnt': {'filter': {'term': {'alert_level': 'CRITICAL'}}},
        'block_cnt': {'filter': {'term': {'action': 'BLOCK'}}},
        'country': {'terms': {'field': 'geoip.geo.country_name.keyword', 'size': 1}}
    }}}}
    result = es_query('/ssh-ai-alerts-*/_search', body)
    data = {}
    for b in result['aggregations']['ips']['buckets']:
        ip = b['key']
        cb = b['country']['buckets']
        first_str = b['first_seen']['value_as_string']
        last_str = b['last_seen']['value_as_string']
        failed = b['total_fails']['value'] or 0
        data[ip] = {
            'alert_count': b['doc_count'],
            'failed_logins': failed,
            'alert_speed': calc_speed(failed, first_str, last_str),
            'trust_score': round(b['max_trust']['value'] or 0, 4),
            'anomaly_score': round(b['min_anomaly']['value'] or 0, 4),
            'critical_count': b['critical_cnt']['doc_count'],
            'block_count': b['block_cnt']['doc_count'],
            'last_seen': last_str,
            'first_seen': first_str,
            'country': cb[0]['key'] if cb else ''
        }
    return data

def get_blocked_data():
    body = {'size': 0, 'aggs': {'ips': {'terms': {'field': 'ip', 'size': 10000}, 'aggs': {
        'max_pkts': {'max': {'field': 'packets_after_block'}},
        'max_bytes': {'max': {'field': 'bytes_after_block'}}
    }}}}
    result = es_query('/sshai-blocked-attempts/_search', body)
    data = {}
    for b in result['aggregations']['ips']['buckets']:
        data[b['key']] = {
            'attempts_after_block': int(b['max_pkts']['value'] or 0),
            'bytes_after_block': int(b['max_bytes']['value'] or 0)
        }
    return data

def get_username_data():
    body = {'size': 0, 'aggs': {'ips': {'terms': {'field': 'ip', 'size': 10000}, 'aggs': {
        'users': {'terms': {'field': 'username', 'size': 10}},
        'total_attempts': {'value_count': {'field': 'username'}},
        'first_seen': {'min': {'field': '@timestamp'}},
        'last_seen': {'max': {'field': '@timestamp'}}
    }}}}
    result = es_query('/ssh-ai-username-attempts/_search', body)
    data = {}
    for b in result['aggregations']['ips']['buckets']:
        users = [u['key'] for u in b['users']['buckets']]
        total = int(b['total_attempts']['value'])
        first_ms = b['first_seen']['value'] or 0
        last_ms = b['last_seen']['value'] or 0
        # tinh toc do: so lan / gio (toi thieu 1 gio de tranh chia cho 0)
        hours = max((last_ms - first_ms) / 3600000, 1)
        data[b['key']] = {
            'usernames': ', '.join(users) if users else '-',
            'username_count': len(users),
            'login_attempts': total,
            'estimated_speed': round(total / hours, 2)
        }
    return data

def classify(a, b, u):
    is_blocked = a.get('block_count', 0) > 0
    after_block = b.get('attempts_after_block', 0)
    login_attempts = u.get('login_attempts', a.get('failed_logins', 0))
    username_count = u.get('username_count', 0)
    trust = a.get('trust_score', 0)
    critical = a.get('critical_count', 0)
    # HACKER: tiep tuc tan cong sau khi bi chan
    if is_blocked and after_block > 10:
        return 'ATTACKER'
    # HACKER: thu 2 username tro len (credential stuffing)
    if username_count >= 2:
        return 'ATTACKER'
    # HACKER: so lan dang nhap that bai qua 10
    if login_attempts > 10:
        return 'ATTACKER'
    # SUSPICIOUS
    if is_blocked:
        return 'SUSPICIOUS'
    if critical > 0:
        return 'SUSPICIOUS'
    if login_attempts > 5 and trust < 0.3:
        return 'SUSPICIOUS'
    return 'NORMAL'

def main():
    print('Computing IP summary...')
    alerts = get_alerts_data()
    blocked = get_blocked_data()
    usernames = get_username_data()
    all_ips = set(alerts) | set(blocked) | set(usernames)
    print('Total unique IPs:', len(all_ips))

    try:
        req = urllib.request.Request(ES + '/' + OUT_IDX, method='DELETE')
        urllib.request.urlopen(req)
    except:
        pass

    mapping = {'settings': {'number_of_shards': 1, 'number_of_replicas': 0},
        'mappings': {'properties': {
            'ip': {'type': 'keyword'}, 'country': {'type': 'keyword'},
            'failed_logins': {'type': 'integer'}, 'login_attempts': {'type': 'integer'},
            'attack_speed': {'type': 'float'}, 'trust_score': {'type': 'float'},
            'anomaly_score': {'type': 'float'}, 'attempts_after_block': {'type': 'integer'},
            'bytes_after_block': {'type': 'integer'}, 'usernames': {'type': 'keyword'},
            'username_count': {'type': 'integer'}, 'classification': {'type': 'keyword'},
            'alert_count': {'type': 'integer'}, 'critical_count': {'type': 'integer'},
            'block_count': {'type': 'integer'}, 'first_seen': {'type': 'date'},
            'last_seen': {'type': 'date'}, 'updated_at': {'type': 'date'}
    }}}
    es_put('/' + OUT_IDX, mapping)

    now = datetime.now(timezone.utc).isoformat()
    lines = []
    for ip in all_ips:
        a = alerts.get(ip, {})
        b = blocked.get(ip, {})
        u = usernames.get(ip, {})
        doc = {
            'ip': ip, 'country': a.get('country', ''),
            'failed_logins': int(a.get('failed_logins', 0)),
            'login_attempts': int(u.get('login_attempts', 0)),
            # Toc do lan/gio: uu tien username data (day du hon), fallback alert data
            'attack_speed': u.get('estimated_speed') or a.get('alert_speed', 0),
            'trust_score': a.get('trust_score', 0),
            'anomaly_score': a.get('anomaly_score', 0),
            'attempts_after_block': b.get('attempts_after_block', 0),
            'bytes_after_block': b.get('bytes_after_block', 0),
            'usernames': u.get('usernames', '-'),
            'username_count': u.get('username_count', 0),
            'classification': classify(a, b, u),
            'alert_count': a.get('alert_count', 0),
            'critical_count': a.get('critical_count', 0),
            'block_count': a.get('block_count', 0),
            'first_seen': a.get('first_seen', now),
            'last_seen': a.get('last_seen', now),
            'updated_at': now
        }
        lines.append(json.dumps({'index': {'_index': OUT_IDX, '_id': ip}}))
        lines.append(json.dumps(doc))

    body = '\n'.join(lines) + '\n'
    req = urllib.request.Request(ES + '/_bulk', data=body.encode(), method='POST',
        headers={'Content-Type': 'application/x-ndjson'})
    with urllib.request.urlopen(req) as r:
        result = json.loads(r.read())
        errs = sum(1 for i in result.get('items', []) if i.get('index', {}).get('error'))
        print('Indexed: %d OK, %d errors' % (len(result['items']) - errs, errs))

if __name__ == '__main__':
    main()
