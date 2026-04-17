#!/usr/bin/env python3
"""
Patch ngay lap tuc: gan nhan ATTACKER cho tat ca IP thoa dieu kien moi
- username_count >= 2  (thu 2 username tro len)
- login_attempts > 10  (dang nhap that bai qua 10 lan)
- is_blocked AND attempts_after_block > 10
"""
import json, urllib.request

ES = 'http://localhost:9200'
IDX = 'ssh-ai-ip-summary'

def es_post(path, body):
    data = json.dumps(body).encode()
    req = urllib.request.Request(ES + path, data=data, method='POST',
        headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read())

# Truoc khi patch: dem bao nhieu IP se doi
before = es_post(f'/{IDX}/_count', {
    'query': {'bool': {'must_not': {'term': {'classification': 'ATTACKER'}},
    'should': [
        {'range': {'username_count': {'gte': 2}}},
        {'range': {'login_attempts': {'gt': 10}}},
        {'bool': {'must': [{'range': {'block_count': {'gt': 0}}},
                           {'range': {'attempts_after_block': {'gt': 10}}}]}}
    ], 'minimum_should_match': 1}}
})
print(f'IP se duoc doi sang ATTACKER: {before["count"]}')

# Patch: cap nhat tat ca IP thoa dieu kien
result = es_post(f'/{IDX}/_update_by_query', {
    'script': {
        'source': 'ctx._source.classification = "ATTACKER"',
        'lang': 'painless'
    },
    'query': {
        'bool': {
            'must_not': {'term': {'classification': 'ATTACKER'}},
            'should': [
                {'range': {'username_count': {'gte': 2}}},
                {'range': {'login_attempts': {'gt': 10}}},
                {'bool': {'must': [
                    {'range': {'block_count': {'gt': 0}}},
                    {'range': {'attempts_after_block': {'gt': 10}}}
                ]}}
            ],
            'minimum_should_match': 1
        }
    }
})
print(f'Da cap nhat: {result.get("updated")} IP -> ATTACKER')
print(f'Loi: {result.get("failures", [])}')

# Kiem tra ket qua
total = es_post(f'/{IDX}/_count', {'query': {'match_all': {}}})
hackers = es_post(f'/{IDX}/_count', {'query': {'term': {'classification': 'ATTACKER'}}})
suspicious = es_post(f'/{IDX}/_count', {'query': {'term': {'classification': 'SUSPICIOUS'}}})
normal = es_post(f'/{IDX}/_count', {'query': {'term': {'classification': 'NORMAL'}}})

print()
print('=== KET QUA SAU PATCH ===')
print(f'Tong: {total["count"]} IP')
print(f'ATTACKER    : {hackers["count"]}')
print(f'SUSPICIOUS: {suspicious["count"]}')
print(f'NORMAL    : {normal["count"]}')
