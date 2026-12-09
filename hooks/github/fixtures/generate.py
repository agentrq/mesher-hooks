# Copyright 2026 Contextual, Inc. https://mesher.sh
# This notice may not be modified or removed.
# SPDX-License-Identifier: Apache-2.0

# Usage: python3 generate.py api.github.com.json spec.json .
# (api.github.com.json from github/rest-api-description, descriptions/api.github.com/)
# Builds a GitHub webhook payload from GitHub's own OpenAPI description
# (github/rest-api-description, x-webhooks): every required property, plus
# the optional ones named in `keep`, valued by the schema's own `example`
# when it has one, else by type. Overrides set the values a test reads.
import json, sys
d = json.load(open(sys.argv[1]))
def res(s):
    seen = []
    while '$ref' in s:
        seen.append(s['$ref'])
        p = s['$ref'].split('/')[1:]; s = d
        for k in p: s = s[k]
    return s, seen
def merge_all(s):
    s, _ = res(s)
    if 'allOf' in s:
        out = {'type': 'object', 'properties': {}, 'required': []}
        for part in s['allOf']:
            p = merge_all(part)
            out['properties'].update(p.get('properties', {}))
            out['required'] += p.get('required', [])
        return out
    if 'oneOf' in s or 'anyOf' in s:
        opts = s.get('oneOf') or s.get('anyOf')
        for o in opts:
            o2 = merge_all(o)
            if o2.get('type') != 'null': return o2
        return merge_all(opts[0])
    return s
def value(s, path, keep, depth):
    s = merge_all(s)
    if 'example' in s and not isinstance(s['example'], (dict, list)):
        return s['example']
    if 'examples' in s and s['examples'] and not isinstance(s['examples'][0], (dict, list)):
        return s['examples'][0]
    if 'const' in s: return s['const']
    if 'enum' in s:
        e = [v for v in s['enum'] if v is not None]
        return e[0] if e else None
    t = s.get('type')
    if isinstance(t, list):
        t = [x for x in t if x != 'null']
        t = t[0] if t else 'null'
    if t == 'object' or 'properties' in s:
        if depth > 7: return {}
        out = {}
        req = set(s.get('required', []))
        for k, v in s.get('properties', {}).items():
            p = path + (k,)
            if k in req or p in keep or any(q[:len(p)] == p for q in keep):
                out[k] = value(v, p, keep, depth + 1)
        return out
    if t == 'array':
        if depth > 7: return []
        it = s.get('items', {})
        return [value(it, path + ('[]',), keep, depth + 1)]
    if t == 'string':
        f = s.get('format')
        if f == 'date-time': return '2026-01-02T03:04:05Z'
        if f == 'uri': return 'https://api.github.com/' + path[-1]
        return path[-1] if path else 'string'
    if t == 'integer': return 1
    if t == 'number': return 1
    if t == 'boolean': return False
    return None
def build(name, keep, overrides):
    s = d['x-webhooks'][name]['post']['requestBody']['content']['application/json']['schema']
    keep = {tuple(k.split('.')) for k in keep}
    v = value(s, (), keep, 0)
    for k, val in overrides.items():
        cur = v; ks = k.split('.')
        for kk in ks[:-1]:
            cur = cur[int(kk)] if isinstance(cur, list) else cur.setdefault(kk, {})
        cur[ks[-1]] = val
    return v
if __name__ == '__main__':
    spec = json.load(open(sys.argv[2]))
    out = sys.argv[3]
    for f in spec:
        v = build(f['webhook'], f.get('keep', []), f.get('set', {}))
        txt = json.dumps(v, indent=2, ensure_ascii=False) + '\n'
        json.loads(txt)
        open(f"{out}/{f['file']}", 'w').write(txt)
        print(f['file'], len(txt))
