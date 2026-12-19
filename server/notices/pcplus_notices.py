#!/usr/bin/env python3
"""
PC Plus notices service (RMMSRVT, 127.0.0.1:5011) - stdlib only.

Public (via nginx, GET only):
  GET /api/endpoint/notices?d=<deviceId>&h=<hostname>
      -> JSON array [{title, message, level, start, expires}] active now for this PC:
         target "all", or its customer (looked up from the dashboard DB by deviceId), or this PC.
Admin (via nginx behind Authelia SSO + LAN/VPN only):
  GET    /api/notices-admin/list
  GET    /api/notices-admin/targets      -> customers + devices from the dashboard DB
  POST   /api/notices-admin/save   {id?, title, message, level, target, customers[], devices[], start, end}
  POST   /api/notices-admin/delete {id}
"""
import json, os, sqlite3, threading, time, uuid
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

STORE = os.environ.get('NOTICES_FILE', '/var/lib/pcplus-notices/notices.json')
DASH_DB = os.environ.get('DASHBOARD_DB', '/opt/pcplus-dashboard/data/dashboard.db')
PORT = int(os.environ.get('PORT', '5011'))
LOCK = threading.Lock()
LEVELS = ('info', 'update', 'warning')
MAX_BODY = 64 * 1024


def load():
    try:
        with open(STORE) as f:
            d = json.load(f)
            return d if isinstance(d, list) else []
    except FileNotFoundError:
        return []


def save(items):
    os.makedirs(os.path.dirname(STORE), exist_ok=True)
    tmp = STORE + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(items, f, indent=1)
    os.replace(tmp, STORE)


def ts(s):
    """ISO date/datetime -> unix seconds (local dates treated as Pacific midnight via offset-less parse = server local)."""
    if not s:
        return None
    try:
        return int(datetime.fromisoformat(str(s).replace('Z', '+00:00')).timestamp())
    except ValueError:
        return None


def db():
    c = sqlite3.connect(f'file:{DASH_DB}?mode=ro', uri=True, timeout=5)
    c.row_factory = sqlite3.Row
    return c


def customer_of(device_id, hostname=''):
    """Customer of this PC: by device id, else by hostname when that name is unique in the dashboard."""
    try:
        with db() as c:
            if device_id:
                r = c.execute('select CustomerName from Devices where DeviceId=?', (device_id,)).fetchone()
                if r:
                    return r['CustomerName'] or ''
            if hostname:
                rows = c.execute('select distinct CustomerName from Devices where lower(Hostname)=lower(?)', (hostname,)).fetchall()
                if len(rows) == 1:
                    return rows[0]['CustomerName'] or ''
    except Exception:
        pass
    return ''


def active_for(device_id, hostname):
    now = int(time.time())
    cust = customer_of(device_id, hostname).strip().lower()
    host = (hostname or '').strip().lower()
    out = []
    for n in load():
        s, e = ts(n.get('start')), ts(n.get('end'))
        if s and now < s:
            continue
        if e and now > e:
            continue
        t = n.get('target', 'all')
        if t == 'customer' and cust not in [x.strip().lower() for x in n.get('customers', [])]:
            continue
        if t == 'device':
            devs = [x.strip().lower() for x in n.get('devices', [])]
            if (device_id or '').lower() not in devs and host not in devs:
                continue
        out.append({'title': n.get('title', ''), 'message': n.get('message', ''), 'level': n.get('level', 'info'),
                    'start': s, 'expires': e, 'created': n.get('created', '')})
    out.sort(key=lambda x: x['created'], reverse=True)
    out.sort(key=lambda x: {'warning': 0, 'update': 1}.get(x['level'], 2))
    return out[:10]


def targets():
    try:
        with db() as c:
            rows = c.execute('select DeviceId, Hostname, CustomerName, LastSeen from Devices order by CustomerName, Hostname').fetchall()
    except Exception as ex:
        return {'error': str(ex), 'customers': [], 'devices': []}
    devs = [{'id': r['DeviceId'], 'hostname': r['Hostname'], 'customer': r['CustomerName'] or '', 'lastSeen': r['LastSeen']} for r in rows]
    custs = sorted({d['customer'] for d in devs if d['customer'] and '{{' not in d['customer']})
    return {'customers': custs, 'devices': devs}


def clean(n, who):
    title = str(n.get('title', '')).strip()[:120]
    msg = str(n.get('message', '')).strip()[:600]
    if not title or not msg:
        raise ValueError('Title and message are required.')
    level = n.get('level') if n.get('level') in LEVELS else 'info'
    target = n.get('target') if n.get('target') in ('all', 'customer', 'device') else 'all'
    customers = [str(x)[:120] for x in (n.get('customers') or [])][:200]
    devices = [str(x)[:120] for x in (n.get('devices') or [])][:500]
    if target == 'customer' and not customers:
        raise ValueError('Pick at least one customer.')
    if target == 'device' and not devices:
        raise ValueError('Pick at least one computer.')
    start, end = str(n.get('start') or '')[:25], str(n.get('end') or '')[:25]
    if start and ts(start) is None or end and ts(end) is None:
        raise ValueError('Dates must look like 2026-12-24 or 2026-12-24T18:00.')
    return {'id': n.get('id') or uuid.uuid4().hex[:12], 'title': title, 'message': msg, 'level': level,
            'target': target, 'customers': customers, 'devices': devices, 'start': start, 'end': end,
            'created': n.get('created') or datetime.now(timezone.utc).isoformat(timespec='seconds'), 'by': who}


class H(BaseHTTPRequestHandler):
    server_version = 'pcplus-notices'

    def log_message(self, fmt, *a):
        pass

    def send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def body(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n > MAX_BODY:
            raise ValueError('Too large.')
        return json.loads(self.rfile.read(n) or b'{}')

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == '/api/endpoint/notices':
            return self.send(200, active_for(q.get('d', [''])[0][:120], q.get('h', [''])[0][:120]))
        if u.path == '/api/notices-admin/list':
            return self.send(200, load())
        if u.path == '/api/notices-admin/targets':
            return self.send(200, targets())
        self.send(404, {'error': 'not found'})

    def do_POST(self):
        u = urlparse(self.path)
        who = self.headers.get('Remote-User') or self.headers.get('X-Remote-User') or 'dashboard'
        try:
            data = self.body()
            with LOCK:
                items = load()
                if u.path == '/api/notices-admin/save':
                    n = clean(data, who)
                    items = [x for x in items if x.get('id') != n['id']] + [n]
                    save(items)
                    return self.send(200, n)
                if u.path == '/api/notices-admin/delete':
                    save([x for x in items if x.get('id') != data.get('id')])
                    return self.send(200, {'ok': True})
            self.send(404, {'error': 'not found'})
        except ValueError as ex:
            self.send(400, {'error': str(ex)})


if __name__ == '__main__':
    ThreadingHTTPServer(('127.0.0.1', PORT), H).serve_forever()
