#!/usr/bin/env python3
"""Luoyun Linux Stability Engine: config hardening, cross-entry scoring, and fast failover watchdog."""
import collections
import concurrent.futures
import glob
import hashlib
import json
import os
import signal
import statistics
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import yaml

BASE_DIR = os.environ.get('LUOYUN_STABLE_DIR', '/opt/luoyun-stable')
MIHOMO_BIN = os.path.join(BASE_DIR, 'mihomo')
SETTINGS_PATH = os.path.join(BASE_DIR, 'settings.json')
ENV_PATH = os.path.join(BASE_DIR, '.env')
RUNTIME_CFG = os.path.join(BASE_DIR, 'runtime-config.yaml')
META_PATH = os.path.join(BASE_DIR, 'meta.json')
STATE_PATH = os.path.join(BASE_DIR, 'state.json')

DEFAULT_SETTINGS = {
    'profile_dir': os.path.join(BASE_DIR, 'profiles'),
    'mixed_port': 7890,
    'probe_port': 17891,
    'api_addr': '127.0.0.1:9090',
    'enable_tun': False,
    'probe_interval_sec': 10,
    'fast_recheck_sec': 2,
    'rescore_interval_sec': 900,
    'fail_threshold': 2,
    'flap_window_size': 8,
    'flap_fail_threshold': 2,
    'latency_warn_ms': 1500,
    'latency_degraded_ms': 1100,
    'degraded_streak_threshold': 3,
    'brownout_ratio': 0.60,
    'brownout_max_target_ms': 1000,
    'entry_cooldown_sec': 300,
    'entry_fail_penalty': 20.0,
    'hysteresis_margin': 0.25,
    'speed_probe_bytes': 16777216,
    'speed_probe_sec': 5,
    'min_good_mbps': 5.0,
    'speed_url': 'https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb',
    'probe_url': 'https://cp.cloudflare.com/generate_204',
}

DUMMY_KW = ('到期', '剩余', '流量', '更新订阅', '官网', '续费', 'ㅤㅤ')
IPV6_KW = ('ipv6', 'v6')
ASIA_KW = ('台湾', '新加坡', '日本', '韩国', '香港', '澳门')
WEST_KW = ('美国', '英国', '法国', '德国', '荷兰', '瑞士', '加拿大', '爱尔兰')
CORE_REGION_KW = ASIA_KW + WEST_KW


def log(msg):
    ts = time.strftime('%Y-%m-%d %H:%M:%S')
    print(f'[{ts}] {msg}', flush=True)


def load_env_file(path=ENV_PATH):
    env = {}
    if not os.path.exists(path):
        return env
    with open(path, 'r', encoding='utf-8') as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith('#') or '=' not in line:
                continue
            k, v = line.split('=', 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            env[k] = v
    return env


def load_settings():
    os.makedirs(BASE_DIR, exist_ok=True)
    if not os.path.exists(SETTINGS_PATH):
        with open(SETTINGS_PATH, 'w', encoding='utf-8') as f:
            json.dump(DEFAULT_SETTINGS, f, ensure_ascii=False, indent=2)
        return dict(DEFAULT_SETTINGS)
    with open(SETTINGS_PATH, 'r', encoding='utf-8') as f:
        s = json.load(f)
    merged = dict(DEFAULT_SETTINGS)
    merged.update(s)
    return merged


def save_settings(s):
    with open(SETTINGS_PATH, 'w', encoding='utf-8') as f:
        json.dump(s, f, ensure_ascii=False, indent=2)


def candidate_profile_dirs(configured_dir):
    dirs = []
    if configured_dir:
        dirs.append(configured_dir)
    for d in (
        os.path.join(BASE_DIR, 'profiles'),
        os.path.expanduser('~/.local/share/com.luoyun.app/profiles'),
    ):
        if d not in dirs:
            dirs.append(d)
    for d in sorted(glob.glob('/home/*/.local/share/com.luoyun.app/profiles')):
        if d not in dirs:
            dirs.append(d)
    return dirs


def latest_profile(profile_dir):
    for d in candidate_profile_dirs(profile_dir):
        if os.path.isdir(d):
            files = glob.glob(os.path.join(d, '*.yaml')) + glob.glob(os.path.join(d, '*.yml'))
            if files:
                return max(files, key=os.path.getmtime)
    raise FileNotFoundError(
        f'No subscription YAML found in {candidate_profile_dirs(profile_dir)}. '
        f'Place a profile YAML in {os.path.join(BASE_DIR, "profiles")} or configure LUOYUN_SUB_URL in {ENV_PATH} and run `luoyun-ctl sync`.'
    )


def ensure_geodata():
    """Symlink Geo databases if available from an installed Luoyun desktop package."""
    search_dirs = [
        '/usr/share/Luoyun/data/flutter_assets/assets/data',
        os.path.expanduser('~/.local/share/com.luoyun.app'),
    ] + sorted(glob.glob('/home/*/.local/share/com.luoyun.app'))
    for fn in ('GEOIP.dat', 'GEOIP.metadb', 'GEOSITE.dat', 'ASN.mmdb'):
        dst = os.path.join(BASE_DIR, fn)
        if os.path.exists(dst):
            continue
        for sd in search_dirs:
            src = os.path.join(sd, fn)
            if os.path.exists(src):
                os.symlink(src, dst)
                break


def entry_id(server):
    return 'entry#' + hashlib.sha256(str(server).encode()).hexdigest()[:6]


def region_of(name):
    if '[' in name and ']' in name:
        return name.split('[', 1)[1].split(']', 1)[0].strip()
    return 'other'


def build_config(settings=None):
    if settings is None:
        settings = load_settings()
    ensure_geodata()
    prof_path = latest_profile(settings['profile_dir'])
    with open(prof_path, 'r', encoding='utf-8') as f:
        raw = yaml.safe_load(f) or {}

    raw_proxies = raw.get('proxies') or []
    cleaned = []
    anytls_names = []
    hy2_names = []
    meta = {}
    by_entry = collections.defaultdict(list)
    dropped = {'dummy': 0, 'ipv6': 0, 'other': 0}

    for p in raw_proxies:
        name = str(p.get('name', ''))
        ptype = str(p.get('type', ''))
        if any(k in name for k in DUMMY_KW) or ptype == 'vmess':
            dropped['dummy'] += 1
            continue
        if any(k in name.lower() for k in IPV6_KW):
            dropped['ipv6'] += 1
            continue
        if ptype not in ('anytls', 'hysteria2'):
            dropped['other'] += 1
            continue

        item = dict(p)
        if ptype == 'anytls':
            item.setdefault('idle-session-check-interval', 30)
            item.setdefault('idle-session-timeout', 60)
            item.setdefault('min-idle-session', 6)
            anytls_names.append(name)
        else:
            hy2_names.append(name)

        eid = entry_id(item.get('server', ''))
        reg = region_of(name)
        meta[name] = {'entry': eid, 'type': ptype, 'region': reg}
        if ptype == 'anytls':
            by_entry[eid].append(name)
        cleaned.append(item)

    if not anytls_names:
        # Fallback: if subscription uses other protocols (e.g. trojan/vless/ss/hy2), keep all non-dummy proxies
        anytls_names = [p['name'] for p in cleaned]
        if not anytls_names:
            raise RuntimeError('No usable proxies found after filtering')

    # Cross-entry interleaved failover pool: round-robin up to 2 nodes per unique entry domain
    cross_entry = []
    entry_lists = [nodes for _, nodes in sorted(by_entry.items(), key=lambda kv: kv[0])]
    for slot in range(2):
        for nodes in entry_lists:
            if slot < len(nodes):
                cross_entry.append(nodes[slot])
    if not cross_entry:
        cross_entry = list(anytls_names[:20])

    asia_nodes = [n for n in anytls_names if any(k in n for k in ASIA_KW)] or anytls_names[:10]
    west_nodes = [n for n in anytls_names if any(k in n for k in WEST_KW)] or anytls_names[:10]

    enable_tun = bool(settings.get('enable_tun', False))
    dns_cfg = {
        'enable': True,
        'ipv6': False,
        'enhanced-mode': 'fake-ip' if enable_tun else 'redir-host',
        'fake-ip-range': '198.18.0.1/16',
        'fake-ip-filter': ['*.lan', 'localhost.ptlogin2.qq.com', '+.local'],
        'default-nameserver': ['223.5.5.5', '119.29.29.29'],
        'nameserver': ['https://dns.alidns.com/dns-query', 'https://doh.pub/dns-query'],
        'fallback-filter': {'geoip': True, 'geoip-code': 'CN'},
    }
    if enable_tun:
        dns_cfg['listen'] = '127.0.0.1:1054'

    cfg = {
        'mixed-port': int(settings['mixed_port']),
        'bind-address': '127.0.0.1',
        'allow-lan': False,
        'mode': 'rule',
        'log-level': 'warning',
        'ipv6': False,
        'unified-delay': True,
        'tcp-concurrent': True,
        'keep-alive-interval': 30,
        'external-controller': settings['api_addr'],
        'listeners': [
            {
                'name': 'probe-mixed',
                'type': 'mixed',
                'port': int(settings['probe_port']),
                'listen': '127.0.0.1',
                'proxy': '测速通道',
            }
        ],
        'sniffer': {
            'enable': True,
            'parse-pure-ip': True,
            'override-destination': True,
            'sniff': {
                'HTTP': {'ports': [80, '8080-8880']},
                'TLS': {'ports': [443, 8443]},
            },
        },
        'dns': dns_cfg,
        'tun': {
            'enable': enable_tun,
            'device': 'luoyun0',
            'stack': 'mixed',
            'auto-route': True,
            'auto-detect-interface': True,
            'dns-hijack': ['any:53', 'tcp://any:53'],
        },
        'proxies': cleaned,
        'proxy-groups': [
            {
                'name': '落云',
                'type': 'select',
                'proxies': ['自动最优', '跨入口容灾', '亚太低延迟', '欧美高速'] + anytls_names + hy2_names,
            },
            {
                'name': '自动最优',
                'type': 'select',
                'proxies': anytls_names + ['跨入口容灾'],
            },
            {
                'name': '测速通道',
                'type': 'select',
                'proxies': anytls_names + hy2_names,
            },
            {
                'name': '跨入口容灾',
                'type': 'fallback',
                'url': settings['probe_url'],
                'interval': 20,
                'lazy': False,
                'proxies': cross_entry,
            },
            {
                'name': '亚太低延迟',
                'type': 'url-test',
                'url': settings['probe_url'],
                'interval': 30,
                'tolerance': 40,
                'proxies': asia_nodes,
            },
            {
                'name': '欧美高速',
                'type': 'url-test',
                'url': settings['probe_url'],
                'interval': 30,
                'tolerance': 50,
                'proxies': west_nodes,
            },
        ],
        'rules': raw.get('rules') or ['GEOIP,CN,DIRECT', 'MATCH,落云'],
    }

    tmp_cfg = RUNTIME_CFG + '.tmp'
    with open(tmp_cfg, 'w', encoding='utf-8') as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
    os.chmod(tmp_cfg, 0o600)
    os.replace(tmp_cfg, RUNTIME_CFG)

    meta_doc = {
        'profile_path': prof_path,
        'profile_mtime': os.path.getmtime(prof_path),
        'built_at': time.strftime('%Y-%m-%d %H:%M:%S'),
        'counts': {
            'total_raw': len(raw_proxies),
            'anytls': len(anytls_names),
            'hysteria2': len(hy2_names),
            'unique_anytls_entries': len(by_entry),
            'cross_entry_pool': len(cross_entry),
            'dropped': dropped,
        },
        'nodes': meta,
    }
    with open(META_PATH, 'w', encoding='utf-8') as f:
        json.dump(meta_doc, f, ensure_ascii=False, indent=2)
    log(
        f'Built runtime config from {os.path.basename(prof_path)}: '
        f'anytls={len(anytls_names)} (entries={len(by_entry)}), hy2={len(hy2_names)}, '
        f'dropped={dropped}, tun={enable_tun}'
    )
    return meta_doc


def cmd_sync():
    """Fetch subscription YAML from LUOYUN_SUB_URL (env or /opt/luoyun-stable/.env), validate, and hot-reload."""
    settings = load_settings()
    env_map = load_env_file()
    sub_url = os.environ.get('LUOYUN_SUB_URL') or env_map.get('LUOYUN_SUB_URL')
    if not sub_url:
        print(f'ERROR: LUOYUN_SUB_URL is not set. Add `LUOYUN_SUB_URL="..."` to {ENV_PATH} (chmod 600).', file=sys.stderr)
        sys.exit(1)

    prof_dir = settings['profile_dir']
    os.makedirs(prof_dir, exist_ok=True)
    os.chmod(prof_dir, 0o700)
    tmp_path = os.path.join(prof_dir, '.subscription.yaml.tmp')
    dst_path = os.path.join(prof_dir, 'subscription.yaml')

    cmd = ['curl', '-fsSL', '-A', 'ClashMeta/1.19', '--connect-timeout', '15', '--max-time', '45', '-o', tmp_path, sub_url]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        print(f'ERROR: Failed to fetch subscription (curl rc={r.returncode}).', file=sys.stderr)
        sys.exit(1)

    # Validate downloaded YAML before replacing existing subscription
    try:
        with open(tmp_path, 'r', encoding='utf-8') as f:
            parsed = yaml.safe_load(f) or {}
        proxies = parsed.get('proxies') or []
        if not isinstance(proxies, list) or len(proxies) == 0:
            raise ValueError('YAML contains no proxies list')
    except Exception as e:
        os.remove(tmp_path)
        print(f'ERROR: Downloaded subscription is invalid YAML: {e}', file=sys.stderr)
        sys.exit(1)

    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, dst_path)
    log(f'Synced subscription ({len(proxies)} raw entries) -> {dst_path}')
    build_config(settings)

    # Hot-reload running mihomo if active
    try:
        api_req(settings, '/configs?force=true', method='PUT', body={'path': RUNTIME_CFG}, timeout=8)
        log('Hot-reloaded mihomo with synced subscription.')
    except Exception:
        log('mihomo API not running yet; config saved for next start.')


def api_req(settings, path, method='GET', body=None, timeout=6):
    url = f"http://{settings['api_addr']}{path}"
    data = json.dumps(body).encode('utf-8') if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header('Content-Type', 'application/json')
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
        return json.loads(raw.decode('utf-8')) if raw else {}


def set_group(settings, group, target):
    enc = urllib.parse.quote(group, safe='')
    api_req(settings, f'/proxies/{enc}', method='PUT', body={'name': target}, timeout=5)


def get_group_now(settings, group):
    enc = urllib.parse.quote(group, safe='')
    return api_req(settings, f'/proxies/{enc}', timeout=5).get('now')


def close_connections(settings):
    try:
        api_req(settings, '/connections', method='DELETE', timeout=4)
    except Exception:
        pass


def delay_node(settings, name, timeout_ms=3000):
    enc = urllib.parse.quote(name, safe='')
    url = urllib.parse.quote(settings['probe_url'], safe='')
    try:
        res = api_req(settings, f'/proxies/{enc}/delay?timeout={timeout_ms}&url={url}', timeout=timeout_ms / 1000 + 2)
        d = res.get('delay')
        return int(d) if isinstance(d, (int, float)) and d > 0 else None
    except Exception:
        return None


def probe_http(proxy_url, target_url, timeout_s=3.5):
    cmd = [
        'curl', '-sS', '-o', '/dev/null',
        '-x', proxy_url,
        '--connect-timeout', str(timeout_s),
        '--max-time', str(timeout_s),
        '-w', '%{http_code} %{time_starttransfer}',
        target_url,
    ]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        return False, None
    parts = p.stdout.strip().split()
    if len(parts) == 2 and parts[0] in ('200', '204'):
        return True, round(float(parts[1]) * 1000, 1)
    return False, None


def speed_probe_via_isolated_port(settings, node_name):
    """Measure sustained throughput (5s window) on isolated probe_port without disturbing live 7890 traffic."""
    set_group(settings, '测速通道', node_name)
    probe_proxy = f"http://127.0.0.1:{settings['probe_port']}"
    nbytes = int(settings['speed_probe_bytes'])
    max_s = int(settings.get('speed_probe_sec', 5))
    cmd = [
        'curl', '-sS', '-o', '/dev/null',
        '-x', probe_proxy,
        '-r', f'0-{nbytes - 1}',
        '--connect-timeout', '4',
        '--max-time', str(max_s),
        '-w', '%{http_code} %{size_download} %{time_starttransfer} %{speed_download}',
        settings['speed_url'],
    ]
    p = subprocess.run(cmd, capture_output=True, text=True)
    parts = p.stdout.strip().split()
    if len(parts) < 4 or parts[0] not in ('200', '206'):
        return 0.0, None
    sz = int(float(parts[1]))
    ttfb_ms = round(float(parts[2]) * 1000, 1)
    spd = float(parts[3])
    if sz < 131072:
        return 0.0, ttfb_ms
    mbps = round(spd * 8 / 1_000_000, 1)
    return mbps, ttfb_ms


def compute_score(mbps, eff_ms, jitter_ms, min_good_mbps=5.0):
    if mbps <= 0.1 or eff_ms is None:
        return -9999.0
    speed_pts = min(mbps, 80.0) * 1.5
    lat_pen = min(eff_ms, 1500.0) * 0.04
    jit_pen = min(jitter_ms, 500.0) * 0.05
    score = speed_pts - lat_pen - jit_pen
    if mbps < min_good_mbps:
        score -= 80.0
    return round(score, 2)


class Watchdog:
    def __init__(self, settings):
        self.settings = settings
        self.meta = self._load_meta()
        self.ranked = []
        self.entry_cooldowns = {}
        self.entry_fail_times = collections.defaultdict(list)
        self.fail_streak = 0
        self.degraded_streak = 0
        self.recent_ttfbs = collections.deque(maxlen=3)
        self.probe_window = collections.deque(maxlen=int(settings.get('flap_window_size', 8)))
        self.failover_events = []
        self.last_rescore = 0.0
        self.force_rescore = False
        self._rescore_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._probe_lock = threading.Lock()
        self.active_node = None
        self.last_probe = None

    def _entry_recent_fails(self, eid):
        cutoff = time.time() - 3600
        self.entry_fail_times[eid] = [t for t in self.entry_fail_times[eid] if t >= cutoff]
        return len(self.entry_fail_times[eid])

    def _warm_start_from_state(self):
        """Immediately restore a verified healthy node from previous state.json before full rescore."""
        if not os.path.exists(STATE_PATH):
            return
        try:
            with open(STATE_PATH, 'r', encoding='utf-8') as f:
                prev = json.load(f)
            valid_nodes = set(self.meta.get('nodes', {}).keys())
            cands = []
            if prev.get('active_node') in valid_nodes:
                cands.append(prev['active_node'])
            for r in prev.get('ranked_pool', []):
                if r.get('name') in valid_nodes and r['name'] not in cands:
                    cands.append(r['name'])
            probe_proxy = f"http://127.0.0.1:{self.settings['probe_port']}"
            for cand in cands[:5]:
                with self._probe_lock:
                    set_group(self.settings, '测速通道', cand)
                    ok, ms = probe_http(probe_proxy, self.settings['probe_url'], timeout_s=2.5)
                if ok:
                    self._switch_active(cand, reason=f'warm_start({ms}ms)')
                    self.ranked = [r for r in prev.get('ranked_pool', []) if r.get('name') in valid_nodes]
                    self._save_state()
                    return
        except Exception as e:
            log(f'Warm start skipped: {e}')

    def _load_meta(self):
        if not os.path.exists(META_PATH):
            return build_config(self.settings)
        with open(META_PATH, 'r', encoding='utf-8') as f:
            return json.load(f)

    def _entry_of(self, name):
        return (self.meta.get('nodes', {}).get(name) or {}).get('entry', 'unknown')

    def _is_entry_cooled(self, eid):
        return time.time() < self.entry_cooldowns.get(eid, 0)

    def _save_state(self):
        now = time.time()
        active_cooldowns = {
            eid: round(until - now)
            for eid, until in self.entry_cooldowns.items()
            if until > now
        }
        state = {
            'updated_at': time.strftime('%Y-%m-%d %H:%M:%S'),
            'active_node': self.active_node,
            'active_entry': self._entry_of(self.active_node) if self.active_node else None,
            'fail_streak': self.fail_streak,
            'last_probe': self.last_probe,
            'last_rescore_at': time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(self.last_rescore)) if self.last_rescore else None,
            'entry_cooldowns_sec': active_cooldowns,
            'ranked_pool': self.ranked[:12],
            'recent_failovers': self.failover_events[-10:],
        }
        tmp = STATE_PATH + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(state, f, ensure_ascii=False, indent=2)
        os.replace(tmp, STATE_PATH)

    def wait_for_core(self):
        for _ in range(60):
            try:
                v = api_req(self.settings, '/version', timeout=2)
                log(f"Connected to mihomo API {self.settings['api_addr']}: {v}")
                return
            except Exception:
                time.sleep(0.5)
        raise RuntimeError('mihomo API did not become ready within 30s')

    def rescore(self, allow_switch=True):
        t0 = time.monotonic()
        nodes = self.meta.get('nodes', {})
        anytls_nodes = [n for n, m in nodes.items() if m.get('type') == 'anytls'] or list(nodes.keys())

        samples = {n: [] for n in anytls_nodes}
        for _ in range(2):
            with concurrent.futures.ThreadPoolExecutor(max_workers=14) as ex:
                futs = {ex.submit(delay_node, self.settings, n, 3000): n for n in anytls_nodes}
                for fut in concurrent.futures.as_completed(futs):
                    samples[futs[fut]].append(fut.result())
            time.sleep(0.5)

        by_entry = collections.defaultdict(list)
        for n, vals in samples.items():
            ok = [v for v in vals if v is not None]
            if len(ok) == 2:
                med = statistics.median(ok)
                jit = abs(ok[0] - ok[1])
                tier = 0 if any(k in n for k in CORE_REGION_KW) else 1
                by_entry[self._entry_of(n)].append((tier, med + jit, med, jit, n))

        shortlist = []
        entry_buckets = [sorted(v) for _, v in sorted(by_entry.items(), key=lambda kv: min((x[0], x[1]) for x in kv[1]))]
        for slot in range(2):
            for bucket in entry_buckets:
                if slot < len(bucket) and len(shortlist) < 12:
                    shortlist.append(bucket[slot])

        scored = []
        fail_pen_unit = float(self.settings.get('entry_fail_penalty', 20.0))
        for _, _, med_ms, jit_ms, name in shortlist:
            with self._probe_lock:
                mbps, ttfb_ms = speed_probe_via_isolated_port(self.settings, name)
            score = compute_score(mbps, ttfb_ms, jit_ms, self.settings['min_good_mbps'])
            if score <= -9000:
                continue
            eid = self._entry_of(name)
            rfails = self._entry_recent_fails(eid)
            score = round(score - rfails * fail_pen_unit, 2)
            scored.append({
                'name': name,
                'entry': eid,
                'region': nodes[name].get('region'),
                'delay_ms': round(med_ms, 1),
                'jitter_ms': round(jit_ms, 1),
                'ttfb_ms': ttfb_ms,
                'mbps': mbps,
                'recent_entry_fails': rfails,
                'score': score,
            })

        scored.sort(key=lambda x: -x['score'])
        self.ranked = scored
        self.last_rescore = time.time()
        dt = round(time.monotonic() - t0, 1)
        if scored:
            top = scored[0]
            log(f"Rescore complete in {dt}s: {len(scored)} candidates | #1 {top['name']} ({top['entry']}) score={top['score']} {top['mbps']}Mbps {top['ttfb_ms']}ms")
        else:
            log(f'Rescore complete in {dt}s: NO healthy candidates found!')

        if allow_switch and scored:
            cur = get_group_now(self.settings, '自动最优')
            self.active_node = cur
            best = next((c for c in scored if not self._is_entry_cooled(c['entry'])), scored[0])
            cur_rec = next((c for c in scored if c['name'] == cur), None)
            should_switch = False
            reason = ''
            if cur_rec is None:
                should_switch = True
                reason = 'active_not_in_healthy_pool'
            elif cur_rec['mbps'] < self.settings['min_good_mbps'] and best['mbps'] >= self.settings['min_good_mbps']:
                should_switch = True
                reason = f"active_throttled({cur_rec['mbps']}Mbps)"
            elif best['name'] != cur and best['score'] > cur_rec['score'] * (1.0 + self.settings['hysteresis_margin']) and (best['score'] - cur_rec['score']) >= 15.0:
                should_switch = True
                reason = f"better_score({cur_rec['score']}->{best['score']})"

            if should_switch and best['name'] != cur:
                self._switch_active(best['name'], reason=reason)
        self._save_state()

    def _switch_active(self, new_node, reason='failover'):
        with self._state_lock:
            old_node = self.active_node
            old_entry = self._entry_of(old_node) if old_node else None
            new_entry = self._entry_of(new_node)
            set_group(self.settings, '自动最优', new_node)
            if get_group_now(self.settings, '落云') != '自动最优':
                set_group(self.settings, '落云', '自动最优')
            close_connections(self.settings)
            self.active_node = new_node
            self.fail_streak = 0
            self.degraded_streak = 0
            self.recent_ttfbs.clear()
            self.probe_window.clear()
            evt = {
                'time': time.strftime('%Y-%m-%d %H:%M:%S'),
                'reason': reason,
                'from': old_node,
                'from_entry': old_entry,
                'to': new_node,
                'to_entry': new_entry,
            }
            self.failover_events.append(evt)
            log(f'SWITCH [{reason}]: {old_node} ({old_entry}) -> {new_node} ({new_entry})')

    def start_async_rescore(self, allow_switch=True):
        if not self._rescore_lock.acquire(blocking=False):
            return
        def _bg():
            try:
                self.rescore(allow_switch=allow_switch)
            except Exception as e:
                log(f'Async rescore error: {e}')
            finally:
                self._rescore_lock.release()
        threading.Thread(target=_bg, daemon=True).start()

    def failover(self, reason, is_soft=False, cur_ttfb_ms=None):
        t0 = time.monotonic()
        bad_node = self.active_node or get_group_now(self.settings, '自动最优')
        bad_entry = self._entry_of(bad_node) if bad_node else None

        order = [c['name'] for c in self.ranked if c['entry'] != bad_entry and not self._is_entry_cooled(c['entry'])]
        order += [c['name'] for c in self.ranked if c['name'] not in order and c['name'] != bad_node]

        probe_proxy = f"http://127.0.0.1:{self.settings['probe_port']}"
        max_target_ms = None
        if is_soft and cur_ttfb_ms is not None:
            ratio = float(self.settings.get('brownout_ratio', 0.60))
            cap_ms = float(self.settings.get('brownout_max_target_ms', 1000))
            max_target_ms = min(cap_ms, cur_ttfb_ms * ratio)

        chosen = None
        for cand in order:
            with self._probe_lock:
                set_group(self.settings, '测速通道', cand)
                ok, ms = probe_http(probe_proxy, self.settings['probe_url'], timeout_s=3.0)
            if ok and ms is not None:
                if max_target_ms is None or ms < max_target_ms:
                    chosen = cand
                    log(f'Verified failover target {cand} ({self._entry_of(cand)}) ok in {ms}ms' + (f' (< {max_target_ms:.0f}ms)' if max_target_ms else ''))
                    break

        if chosen:
            if bad_entry:
                self.entry_fail_times[bad_entry].append(time.time())
                nfail = self._entry_recent_fails(bad_entry)
                cd = min(1200, int(self.settings['entry_cooldown_sec']) * (2 ** min(nfail - 1, 2)))
                self.entry_cooldowns[bad_entry] = time.time() + cd
                log(f'Entry {bad_entry} placed on {cd}s cooldown (recent_fails={nfail})')
            self._switch_active(chosen, reason=f'{reason} ({round(time.monotonic()-t0, 2)}s)')
        elif is_soft:
            # Local ISP/Wi-Fi likely degraded globally; do not flap when no cross-entry candidate is clearly faster
            log(f'Skipping soft brownout switch ({reason}): no cross-entry candidate faster than {max_target_ms:.0f}ms')
            self.fail_streak = 0
            self.degraded_streak = 0
            self.probe_window.clear()
        else:
            if bad_entry:
                self.entry_fail_times[bad_entry].append(time.time())
                nfail = self._entry_recent_fails(bad_entry)
                cd = min(1200, int(self.settings['entry_cooldown_sec']) * (2 ** min(nfail - 1, 2)))
                self.entry_cooldowns[bad_entry] = time.time() + cd
            log('All cached candidates failed! Triggering emergency rescore...')
            self.start_async_rescore(allow_switch=True)
        self._save_state()

    def check_profile_update(self):
        try:
            prof_path = latest_profile(self.settings['profile_dir'])
            mtime = os.path.getmtime(prof_path)
            if prof_path != self.meta.get('profile_path') or mtime > float(self.meta.get('profile_mtime', 0)):
                log('Detected updated profile! Rebuilding and hot-reloading mihomo...')
                self.meta = build_config(self.settings)
                api_req(self.settings, '/configs?force=true', method='PUT', body={'path': RUNTIME_CFG}, timeout=8)
                time.sleep(1.0)
                self.start_async_rescore(allow_switch=True)
        except Exception as e:
            log(f'Profile update check error: {e}')

    def run(self):
        def _on_usr1(_sig, _frame):
            self.force_rescore = True
        signal.signal(signal.SIGUSR1, _on_usr1)

        self.wait_for_core()
        self.active_node = get_group_now(self.settings, '自动最优')
        self._warm_start_from_state()
        self.start_async_rescore(allow_switch=True)

        main_proxy = f"http://127.0.0.1:{self.settings['mixed_port']}"
        flap_thresh = int(self.settings.get('flap_fail_threshold', 2))
        warn_ms = float(self.settings.get('latency_warn_ms', 1500))
        degraded_ms = float(self.settings.get('latency_degraded_ms', 1100))
        degraded_thresh = int(self.settings.get('degraded_streak_threshold', 3))
        while True:
            self.check_profile_update()
            if self.force_rescore or (self.last_rescore > 0 and time.time() - self.last_rescore >= int(self.settings['rescore_interval_sec'])):
                self.force_rescore = False
                self.start_async_rescore(allow_switch=True)

            try:
                cur = get_group_now(self.settings, '自动最优')
                if cur:
                    self.active_node = cur
            except Exception:
                pass

            ok, ttfb_ms = probe_http(main_proxy, self.settings['probe_url'], timeout_s=3.5)
            hard_ok = bool(ok and (ttfb_ms is not None) and ttfb_ms < warn_ms)
            self.probe_window.append(hard_ok)
            if ok and ttfb_ms is not None:
                self.recent_ttfbs.append(ttfb_ms)
            self.last_probe = {
                'time': time.strftime('%Y-%m-%d %H:%M:%S'),
                'ok': ok,
                'ttfb_ms': ttfb_ms,
            }
            if hard_ok:
                self.fail_streak = 0
                if ttfb_ms >= degraded_ms:
                    self.degraded_streak += 1
                    med3 = statistics.median(self.recent_ttfbs)
                    log(f'Brownout watch on {self.active_node} ({self._entry_of(self.active_node)}): ttfb={ttfb_ms}ms med3={med3:.0f}ms ({self.degraded_streak}/{degraded_thresh})')
                    if self.degraded_streak >= degraded_thresh and med3 >= degraded_ms:
                        self.failover(f'brownout(med={med3:.0f}ms)', is_soft=True, cur_ttfb_ms=med3)
                else:
                    self.degraded_streak = 0
            else:
                self.fail_streak += 1
                self.degraded_streak += 1
                win_fails = sum(1 for x in self.probe_window if not x)
                is_timeout = not ok
                reason = 'probe_timeout' if is_timeout else f'high_latency({ttfb_ms}ms)'
                log(f'Health check issue on {self.active_node} ({self._entry_of(self.active_node)}): {reason} (streak={self.fail_streak}/{self.settings["fail_threshold"]}, win_fails={win_fails}/{len(self.probe_window)})')
                if self.fail_streak >= int(self.settings['fail_threshold']) or win_fails >= flap_thresh:
                    f_reason = reason if self.fail_streak >= int(self.settings['fail_threshold']) else f'flapping({win_fails}/{len(self.probe_window)})'
                    self.failover(f_reason, is_soft=(not is_timeout), cur_ttfb_ms=(ttfb_ms if not is_timeout else None))

            self._save_state()
            fast_mode = (self.fail_streak > 0) or (self.degraded_streak >= max(1, degraded_thresh - 1))
            sleep_sec = int(self.settings.get('fast_recheck_sec', 2)) if fast_mode else int(self.settings['probe_interval_sec'])
            for _ in range(sleep_sec):
                if self.force_rescore:
                    break
                time.sleep(1)


def cmd_status():
    s = load_settings()
    for svc in ('luoyun-core.service', 'luoyun-watchdog.service'):
        r = subprocess.run(['systemctl', 'is-active', svc], capture_output=True, text=True)
        print(f'{svc:26s}: {r.stdout.strip()}')
    print(f"Proxy endpoint            : http://127.0.0.1:{s['mixed_port']} (TUN={'ON' if s['enable_tun'] else 'OFF'})")
    if os.path.exists(STATE_PATH):
        with open(STATE_PATH, 'r', encoding='utf-8') as f:
            st = json.load(f)
        print(f"Active node               : {st.get('active_node')} ({st.get('active_entry')})")
        lp = st.get('last_probe') or {}
        print(f"Last health probe         : ok={lp.get('ok')} ttfb={lp.get('ttfb_ms')}ms at {lp.get('time')} (fail_streak={st.get('fail_streak')})")
        print(f"Last rescore              : {st.get('last_rescore_at')}")
        if st.get('entry_cooldowns_sec'):
            print(f"Entries on cooldown       : {st['entry_cooldowns_sec']}")
        print('\nTop ranked standby pool (cross-entry):')
        for i, c in enumerate(st.get('ranked_pool', [])[:10], 1):
            mark = '*' if c['name'] == st.get('active_node') else ' '
            print(f" {mark}{i:2d}. {c['name']:24s} | {c['entry']} | score={c['score']:6.1f} | {c['mbps']:5.1f} Mbps | ttfb={c['ttfb_ms']}ms jit={c['jitter_ms']}ms")
        evts = st.get('recent_failovers', [])
        if evts:
            print('\nRecent switch / failover events:')
            for e in evts[-5:]:
                print(f"  [{e['time']}] {e['reason']}: {e['from']} ({e['from_entry']}) -> {e['to']} ({e['to_entry']})")
    else:
        print('No state.json yet (watchdog still initializing).')


def cmd_tun(arg):
    s = load_settings()
    s['enable_tun'] = (arg == 'on')
    save_settings(s)
    build_config(s)
    subprocess.run(['systemctl', 'restart', 'luoyun-core.service'], check=True)
    print(f"TUN mode set to {'ON' if s['enable_tun'] else 'OFF'} and luoyun-core restarted.")


def cmd_rescore():
    r = subprocess.run(['systemctl', 'kill', '-s', 'SIGUSR1', 'luoyun-watchdog.service'], capture_output=True, text=True)
    if r.returncode != 0:
        print('Failed to signal watchdog:', r.stderr.strip())
        sys.exit(1)
    print('Triggered immediate rescore on luoyun-watchdog.service.')


def cmd_test_failover():
    """Verify automatic cross-entry failover by forcing 自动最优 onto a known-dead node."""
    s = load_settings()
    with open(META_PATH, 'r', encoding='utf-8') as f:
        meta = json.load(f)
    before = get_group_now(s, '自动最优')
    before_entry = meta['nodes'].get(before, {}).get('entry')
    print(f'[1] Current active node: {before} ({before_entry})')

    dead_node = None
    for name, m in meta['nodes'].items():
        if m.get('type') == 'anytls' and m.get('entry') != before_entry:
            if delay_node(s, name, timeout_ms=1500) is None:
                dead_node = name
                break
    if not dead_node:
        print('Could not find a dead node to simulate fault.')
        sys.exit(1)

    dead_entry = meta['nodes'][dead_node]['entry']
    print(f'[2] Injecting fault -> forcing 自动最优 to unreachable node: {dead_node} ({dead_entry})')
    set_group(s, '自动最优', dead_node)
    close_connections(s)

    t0 = time.monotonic()
    recovered = None
    for _ in range(45):
        time.sleep(1)
        cur = get_group_now(s, '自动最优')
        if cur != dead_node:
            recovered = cur
            break

    elapsed = round(time.monotonic() - t0, 1)
    if not recovered:
        print(f'FAIL: watchdog did not fail over within 45s (still on {dead_node})')
        sys.exit(1)

    rec_entry = meta['nodes'].get(recovered, {}).get('entry')
    print(f'[3] PASS: Auto-failover completed in {elapsed}s -> {recovered} ({rec_entry}) [cross-entry={rec_entry != dead_entry}]')

    ok, ms = probe_http(f"http://127.0.0.1:{s['mixed_port']}", s['probe_url'], timeout_s=5.0)
    print(f'[4] Post-failover live probe via 127.0.0.1:{s["mixed_port"]}: ok={ok}, ttfb={ms}ms')
    if not ok or rec_entry == dead_entry:
        sys.exit(1)


def main():
    if len(sys.argv) < 2:
        print('Usage: luoyun-ctl {build|sync|watchdog|status|rescore|tun <on|off>|test-failover}')
        sys.exit(1)
    cmd = sys.argv[1]
    if cmd == 'build':
        build_config()
    elif cmd == 'sync':
        cmd_sync()
    elif cmd == 'watchdog':
        Watchdog(load_settings()).run()
    elif cmd == 'status':
        cmd_status()
    elif cmd == 'rescore':
        cmd_rescore()
    elif cmd == 'tun' and len(sys.argv) == 3 and sys.argv[2] in ('on', 'off'):
        cmd_tun(sys.argv[2])
    elif cmd == 'test-failover':
        cmd_test_failover()
    else:
        print('Usage: luoyun-ctl {build|sync|watchdog|status|rescore|tun <on|off>|test-failover}')
        sys.exit(1)


if __name__ == '__main__':
    main()
