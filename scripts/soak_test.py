#!/usr/bin/env python3
"""Long-Duration Simultaneous Multi-Workload High-Intensity Soak Test for Luoyun Linux Stack."""
import argparse
import collections
import concurrent.futures
import json
import os
import subprocess
import threading
import time
import urllib.parse
import urllib.request

BASE_DIR = os.environ.get('LUOYUN_STABLE_DIR', '/opt/luoyun-stable')
PROXY = os.environ.get('LUOYUN_PROXY', 'http://127.0.0.1:7890')
API = os.environ.get('LUOYUN_API', 'http://127.0.0.1:9090')
META_PATH = os.path.join(BASE_DIR, 'meta.json')


def api_req(path, method='GET', body=None, timeout=6):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, method=method)
    if data is not None:
        req.add_header('Content-Type', 'application/json')
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
        return json.loads(raw.decode()) if raw else {}


def proc_stats(name_substr):
    p = subprocess.run(['pgrep', '-f', name_substr], capture_output=True, text=True)
    pids = [x.strip() for x in p.stdout.splitlines() if x.strip()]
    if not pids:
        return {'pid': None, 'rss_mb': 0.0, 'fds': 0}
    pid = pids[0]
    rss_kb = 0
    try:
        with open(f'/proc/{pid}/status') as f:
            for line in f:
                if line.startswith('VmRSS:'):
                    rss_kb = int(line.split()[1])
                    break
    except Exception:
        pass
    try:
        fds = len(os.listdir(f'/proc/{pid}/fd'))
    except Exception:
        fds = 0
    return {'pid': int(pid), 'rss_mb': round(rss_kb / 1024, 1), 'fds': fds}


def percentile(vals, p):
    if not vals:
        return None
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(len(s) * p / 100.0 + 0.999) - 1))
    return round(s[idx], 1)


def curl_probe(url, timeout_s=5):
    r = subprocess.run(
        ['curl', '-sS', '-o', '/dev/null', '-x', PROXY,
         '--connect-timeout', str(timeout_s), '--max-time', str(timeout_s),
         '-w', '%{http_code} %{time_starttransfer}', url],
        capture_output=True, text=True
    )
    if r.returncode != 0:
        return False, None, f'rc={r.returncode}'
    pts = r.stdout.strip().split()
    if len(pts) == 2 and pts[0] in ('200', '204'):
        return True, float(pts[1]) * 1000.0, pts[0]
    return False, None, f'http={pts[0] if pts else "?"}'


def find_dead_node(meta, exclude_entries):
    for name, m in meta.get('nodes', {}).items():
        if m.get('type') == 'anytls' and m.get('entry') not in exclude_entries:
            enc = urllib.parse.quote(name, safe='')
            u = urllib.parse.quote('https://cp.cloudflare.com/generate_204', safe='')
            try:
                r = api_req(f'/proxies/{enc}/delay?timeout=1500&url={u}', timeout=3)
                if not r.get('delay'):
                    return name, m.get('entry')
            except Exception:
                return name, m.get('entry')
    return None, None


def run_soak(minutes=10, bw_streams=2, burst_every_s=90, burst_workers=20, burst_reqs=100, chaos_minutes=(4, 8), report_path='soak_report.json'):
    duration_s = int(minutes * 60)
    with open(META_PATH) as f:
        meta = json.load(f)

    stop_evt = threading.Event()
    lock = threading.Lock()

    probe_total = probe_ok = 0
    probe_errs = collections.Counter()
    probe_all_lat = []
    min_probe_ok = min_probe_fail = 0
    min_probe_lat = []
    cur_outage_start = None
    outage_events = []
    chaos_active_until = 0.0

    bw_total_bytes = bw_min_bytes = 0
    bw_resets = bw_min_resets = 0
    burst_results = []
    min_burst_summary = []
    chaos_results = []

    t_start = time.monotonic()

    def interactive_worker():
        nonlocal probe_total, probe_ok, min_probe_ok, min_probe_fail, cur_outage_start
        urls = [
            'https://cp.cloudflare.com/generate_204',
            'https://www.gstatic.com/generate_204',
            'https://www.cloudflare.com/cdn-cgi/trace',
        ]
        idx = 0
        while not stop_evt.is_set():
            ts = time.monotonic()
            ok, ms, err = curl_probe(urls[idx % len(urls)], timeout_s=4)
            idx += 1
            now_s = time.monotonic() - t_start
            with lock:
                probe_total += 1
                if ok:
                    probe_ok += 1
                    min_probe_ok += 1
                    probe_all_lat.append(ms)
                    min_probe_lat.append(ms)
                    if cur_outage_start is not None:
                        dur = round(now_s - cur_outage_start, 1)
                        if dur >= 2.0:
                            outage_events.append({
                                'start_s': round(cur_outage_start, 1),
                                'end_s': round(now_s, 1),
                                'dur_s': dur,
                                'chaos': time.monotonic() <= chaos_active_until + 5.0,
                            })
                        cur_outage_start = None
                else:
                    min_probe_fail += 1
                    probe_errs[err] += 1
                    if cur_outage_start is None:
                        cur_outage_start = now_s
            wait = max(0.0, 0.5 - (time.monotonic() - ts))
            if wait > 0:
                stop_evt.wait(wait)

    dl_urls = [
        'https://ash-speed.hetzner.com/100MB.bin',
        'https://fsn1-speed.hetzner.com/100MB.bin',
        'https://speed.cloudflare.com/__down?bytes=20000000',
        'https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb',
    ]

    def bw_worker(wid):
        nonlocal bw_total_bytes, bw_min_bytes, bw_resets, bw_min_resets
        u_idx = wid
        while not stop_evt.is_set():
            url = dl_urls[u_idx % len(dl_urls)]
            u_idx += 1
            rem = max(3, min(20, int(t_start + duration_s - time.monotonic())))
            if rem <= 1:
                break
            r = subprocess.run(
                ['curl', '-sS', '-o', '/dev/null', '-x', PROXY,
                 '--connect-timeout', '5', '--max-time', str(rem),
                 '-w', '%{http_code} %{size_download}', url],
                capture_output=True, text=True
            )
            pts = r.stdout.strip().split()
            sz = int(float(pts[1])) if len(pts) >= 2 else 0
            with lock:
                bw_total_bytes += sz
                bw_min_bytes += sz
                if (r.returncode not in (0, 28)) or sz < 131072:
                    bw_resets += 1
                    bw_min_resets += 1
            if sz < 131072:
                stop_evt.wait(1.0)

    def burst_worker():
        wave = 0
        next_at = t_start + 45
        urls = [
            'https://cp.cloudflare.com/generate_204',
            'https://www.gstatic.com/generate_204',
        ]
        while not stop_evt.is_set():
            wait = next_at - time.monotonic()
            if wait > 0 and stop_evt.wait(wait):
                break
            if stop_evt.is_set():
                break
            wave += 1
            next_at = time.monotonic() + burst_every_s
            wt0 = time.monotonic()
            lats = []
            errs = collections.Counter()
            with concurrent.futures.ThreadPoolExecutor(max_workers=burst_workers) as ex:
                futs = [ex.submit(curl_probe, urls[i % 2], 5) for i in range(burst_reqs)]
                for fut in concurrent.futures.as_completed(futs):
                    ok, ms, err = fut.result()
                    if ok:
                        lats.append(ms)
                    else:
                        errs[err] += 1
            rec = {
                'wave': wave,
                'at_s': round(wt0 - t_start, 1),
                'ok': len(lats),
                'total': burst_reqs,
                'pct': round(len(lats) / burst_reqs * 100, 1),
                'p50_ms': percentile(lats, 50),
                'p95_ms': percentile(lats, 95),
                'elapsed_s': round(time.monotonic() - wt0, 1),
                'errors': dict(errs),
            }
            with lock:
                burst_results.append(rec)
                min_burst_summary.append(f"W{wave}:{rec['ok']}/{burst_reqs}(P95={rec['p95_ms']}ms)")

    def check_ka_cn():
        urls = ['https://cp.cloudflare.com/generate_204'] * 10
        r = subprocess.run(
            ['curl', '-sS', '-o', '/dev/null', '-x', PROXY, '--max-time', '15',
             '-w', '%{http_code} %{time_starttransfer} %{num_connects}\n'] + urls,
            capture_output=True, text=True
        )
        lines = [l.strip().split() for l in r.stdout.splitlines() if l.strip()]
        ok_ms = [float(x[1]) * 1000 for x in lines if len(x) == 3 and x[0] == '204']
        cn_ok, cn_ms, _ = curl_probe('https://www.baidu.com', timeout_s=4)
        return {
            'ka_ok': len(ok_ms),
            'ka_warm_p50_ms': percentile(ok_ms[1:], 50) if len(ok_ms) > 1 else None,
            'cn_ok': cn_ok,
            'cn_ms': round(cn_ms, 1) if cn_ms else None,
        }

    def chaos_worker():
        nonlocal chaos_active_until
        used_dead_entries = set()
        for c_min in chaos_minutes:
            wait = (t_start + c_min * 60) - time.monotonic()
            if wait > 0 and stop_evt.wait(wait):
                break
            if stop_evt.is_set():
                break
            try:
                before = api_req('/proxies/' + urllib.parse.quote('自动最优', safe='')).get('now')
                before_e = meta['nodes'].get(before, {}).get('entry')
                dead, dead_e = find_dead_node(meta, used_dead_entries | {before_e})
                if not dead:
                    continue
                used_dead_entries.add(dead_e)
                chaos_active_until = time.monotonic() + 30.0
                print(f'  >>> [CHAOS @ min {c_min}] Injecting blackout: {before} ({before_e}) -> {dead} ({dead_e})', flush=True)
                api_req('/proxies/' + urllib.parse.quote('自动最优', safe=''), method='PUT', body={'name': dead})
                try:
                    api_req('/connections', method='DELETE')
                except Exception:
                    pass
                ct0 = time.monotonic()
                rec_node = None
                for _ in range(45):
                    time.sleep(1)
                    cur = api_req('/proxies/' + urllib.parse.quote('自动最优', safe='')).get('now')
                    if cur != dead:
                        rec_node = cur
                        break
                rec_s = round(time.monotonic() - ct0, 1)
                rec_e = meta['nodes'].get(rec_node, {}).get('entry') if rec_node else None
                crec = {
                    'at_min': c_min,
                    'before': before,
                    'injected_dead': dead,
                    'injected_entry': dead_e,
                    'recovered_node': rec_node,
                    'recovered_entry': rec_e,
                    'cross_entry': (rec_e is not None and rec_e != dead_e),
                    'recovery_sec': rec_s,
                }
                chaos_results.append(crec)
                print(f"  <<< [CHAOS @ min {c_min}] Recovered in {rec_s}s -> {rec_node} ({rec_e}) cross_entry={crec['cross_entry']}", flush=True)
            except Exception as e:
                print(f'  [CHAOS err]: {e}', flush=True)

    baseline_res = {
        'mihomo': proc_stats(os.path.join(BASE_DIR, 'mihomo')),
        'watchdog': proc_stats('luoyun_stable.py watchdog'),
    }
    print(f'=== STARTING {minutes}-MINUTE CONTINUOUS HIGH-INTENSITY SOAK TEST ===', flush=True)
    print(f'Baseline resources: {baseline_res}', flush=True)

    threads = [
        threading.Thread(target=interactive_worker, daemon=True),
        threading.Thread(target=burst_worker, daemon=True),
        threading.Thread(target=chaos_worker, daemon=True),
    ] + [threading.Thread(target=bw_worker, args=(i,), daemon=True) for i in range(bw_streams)]
    for t in threads:
        t.start()

    timeline = []
    for m in range(1, minutes + 1):
        rem = (t_start + m * 60) - time.monotonic()
        if rem > 0:
            time.sleep(rem)
        kc = check_ka_cn()
        with lock:
            m_ok, m_fail = min_probe_ok, min_probe_fail
            m_lat = list(min_probe_lat)
            m_bytes, m_resets = bw_min_bytes, bw_min_resets
            m_bursts = list(min_burst_summary)
            min_probe_ok = min_probe_fail = 0
            min_probe_lat = []
            bw_min_bytes = bw_min_resets = 0
            min_burst_summary = []

        m_tot = m_ok + m_fail
        m_sla = round(m_ok / m_tot * 100, 1) if m_tot else 0.0
        m_mb = round(m_bytes / (1024 * 1024), 1)
        m_mbps = round(m_bytes * 8 / 60.0 / 1_000_000, 1)
        try:
            cur_node = api_req('/proxies/' + urllib.parse.quote('自动最优', safe='')).get('now')
            conns = len((api_req('/connections').get('connections') or []))
        except Exception:
            cur_node, conns = '?', -1
        mh = proc_stats(os.path.join(BASE_DIR, 'mihomo'))
        wd = proc_stats('luoyun_stable.py watchdog')
        row = {
            'min': m, 'sla_pct': m_sla, 'probes': f'{m_ok}/{m_tot}',
            'p50_ms': percentile(m_lat, 50), 'p95_ms': percentile(m_lat, 95),
            'bw_mb': m_mb, 'bw_mbps': m_mbps, 'bw_resets': m_resets,
            'bursts': m_bursts, 'ka_ok': kc['ka_ok'], 'ka_warm_p50_ms': kc['ka_warm_p50_ms'],
            'cn_ok': kc['cn_ok'], 'cn_ms': kc['cn_ms'],
            'active_node': cur_node, 'active_entry': meta['nodes'].get(cur_node, {}).get('entry'),
            'mihomo_mb': mh['rss_mb'], 'mihomo_fds': mh['fds'], 'wd_mb': wd['rss_mb'], 'conns': conns,
        }
        timeline.append(row)
        b_str = ' '.join(m_bursts) if m_bursts else '-'
        print(
            f"[Min {m:02d}/{minutes:02d}] SLA={m_sla:5.1f}% ({m_ok:3d}/{m_tot:3d}) P50={row['p50_ms']}ms P95={row['p95_ms']}ms | "
            f"BW={m_mbps:4.1f}Mbps ({m_mb:5.1f}MB rst={m_resets}) | Burst={b_str} | KA={kc['ka_ok']}/10({kc['ka_warm_p50_ms']}ms) CN={kc['cn_ok']} | "
            f"Node={cur_node}({row['active_entry']}) | mem={mh['rss_mb']}MB/{mh['fds']}fd c={conns}",
            flush=True
        )

    stop_evt.set()
    for t in threads:
        t.join(timeout=8)
    time.sleep(3)

    post_res = {
        'mihomo': proc_stats(os.path.join(BASE_DIR, 'mihomo')),
        'watchdog': proc_stats('luoyun_stable.py watchdog'),
        'conns': len((api_req('/connections').get('connections') or [])),
    }
    total_elapsed = round(time.monotonic() - t_start, 1)
    overall_sla = round(probe_ok / probe_total * 100, 2) if probe_total else 0.0
    total_mb = round(bw_total_bytes / (1024 * 1024), 1)
    avg_mbps = round(bw_total_bytes * 8 / total_elapsed / 1_000_000, 1)
    burst_ok_tot = sum(b['ok'] for b in burst_results)
    burst_all_tot = sum(b['total'] for b in burst_results)

    summary = {
        'duration_s': total_elapsed,
        'interactive_probes': {
            'ok': probe_ok, 'total': probe_total, 'sla_pct': overall_sla,
            'p50_ms': percentile(probe_all_lat, 50),
            'p95_ms': percentile(probe_all_lat, 95),
            'p99_ms': percentile(probe_all_lat, 99),
            'errors': dict(probe_errs),
        },
        'bandwidth': {'total_mb': total_mb, 'avg_mbps': avg_mbps, 'total_resets': bw_resets},
        'burst_waves': {
            'waves': len(burst_results), 'ok': burst_ok_tot, 'total': burst_all_tot,
            'pct': round(burst_ok_tot / burst_all_tot * 100, 1) if burst_all_tot else 0.0,
            'details': burst_results,
        },
        'chaos_injections': chaos_results,
        'outages_ge_2s': outage_events,
        'resources_before': baseline_res,
        'resources_after': post_res,
        'timeline': timeline,
    }
    with open(report_path, 'w', encoding='utf-8') as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)

    print('\n=== SOAK SUMMARY ===', flush=True)
    print(f"Interactive SLA : {probe_ok}/{probe_total} ({overall_sla}%) | P50={summary['interactive_probes']['p50_ms']}ms P95={summary['interactive_probes']['p95_ms']}ms", flush=True)
    print(f"Sustained BW    : {total_mb} MB in {total_elapsed}s (avg {avg_mbps} Mbps, resets={bw_resets})", flush=True)
    print(f"Burst Storms    : {burst_ok_tot}/{burst_all_tot} ({summary['burst_waves']['pct']}%) across {len(burst_results)} waves", flush=True)
    print(f"Outages >= 2s   : {outage_events}", flush=True)
    print(f"Resources       : before={baseline_res} -> after={post_res}", flush=True)
    print(f'Report saved to : {report_path}', flush=True)


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--minutes', type=int, default=10)
    ap.add_argument('--streams', type=int, default=2)
    ap.add_argument('--burst-every', type=int, default=90)
    ap.add_argument('--burst-workers', type=int, default=20)
    ap.add_argument('--burst-reqs', type=int, default=100)
    ap.add_argument('--report', default='soak_report.json')
    args = ap.parse_args()
    c_mins = tuple(m for m in (4, 8) if m < args.minutes)
    run_soak(args.minutes, args.streams, args.burst_every, args.burst_workers, args.burst_reqs, c_mins, args.report)
