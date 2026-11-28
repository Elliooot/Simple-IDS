'use strict';
// SimpleIDS dashboard. Everything that comes from the log (payload, msg,
// IPs) is attacker-influenced: it is only ever put into the page with
// textContent / text nodes, never as HTML.
(() => {
  const SVGNS = 'http://www.w3.org/2000/svg';
  const PRIO = ['P1', 'P2', 'P3', 'P4+'];
  const REFRESH_MS = 5000;
  const PAGE = 50;
  const $ = (id) => document.getElementById(id);
  const nf = new Intl.NumberFormat('zh-TW');

  // ---------- DOM helpers ----------
  function el(tag, props, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v == null || v === false) continue;
      if (k === 'class') e.className = v;
      else if (k === 'text') e.textContent = v;
      else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
      else e.setAttribute(k, v === true ? '' : v);
    }
    for (const kid of kids.flat()) if (kid != null) e.append(kid);
    return e;
  }
  function sv(tag, attrs, parent) {
    const e = document.createElementNS(SVGNS, tag);
    for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
    if (parent) parent.append(e);
    return e;
  }

  // ---------- formatting ----------
  const fmt = (n) => (n == null ? '—' : nf.format(n));
  function compact(n) {
    const a = Math.abs(n);
    const f = (v, u) => `${Number(v.toFixed(1))}${u}`;
    if (a >= 1e9) return f(n / 1e9, 'G');
    if (a >= 1e6) return f(n / 1e6, 'M');
    if (a >= 1e4) return f(n / 1e3, 'K');
    return nf.format(Number(n.toFixed(a < 10 ? 2 : 0)));
  }
  const mib = (b) => (b == null ? null : b / 1048576);
  const fixed = (d) => (v) => (v == null ? '—' : nf.format(Number(v.toFixed(d))));
  let utc = false;
  function fmtTime(iso, opts) {
    const o = Object.assign({ year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit',
      minute: '2-digit', second: '2-digit', hour12: false }, opts || {});
    if (utc) o.timeZone = 'UTC';
    return new Date(iso).toLocaleString('zh-TW', o);
  }
  const ep = (ip, port) => (ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`);
  const prioClass = (p) => (p >= 1 && p <= 3 ? p : 4);

  // ---------- state (mirrored in the URL hash) ----------
  const KEYS = ['range', 'source', 'priority', 'src', 'dest', 'sid'];
  const state = {};
  function readHash() {
    const p = new URLSearchParams(location.hash.slice(1));
    for (const k of KEYS) state[k] = p.get(k) || '';
  }
  function writeHash() {
    const p = new URLSearchParams();
    for (const k of KEYS) if (state[k]) p.set(k, state[k]);
    history.replaceState(null, '', `#${p}`);
  }
  function query(extra) {
    const p = new URLSearchParams();
    if (state.range) p.set('window', state.range);
    for (const k of KEYS.slice(1)) if (state[k]) p.set(k, state[k]);
    for (const [k, v] of Object.entries(extra || {})) p.set(k, v);
    return p.toString();
  }

  // ---------- tooltip ----------
  const tip = $('tip');
  function showTip(ev, title, rows) {
    tip.replaceChildren(el('div', { class: 't', text: title }),
      ...rows.map(([sw, label, val]) => el('div', { class: 'r' },
        sw ? el('i', { class: sw }) : null, label, el('b', { text: val }))));
    tip.hidden = false;
    moveTip(ev);
  }
  function moveTip(ev) {
    const pad = 14;
    const r = tip.getBoundingClientRect();
    let x = ev.clientX + pad;
    let y = ev.clientY + pad;
    if (x + r.width > innerWidth - 8) x = ev.clientX - r.width - pad;
    if (y + r.height > innerHeight - 8) y = ev.clientY - r.height - pad;
    tip.style.left = `${Math.max(8, x)}px`;
    tip.style.top = `${Math.max(8, y)}px`;
  }
  const hideTip = () => { tip.hidden = true; };

  // ---------- scales ----------
  function niceTicks(max, n) {
    const raw = Math.max(max, 1e-9) / n;
    const p = 10 ** Math.floor(Math.log10(raw));
    const f = raw / p;
    const step = (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * p;
    const top = Math.max(step, Math.ceil(max / step) * step);
    const out = [];
    for (let v = 0; v <= top + step / 2; v += step) out.push(Number(v.toPrecision(12)));
    return out;
  }
  function yAxis(g, ticks, y, x0, x1) {
    for (const t of ticks) {
      sv('line', { class: t === 0 ? 'baseline' : 'gridline', x1: x0, x2: x1, y1: y(t), y2: y(t) }, g);
      const lab = sv('text', { x: x0 - 6, y: y(t) + 4, 'text-anchor': 'end' }, g);
      lab.textContent = compact(t);
    }
  }
  function timeLabel(iso, spanSec) {
    if (spanSec >= 3 * 86400) return fmtTime(iso, { year: undefined, hour: undefined, minute: undefined, second: undefined });
    if (spanSec >= 600) return fmtTime(iso, { year: undefined, month: undefined, day: undefined, second: undefined });
    return fmtTime(iso, { year: undefined, month: undefined, day: undefined });
  }

  // ---------- timeline: stacked columns by priority ----------
  function topRounded(x, top, w, bot, r) {
    r = Math.min(r, w / 2, bot - top);
    return `M${x},${bot}V${top + r}Q${x},${top} ${x + r},${top}H${x + w - r}` +
      `Q${x + w},${top} ${x + w},${top + r}V${bot}Z`;
  }
  function renderTimeline(ov) {
    const host = $('timeline');
    host.replaceChildren();
    $('timeline-legend').replaceChildren(...PRIO.map((p, i) =>
      el('span', {}, el('i', { class: `sw-p${i + 1}` }), p)));
    const b = ov.timeline;
    $('timeline-sub').textContent = ov.bucket_seconds
      ? `每格 ${bucketName(ov.bucket_seconds)}${ov.from ? `，${fmtTime(ov.from)} – ${fmtTime(ov.to)}` : ''}` : '';
    if (!b.length || !ov.totals.alerts) {
      host.append(el('p', { class: 'empty', text: '這個範圍沒有告警' }));
      return;
    }
    const W = Math.max(280, host.clientWidth);
    const H = 220;
    const m = { l: 40, r: 6, t: 8, b: 22 };
    const iw = W - m.l - m.r;
    const ih = H - m.t - m.b;
    const ticks = niceTicks(Math.max(...b.map((x) => x.counts.reduce((a, c) => a + c, 0))), 4);
    const ymax = ticks[ticks.length - 1];
    const y = (v) => m.t + ih - (v / ymax) * ih;
    const root = sv('svg', { viewBox: `0 0 ${W} ${H}`, height: H, role: 'img',
      'aria-label': `告警時間軸，共 ${ov.totals.alerts} 筆` });
    yAxis(root, ticks, y, m.l, W - m.r);
    const band = iw / b.length;
    const bw = Math.max(1, Math.min(24, band - 2));
    const span = b.length * ov.bucket_seconds;
    const every = Math.max(1, Math.ceil(b.length / Math.max(1, Math.floor(iw / 96))));
    b.forEach((bk, i) => {
      const x = m.l + i * band + (band - bw) / 2;
      const last = bk.counts.reduce((a, c, k) => (c ? k : a), -1);
      let acc = 0;
      bk.counts.forEach((c, k) => {
        if (!c) return;
        let top = y(acc + c);
        const bot = y(acc) - (acc ? 2 : 0); // 2px surface gap between segments
        if (bot - top < 1) top = bot - 1;
        const d = k === last ? topRounded(x, top, bw, bot, 4)
          : `M${x},${bot}V${top}H${x + bw}V${bot}Z`;
        sv('path', { d, class: `f-p${k + 1}` }, root);
        acc += c;
      });
      if (i % every === 0) {
        const t = sv('text', { x: m.l + i * band + band / 2, y: H - 6, 'text-anchor': 'middle' }, root);
        t.textContent = timeLabel(bk.t, span);
      }
      const hit = sv('rect', { class: 'hit', x: m.l + i * band, y: m.t, width: band, height: ih }, root);
      const total = bk.counts.reduce((a, c) => a + c, 0);
      const show = (ev) => showTip(ev, `${fmtTime(bk.t)}（${bucketName(ov.bucket_seconds)}）`, [
        ...bk.counts.map((c, k) => [`sw-p${k + 1}`, PRIO[k], fmt(c)]),
        [null, '合計', fmt(total)]]);
      hit.addEventListener('mouseenter', show);
      hit.addEventListener('mousemove', moveTip);
      hit.addEventListener('mouseleave', hideTip);
    });
    host.append(root);
  }
  function bucketName(s) {
    if (s % 86400 === 0) return `${s / 86400} 天`;
    if (s % 3600 === 0) return `${s / 3600} 小時`;
    if (s % 60 === 0) return `${s / 60} 分鐘`;
    return `${s} 秒`;
  }

  // ---------- horizontal bar lists ----------
  function renderBars(host, rows, o) {
    host.replaceChildren();
    if (!rows.length) {
      host.append(el('p', { class: 'empty', text: '沒有資料' }));
      return;
    }
    const max = Math.max(...rows.map(o.value));
    for (const r of rows) {
      const v = o.value(r);
      const fill = el('span', { class: 'bar-fill' });
      fill.style.width = `${(v / max) * 80}%`;
      const row = el(o.onClick ? 'button' : 'div', {
        class: `bar-row${o.onClick ? '' : ' static'}`, type: o.onClick ? 'button' : null,
        'aria-label': `${o.aria(r)}：${fmt(v)} 筆`,
        onclick: o.onClick ? () => o.onClick(r) : null,
        onmouseenter: (ev) => showTip(ev, o.aria(r), o.tip(r)),
        onmousemove: moveTip, onmouseleave: hideTip,
      }, el('span', { class: 'bar-label' }, ...o.label(r)),
      el('span', { class: 'bar-track' }, fill, el('span', { class: 'bar-val', text: fmt(v) })));
      host.append(row);
    }
  }

  // ---------- line charts (small multiples, one y-axis each) ----------
  function lineChart(title, pts, series, vfmt) {
    const box = el('div', { class: 'mini' }, el('h3', { text: title }));
    const shown = series.filter((s) => pts.some((p) => s.get(p) != null));
    if (!shown.length) {
      box.append(el('p', { class: 'empty', text: '沒有資料' }));
      return box;
    }
    if (shown.length > 1) {
      box.append(el('div', { class: 'legend' }, ...shown.map((s) =>
        el('span', {}, el('i', { class: `line sw-${s.cls}` }), s.label))));
    }
    const host = el('div', { class: 'chart' });
    box.append(host);
    requestAnimationFrame(() => drawLines(host, title, pts, shown, vfmt));
    return box;
  }
  function drawLines(host, title, pts, series, vfmt) {
    const W = Math.max(260, host.clientWidth);
    const H = 160;
    const m = { l: 40, r: 44, t: 8, b: 22 };
    const ts = pts.map((p) => Date.parse(p.t));
    const t0 = ts[0];
    const t1 = ts[ts.length - 1];
    const x = (t) => (t1 === t0 ? m.l + (W - m.l - m.r) / 2 : m.l + ((t - t0) / (t1 - t0)) * (W - m.l - m.r));
    let max = 0;
    for (const s of series) for (const p of pts) { const v = s.get(p); if (v != null && v > max) max = v; }
    const ticks = niceTicks(max || 1, 3);
    const ymax = ticks[ticks.length - 1];
    const y = (v) => m.t + (H - m.t - m.b) - (v / ymax) * (H - m.t - m.b);
    const root = sv('svg', { viewBox: `0 0 ${W} ${H}`, height: H, role: 'img', 'aria-label': title });
    yAxis(root, ticks, y, m.l, W - m.r);
    const spanSec = (t1 - t0) / 1000;
    for (const [i, anchor] of [[0, 'start'], [ts.length - 1, 'end']]) {
      if (i === 0 && ts.length === 1) continue;
      const lab = sv('text', { x: x(ts[i]), y: H - 6, 'text-anchor': ts.length === 1 ? 'middle' : anchor }, root);
      lab.textContent = timeLabel(pts[i].t, Math.max(spanSec, 600));
    }
    const ends = [];
    for (const s of series) {
      let d = '';
      let pen = false;
      let lastI = -1;
      pts.forEach((p, i) => {
        const v = s.get(p);
        if (v == null) { pen = false; return; }
        d += `${pen ? 'L' : 'M'}${x(ts[i]).toFixed(1)},${y(v).toFixed(1)}`;
        pen = true;
        lastI = i;
      });
      if (series.length === 1 && d) {
        const first = pts.findIndex((p) => s.get(p) != null);
        sv('path', { class: `area ${s.cls}`, d: `${d}L${x(ts[lastI])},${y(0)}L${x(ts[first])},${y(0)}Z` }, root);
      }
      sv('path', { class: `ln ${s.cls}`, d }, root);
      if (lastI >= 0) ends.push({ s, cx: x(ts[lastI]), cy: y(s.get(pts[lastI])), v: s.get(pts[lastI]) });
    }
    // Direct end labels unless they would collide.
    const collide = ends.length > 1 && Math.abs(ends[0].cy - ends[1].cy) < 14;
    for (const e of ends) {
      sv('circle', { class: `dot ${e.s.cls}`, cx: e.cx, cy: e.cy, r: 4 }, root);
      if (!collide) {
        const t = sv('text', { class: 'val', x: e.cx + 7, y: e.cy + 4 }, root);
        t.textContent = vfmt(e.v);
      }
    }
    // Crosshair + tooltip.
    const cross = sv('line', { class: 'cross', y1: m.t, y2: H - m.b, visibility: 'hidden' }, root);
    const hot = series.map((s) => sv('circle', { class: `dot ${s.cls}`, r: 4, visibility: 'hidden' }, root));
    const hit = sv('rect', { class: 'hit', x: m.l, y: m.t, width: W - m.l - m.r, height: H - m.t - m.b }, root);
    hit.addEventListener('mousemove', (ev) => {
      const r = root.getBoundingClientRect();
      const px = ((ev.clientX - r.left) / r.width) * W;
      let best = 0;
      for (let i = 1; i < ts.length; i++) if (Math.abs(x(ts[i]) - px) < Math.abs(x(ts[best]) - px)) best = i;
      const p = pts[best];
      cross.setAttribute('x1', x(ts[best]));
      cross.setAttribute('x2', x(ts[best]));
      cross.setAttribute('visibility', 'visible');
      series.forEach((s, k) => {
        const v = s.get(p);
        hot[k].setAttribute('visibility', v == null ? 'hidden' : 'visible');
        if (v != null) {
          hot[k].setAttribute('cx', x(ts[best]));
          hot[k].setAttribute('cy', y(v));
        }
      });
      showTip(ev, fmtTime(p.t), series.map((s) => [`sw-${s.cls}`, s.label, vfmt(s.get(p))]));
    });
    hit.addEventListener('mouseleave', () => {
      hideTip();
      cross.setAttribute('visibility', 'hidden');
      hot.forEach((h) => h.setAttribute('visibility', 'hidden'));
    });
    host.replaceChildren(root);
  }

  const STAT_CHARTS = [
    { title: '封包速率（pps）', fmt: fixed(0),
      series: [{ label: 'pps', cls: 's1', get: (p) => (p.interval > 0 ? p.pps : null) }] },
    { title: '吞吐量（Mbit/s）', fmt: fixed(2),
      series: [{ label: 'Mbit/s', cls: 's1', get: (p) => (p.interval > 0 ? p.mbps : null) }] },
    { title: '活躍 flow', fmt: fixed(0),
      series: [{ label: 'flow', cls: 's1', get: (p) => p.flows_active }] },
    { title: '記憶體（MiB）', fmt: fixed(1),
      series: [{ label: '重組 buffer', cls: 's1', get: (p) => mib(p.stream_bytes) },
        { label: 'RSS 高峰', cls: 's2', get: (p) => mib(p.rss_peak_bytes) }] },
    { title: '每封包延遲（µs）', fmt: fixed(1), optional: true,
      series: [{ label: 'p50', cls: 's1', get: (p) => (p.latency_p50_ns == null ? null : p.latency_p50_ns / 1000) },
        { label: 'p99', cls: 's2', get: (p) => (p.latency_p99_ns == null ? null : p.latency_p99_ns / 1000) }] },
    { title: '丟包率（%）', fmt: fixed(3), optional: true,
      series: [{ label: '丟包率', cls: 's1', get: (p) => (p.drop_rate == null ? null : p.drop_rate * 100) }] },
  ];

  function renderStats(st) {
    const host = $('stats');
    host.replaceChildren();
    const pts = st.series;
    $('stats-sub').textContent = st.total
      ? `${fmt(st.total)} 筆 stats 事件${st.total > pts.length ? `（取樣 ${fmt(pts.length)} 點）` : ''}`
      : '';
    if (!pts.length) {
      host.append(el('p', { class: 'empty', text: '沒有 stats 事件：用 --stats-interval 秒數 執行 SimpleIDS，或送 SIGUSR1' }));
      return;
    }
    for (const c of STAT_CHARTS) {
      if (c.optional && !c.series.some((s) => pts.some((p) => s.get(p) != null))) continue;
      host.append(lineChart(c.title, pts, c.series, c.fmt));
    }
  }

  // ---------- KPI tiles ----------
  function kpi(label, value, detail, hero) {
    return el('div', { class: `kpi${hero ? ' hero' : ''}` }, el('div', { class: 'label', text: label }),
      el('div', { class: 'value', text: value }), detail ? el('div', { class: 'detail', text: detail }) : null);
  }
  function renderKpis(ov, st) {
    const t = ov.totals;
    const l = st.latest;
    $('kpis').replaceChildren(
      kpi('告警', fmt(t.alerts), `特徵 ${fmt(t.signature)} · 異常 ${fmt(t.anomaly)}`, true),
      kpi('P1 告警', fmt(t.by_priority[0]), t.alerts ? `佔 ${Math.round((t.by_priority[0] / t.alerts) * 100)}%` : null),
      kpi('來源 IP', fmt(t.sources), null),
      kpi('命中規則', fmt(t.rules), l ? `已載入 ${fmt(l.rules)} 條` : null),
      kpi('封包', l ? compact(l.packets) : '—', l ? `${compact(l.bytes)} bytes` : '尚無 stats'),
      kpi('丟包率', l && l.drop_rate != null ? `${(l.drop_rate * 100).toFixed(2)}%` : '—',
        l && l.drop_rate != null ? `kernel drops ${fmt(l.kernel_drops)}` : '僅即時擷取'),
      kpi('RSS 高峰', l ? `${mib(l.rss_peak_bytes).toFixed(1)} MiB` : '—', null),
    );
  }

  // ---------- filters ----------
  function setFilter(k, v) {
    state[k] = v == null ? '' : String(v);
    shown = PAGE;
    writeHash();
    syncControls();
    refresh();
  }
  function syncControls() {
    for (const b of $('ranges').querySelectorAll('button')) {
      b.setAttribute('aria-pressed', String(b.dataset.range === state.range));
    }
    $('source').value = state.source;
    $('priority').value = state.priority;
    const chips = [];
    const names = { src: '來源 IP', dest: '目的 IP', sid: 'SID' };
    for (const k of ['src', 'dest', 'sid']) {
      if (!state[k]) continue;
      chips.push(el('span', { class: 'chip' }, `${names[k]}：${state[k]}`,
        el('button', { type: 'button', 'aria-label': `移除 ${names[k]} 篩選`, text: '×',
          onclick: () => setFilter(k, '') })));
    }
    $('chips').replaceChildren(...chips);
  }

  // ---------- alerts table ----------
  let shown = PAGE;
  const open = new Set();
  const akey = (a) => `${a.timestamp}|${a.flow_id}|${a.sid}|${a.src_port}|${a.payload.length}`;
  function renderAlerts(res) {
    const body = $('alerts');
    body.replaceChildren();
    $('alerts-sub').textContent = `符合 ${fmt(res.total)} 筆，顯示 ${fmt(res.alerts.length)} 筆`;
    $('more').hidden = res.alerts.length >= res.total;
    if (!res.alerts.length) {
      body.append(el('tr', {}, el('td', { colspan: 7, class: 'empty', text: '沒有告警' })));
      return;
    }
    for (const a of res.alerts) {
      const k = akey(a);
      const pc = prioClass(a.priority);
      const tr = el('tr', { class: 'row', tabindex: 0, 'aria-expanded': String(open.has(k)) },
        el('td', { class: 'mono', text: fmtTime(a.timestamp) }),
        el('td', {}, el('span', { class: 'prio' }, el('i', { class: `sw-p${pc}` }), String(a.priority))),
        el('td', { class: 'mono', text: String(a.sid) }),
        el('td', { class: 'msg', text: a.msg }),
        el('td', { class: 'mono', text: ep(a.src_ip, a.src_port) }),
        el('td', { class: 'mono', text: ep(a.dest_ip, a.dest_port) }),
        el('td', { text: a.app_proto ? `${a.proto}/${a.app_proto}` : a.proto }));
      const toggle = () => { if (open.has(k)) open.delete(k); else open.add(k); renderAlerts(res); };
      tr.addEventListener('click', toggle);
      tr.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); toggle(); } });
      body.append(tr);
      if (open.has(k)) body.append(detailRow(a));
    }
  }
  function detailRow(a) {
    const meta = [
      `動作 ${a.action}`, `來源 ${a.source === 'anomaly' ? '異常偵測' : '特徵規則'}`, `rev ${a.rev}`,
      a.category ? `分類 ${a.category}` : null, `flow ${a.flow_id}`,
      a.payload_truncated ? 'payload 已截斷' : null,
    ].filter(Boolean).join(' · ');
    return el('tr', { class: 'detail-row' }, el('td', { colspan: 7 },
      el('div', { class: 'kv', text: meta }),
      el('pre', { class: 'payload', text: a.payload || '（無 payload）' }),
      el('button', { type: 'button', class: 'link', text: '只看這個來源 IP', onclick: () => setFilter('src', a.src_ip) }),
      el('button', { type: 'button', class: 'link', text: '只看這條規則', onclick: () => setFilter('sid', a.sid) })));
  }

  // ---------- table views (accessibility) ----------
  let last = null;
  function tableView(kind) {
    if (!last) return;
    let head;
    let rows;
    if (kind === 'timeline') {
      $('table-title').textContent = '告警時間軸';
      head = ['時間', ...PRIO, '合計'];
      rows = last.ov.timeline.filter((b) => b.counts.some(Boolean))
        .map((b) => [fmtTime(b.t), ...b.counts.map(fmt), fmt(b.counts.reduce((x, c) => x + c, 0))]);
    } else {
      $('table-title').textContent = '引擎統計';
      head = ['時間', '封包', 'pps', 'Mbit/s', '活躍 flow', '重組 MiB', 'RSS MiB'];
      rows = last.st.series.map((p) => [fmtTime(p.t), fmt(p.packets), fixed(0)(p.interval > 0 ? p.pps : null),
        fixed(2)(p.interval > 0 ? p.mbps : null), fmt(p.flows_active), fixed(1)(mib(p.stream_bytes)),
        fixed(1)(mib(p.rss_peak_bytes))]);
    }
    const table = el('table', {},
      el('thead', {}, el('tr', {}, ...head.map((h, i) => el('th', { scope: 'col', class: i ? 'num' : null, text: h })))),
      el('tbody', {}, ...rows.map((r) => el('tr', {}, ...r.map((c, i) => el('td', { class: i ? 'num' : null, text: c }))))));
    $('table-body').replaceChildren(rows.length ? table : el('p', { class: 'empty', text: '沒有資料' }));
    $('table-dialog').showModal();
  }

  // ---------- data ----------
  async function getJSON(url) {
    const r = await fetch(url, { headers: { Accept: 'application/json' } });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body.error || `${r.status} ${r.statusText}`);
    return body;
  }
  function renderAll() {
    if (!last) return;
    const { ov, st, al, status } = last;
    renderKpis(ov, st);
    renderTimeline(ov);
    renderBars($('top-sources'), ov.top_sources, {
      value: (r) => r.count, aria: (r) => r.ip,
      label: (r) => [el('span', { class: 'mono', text: r.ip })],
      tip: (r) => [[null, '告警', fmt(r.count)], [null, '不同規則', fmt(r.rules)], [null, '最後', fmtTime(r.last)]],
      onClick: (r) => setFilter('src', r.ip),
    });
    renderBars($('top-rules'), ov.top_rules, {
      value: (r) => r.count, aria: (r) => `${r.sid} ${r.msg}`,
      label: (r) => [el('span', { class: 'muted', text: String(r.sid) }), r.msg],
      tip: (r) => [[`sw-p${prioClass(r.priority)}`, `優先級 ${r.priority}`, r.source === 'anomaly' ? '異常' : '特徵'],
        [null, '告警', fmt(r.count)], [null, '不同來源', fmt(r.sources)], [null, '最後', fmtTime(r.last)]],
      onClick: (r) => setFilter('sid', r.sid),
    });
    renderBars($('top-ports'), ov.top_ports, {
      value: (r) => r.count, aria: (r) => `${r.proto} ${r.port}`,
      label: (r) => [el('span', { class: 'muted', text: r.proto }), String(r.port)],
      tip: (r) => [[null, '告警', fmt(r.count)]],
    });
    renderStats(st);
    renderAlerts(al);
    const rd = status.reader || {};
    const files = (rd.files || []).map((f) => f.path);
    const cur = files.length ? files[files.length - 1] : '';
    const ing = ov.ingest;
    const parts = [
      `${rd.follow ? '追蹤' : '已讀取'} ${cur}${files.length > 1 ? `（另有 ${files.length - 1} 個輪替檔）` : ''}`,
      `${fmt(ing.lines)} 行`,
      ing.invalid || ing.too_long ? `${fmt(ing.invalid + ing.too_long)} 行無法解析` : null,
      ing.dropped_alerts ? `已捨棄最舊的 ${fmt(ing.dropped_alerts)} 筆告警（上限 ${fmt(ing.alert_capacity)}）` : null,
      `更新於 ${new Date().toLocaleTimeString('zh-TW', { hour12: false })}`,
    ].filter(Boolean);
    $('status').textContent = parts.join(' · ') + (rd.error ? ` · 錯誤：${rd.error}` : '');
    $('status').classList.toggle('error', !!rd.error);
  }

  let inflight = false;
  async function refresh() {
    if (inflight) return;
    inflight = true;
    try {
      const [ov, st, al, status] = await Promise.all([
        getJSON(`/api/overview?${query({ top: 10, recent: 0 })}`),
        getJSON(`/api/stats?${query({ points: 400 })}`),
        getJSON(`/api/alerts?${query({ limit: shown })}`),
        getJSON('/api/status'),
      ]);
      last = { ov, st, al, status };
      renderAll();
    } catch (e) {
      $('status').textContent = `無法取得資料：${e.message}`;
      $('status').classList.add('error');
    } finally {
      inflight = false;
    }
  }

  // ---------- wiring ----------
  readHash();
  try { utc = localStorage.getItem('simpleids.utc') === '1'; } catch (e) { /* storage unavailable */ }
  $('utc').checked = utc;
  $('utc').addEventListener('change', () => {
    utc = $('utc').checked;
    try { localStorage.setItem('simpleids.utc', utc ? '1' : '0'); } catch (e) { /* ignore */ }
    renderAll();
  });
  $('ranges').addEventListener('click', (ev) => {
    const b = ev.target.closest('button');
    if (b) setFilter('range', b.dataset.range);
  });
  $('source').addEventListener('change', () => setFilter('source', $('source').value));
  $('priority').addEventListener('change', () => setFilter('priority', $('priority').value));
  $('more').addEventListener('click', () => { shown += PAGE; refresh(); });
  for (const b of document.querySelectorAll('[data-table]')) {
    b.addEventListener('click', () => tableView(b.dataset.table));
  }
  $('table-close').addEventListener('click', () => $('table-dialog').close());
  addEventListener('hashchange', () => { readHash(); syncControls(); refresh(); });
  let raf = 0;
  let width = 0;
  new ResizeObserver((entries) => {
    const w = Math.round(entries[0].contentRect.width);
    if (w === width) return; // re-render on width changes only (height follows content)
    width = w;
    cancelAnimationFrame(raf);
    raf = requestAnimationFrame(renderAll);
  }).observe(document.querySelector('main'));
  syncControls();
  refresh();
  setInterval(() => {
    if ($('auto').checked && !document.hidden) refresh();
  }, REFRESH_MS);
})();
