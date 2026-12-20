(function () {
  'use strict';

  var csrfMeta = document.querySelector('meta[name="netmind-csrf"]');
  var CSRF = csrfMeta ? csrfMeta.getAttribute('content') : '';

  var state = {
    tab: 'overview',
    sourceName: '',
    sourceKind: '',
    iface: 'eth0',
    histGran: 'minute',
    overview: null,
    incidents: null,
    status: null,
    askRes: null,
    explainRes: null,
    curSeries: [],
    pos: 0,
    left: 48,
    step: 10,
    aiBusy: false
  };

  function el(id) { return document.getElementById(id); }
  function mk(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function fmt(v, d) { return (typeof v === 'number' && isFinite(v)) ? v.toFixed(d == null ? 2 : d) : '—'; }
  function fmtBytes(b) {
    if (typeof b !== 'number' || !isFinite(b)) return '—';
    if (b === 0) return '0 B';
    if (b >= 1073741824) return (b / 1073741824).toFixed(2) + ' GiB';
    if (b >= 1048576) return (b / 1048576).toFixed(2) + ' MiB';
    if (b >= 1024) return (b / 1024).toFixed(2) + ' KiB';
    return b + ' B';
  }
  function fmtHK(unixS) {
    if (!unixS) return '—';
    var d = new Date((unixS + 8 * 3600) * 1000);
    var p = function (n) { return n < 10 ? '0' + n : '' + n; };
    return d.getUTCFullYear() + '-' + p(d.getUTCMonth() + 1) + '-' + p(d.getUTCDate()) + ' ' +
      p(d.getUTCHours()) + ':' + p(d.getUTCMinutes()) + ':' + p(d.getUTCSeconds());
  }

  function apiGet(url) {
    return fetch(url, { credentials: 'same-origin' }).then(function (r) { return r.json(); });
  }
  function apiPost(url, body) {
    return fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-NetMind-CSRF': CSRF },
      body: JSON.stringify(body || {})
    }).then(function (r) { return r.json(); });
  }

  // Tab navigation
  document.querySelectorAll('#mainTabs button').forEach(function (btn) {
    btn.addEventListener('click', function () {
      state.tab = btn.dataset.tab;
      document.querySelectorAll('#mainTabs button').forEach(function (b) {
        b.setAttribute('aria-pressed', String(b === btn));
      });
      document.querySelectorAll('.tab-panel').forEach(function (p) {
        p.classList.toggle('hidden', p.id !== 'tab-' + state.tab);
      });
      if (state.tab === 'history') loadHistory();
      if (state.tab === 'incidents') loadIncidents();
      if (state.tab === 'status') loadStatus();
      if (state.tab === 'overview') drawChart();
    });
  });

  function renderBanners(rt) {
    var bar = el('alertBar');
    clear(bar);
    if (!rt) return;
    if (rt.clock && rt.clock.synced === false) {
      bar.appendChild(mk('div', 'banner-warn', '等待 NTP 对时：' + (rt.clock.reason || '未对时前仅以 uptime 算实时速率，不写历史也不重置预算。')));
    }
    if (rt.storage_ok === false && rt.storage) {
      bar.appendChild(mk('div', 'banner-err', '存储写保护已触发：' + (rt.storage.message || '保持内存监测，禁止回写根分区，付费 AI 已禁用。')));
    }
    var clk = el('clockBadge');
    clk.textContent = rt.clock && rt.clock.synced ? 'UTC+8 · 时钟已同步' : 'UTC+8 · 等待对时';
    clk.className = 'badge ' + (rt.clock && rt.clock.synced ? 'b-live' : 'b-synth');
  }

  function loadOverview() {
    var qs = [];
    if (state.sourceName) qs.push('source=' + encodeURIComponent(state.sourceName));
    if (state.sourceKind) qs.push('kind=' + encodeURIComponent(state.sourceKind));
    return apiGet('/api/v1/overview' + (qs.length ? '?' + qs.join('&') : '')).then(function (data) {
      state.overview = data;
      renderOverview();
    });
  }

  function renderOverview() {
    var data = state.overview || {};
    renderBanners(data.runtime);

    var sb = el('servedBadge');
    sb.textContent = data.served_from === 'memory_ring' ? '实时' : '历史';

    // Dataset selector (separates v2 primary vs v1 rate-only cleanly)
    var sel = el('datasetSelect');
    clear(sel);
    (data.datasets || []).forEach(function (ds) {
      var opt = document.createElement('option');
      opt.value = ds.source_name + '|' + ds.source_kind;
      opt.textContent = ds.source_name + ' [' + (ds.source_kind === 'v2_cumulative' ? 'v2 累计量 主数据' : 'v1 速率 兼容对照') + ']';
      if (data.report && data.report.source_name === ds.source_name && data.report.source_kind === ds.source_kind) {
        opt.selected = true;
      }
      sel.appendChild(opt);
    });
    sel.onchange = function () {
      var parts = sel.value.split('|');
      state.sourceName = parts[0] || '';
      state.sourceKind = parts[1] || '';
      loadOverview();
    };

    var rep = data.report;
    if (!rep || !rep.interfaces || rep.interfaces.length === 0) {
      el('ovTitle').textContent = '暂无采样数据';
      el('ovSub').textContent = '可通过 netmindd import 导入 NetMind-samples.zip，或在 R4S 启用本机采集。';
      return;
    }

    var nav = el('ifaceNav');
    clear(nav);
    var cur = rep.interfaces.find(function (x) { return x.meta.ifname === state.iface; }) || rep.interfaces[0];
    state.iface = cur.meta.ifname;
    rep.interfaces.forEach(function (is) {
      var b = mk('button', '', is.meta.code + ' (' + is.meta.ifname + ')');
      b.type = 'button';
      b.setAttribute('aria-pressed', String(is.meta.ifname === cur.meta.ifname));
      b.onclick = function () { state.iface = is.meta.ifname; renderOverview(); };
      nav.appendChild(b);
    });

    el('ovTitle').textContent = cur.meta.code + '　/　' + cur.meta.ifname;
    el('ovSub').textContent = (rep.start_hk || '') + ' – ' + (rep.end_hk || '') +
      ' · 读数 ' + cur.reading_count + ' · 有效区间 ' + cur.valid_intervals +
      '（' + fmt(cur.total_valid_sec) + ' 秒）· 覆盖率 ' + fmt(cur.coverage_pct) + '% · 缺口 ' + (rep.gaps ? rep.gaps.length : 0);
    el('ifaceExplain').textContent = cur.meta.description;

    var statsEl = el('ovStats');
    clear(statsEl);
    [
      ['下行累计', fmtBytes(cur.down_bytes)],
      ['上行累计', fmtBytes(cur.up_bytes)],
      ['下行均速', fmt(cur.down_avg_kbps) + ' kbit/s'],
      ['上行均速', fmt(cur.up_avg_kbps) + ' kbit/s'],
      ['最高区间上行', fmt(cur.up_peak_kbps) + ' kbit/s']
    ].forEach(function (pair) {
      var d = document.createElement('div');
      d.appendChild(mk('small', '', pair[0]));
      d.appendChild(mk('div', 'num', pair[1]));
      statsEl.appendChild(d);
    });

    state.curSeries = cur.series || [];
    state.pos = 0;
    var bestRate = -1;
    state.curSeries.forEach(function (pt, idx) {
      if (pt.valid && typeof pt.up_kbps === 'number' && pt.up_kbps > bestRate) {
        bestRate = pt.up_kbps;
        state.pos = idx;
      }
    });
    drawChart();

    // Fixed 6-interval WAN replay table
    var sixBody = el('sixBody');
    clear(sixBody);
    if (rep.peak_six_up_wan) {
      var pk = rep.peak_six_up_wan;
      el('sixAnswer').textContent = pk.start_hk + ' – ' + pk.end_hk + '，平均上行 ' + fmt(pk.up_kbps) + ' kbit/s（时长 ' + fmt(pk.duration_s) + ' 秒）。';
    } else {
      el('sixAnswer').textContent = '不足 6 个连续有效区间，暂无法分组。';
    }
    (rep.six_buckets_wan || []).forEach(function (b) {
      var tr = document.createElement('tr');
      if (b.is_peak_up) tr.className = 'hot';
      tr.appendChild(mk('td', '', b.start_hk + '–' + b.end_hk));
      tr.appendChild(mk('td', '', fmt(b.down_kbps)));
      tr.appendChild(mk('td', '', fmt(b.up_kbps)));
      sixBody.appendChild(tr);
    });

    // Calendar minute table
    var minBody = el('minBody');
    clear(minBody);
    if (rep.peak_minute_up_wan && rep.peak_minute_up_wan.up_kbps != null) {
      el('minAnswer').textContent = '覆盖率 ≥90% 的自然分钟最高上行：' + rep.peak_minute_up_wan.minute_hk + '，' + fmt(rep.peak_minute_up_wan.up_kbps) + ' kbit/s。';
    } else {
      el('minAnswer').textContent = '暂无覆盖率 ≥90% 的完整自然分钟。';
    }
    ((rep.minute_buckets && rep.minute_buckets[cur.meta.ifname]) || []).forEach(function (m) {
      var tr = document.createElement('tr');
      if (m.is_peak_up) tr.className = 'hot';
      else if (!m.eligible_for_peak) tr.className = 'dim';
      tr.appendChild(mk('td', '', m.minute_hk));
      tr.appendChild(mk('td', '', fmt(m.coverage_pct, 1) + '%'));
      tr.appendChild(mk('td', '', m.down_kbps != null ? fmt(m.down_kbps) : 'NULL'));
      tr.appendChild(mk('td', '', m.up_kbps != null ? fmt(m.up_kbps) : 'NULL'));
      tr.appendChild(mk('td', '', !m.eligible_for_peak ? '<90% 剔除' : (m.is_estimated ? '跨分估算' : '完整')));
      minBody.appendChild(tr);
    });

    // Health & CAKE queues
    var h = rep.health || {};
    el('healthSummary').textContent = h.sample_count > 0
      ? ('整机 CPU 忙碌率均值 ' + fmt(h.cpu_mean_pct) + '%，P95 ' + fmt(h.cpu_p95_pct) + '%，最高温度 ' + fmt(h.max_temp_c) + ' °C，最低可用内存 ' + fmt(h.min_mem_avail_gib) + ' GiB（' + h.sample_count + ' 个采样点）。')
      : '暂无系统负载数据。';

    var qb = el('queueSummary');
    clear(qb);
    var q = rep.queues || {};
    if (q.ct_min != null && q.ct_max != null) {
      qb.appendChild(mk('p', '', (q.from_hk || '') + ' – ' + (q.to_hk || '') + ' 连接跟踪表范围 ' + q.ct_min + ' 至 ' + q.ct_max + '，上限 ' + (q.ct_limit || 65535) + '。'));
    }
    (q.interfaces || []).forEach(function (qi) {
      var p = document.createElement('p');
      p.appendChild(mk('strong', '', qi.ifname + ' '));
      p.appendChild(document.createTextNode('（' + qi.direction_note + '，' + qi.sample_count + ' 点）：新增 drops ' + qi.drops_delta + '，新增 overlimits ' + qi.overlimits_delta + '，最大采样积压 ' + qi.max_backlog_pkts + ' 包，句柄 ' + (qi.handles || []).join('/') + '。'));
      qb.appendChild(p);
    });
  }

  function drawChart() {
    var svg = el('mainChart');
    var a = state.curSeries;
    var rect = svg.getBoundingClientRect();
    var w = Math.max(320, Math.floor(rect.width || 760));
    var h = w < 520 ? 200 : 228;
    var bottom = h - 28;
    var left = 50, right = 20, topPad = 14;
    state.left = left;
    svg.setAttribute('height', h);
    svg.setAttribute('viewBox', '0 0 ' + w + ' ' + h);
    clear(svg);

    var ns = 'http://www.w3.org/2000/svg';
    if (!a || a.length === 0) {
      var empty = document.createElementNS(ns, 'text');
      empty.setAttribute('x', w / 2);
      empty.setAttribute('y', h / 2);
      empty.setAttribute('text-anchor', 'middle');
      empty.setAttribute('fill', '#4a6370');
      empty.textContent = '暂无有效区间数据';
      svg.appendChild(empty);
      return;
    }

    state.step = a.length > 1 ? (w - left - right) / (a.length - 1) : 0;
    var maxV = 1;
    a.forEach(function (pt) {
      if (pt.valid && typeof pt.down_kbps === 'number') maxV = Math.max(maxV, pt.down_kbps);
      if (pt.valid && typeof pt.up_kbps === 'number') maxV = Math.max(maxV, pt.up_kbps);
    });
    var unit = Math.pow(10, Math.floor(Math.log10(maxV)));
    var yTop = Math.ceil(maxV / unit * 2) * unit / 2;
    var xOf = function (i) { return left + i * state.step; };
    var yOf = function (v) { return bottom - (v / yTop) * (bottom - topPad); };

    for (var i = 0; i <= 4; i++) {
      var val = yTop * i / 4;
      var y = yOf(val);
      var line = document.createElementNS(ns, 'path');
      line.setAttribute('d', 'M ' + left + ' ' + y + ' H ' + (w - right));
      line.setAttribute('stroke', '#dfebeb');
      svg.appendChild(line);
      var lbl = document.createElementNS(ns, 'text');
      lbl.setAttribute('x', left - 8);
      lbl.setAttribute('y', y + 4);
      lbl.setAttribute('text-anchor', 'end');
      lbl.setAttribute('font-size', '11');
      lbl.setAttribute('fill', '#4a6370');
      lbl.textContent = Number(val.toFixed(2));
      svg.appendChild(lbl);
    }

    // Highlight NULL gap intervals distinctly
    a.forEach(function (pt, idx) {
      if (!pt.valid) {
        var r = document.createElementNS(ns, 'rect');
        r.setAttribute('x', Math.max(left, xOf(idx) - Math.max(3, state.step / 2)));
        r.setAttribute('y', topPad);
        r.setAttribute('width', Math.max(6, state.step));
        r.setAttribute('height', bottom - topPad);
        r.setAttribute('fill', 'rgba(180, 83, 9, 0.14)');
        svg.appendChild(r);
      }
    });

    function addLine(field, color, dashed) {
      var seg = [];
      function flush() {
        if (seg.length === 0) return;
        if (seg.length === 1) {
          var c = document.createElementNS(ns, 'circle');
          c.setAttribute('cx', seg[0][0]); c.setAttribute('cy', seg[0][1]);
          c.setAttribute('r', '2.6'); c.setAttribute('fill', color);
          svg.appendChild(c);
        } else {
          var pl = document.createElementNS(ns, 'polyline');
          pl.setAttribute('points', seg.map(function (p) { return p[0].toFixed(1) + ',' + p[1].toFixed(1); }).join(' '));
          pl.setAttribute('fill', 'none'); pl.setAttribute('stroke', color);
          pl.setAttribute('stroke-width', '2.3'); pl.setAttribute('stroke-linejoin', 'round');
          if (dashed) pl.setAttribute('stroke-dasharray', '5 3');
          svg.appendChild(pl);
        }
        seg = [];
      }
      a.forEach(function (pt, idx) {
        if (pt.valid && typeof pt[field] === 'number') seg.push([xOf(idx), yOf(pt[field])]);
        else flush();
      });
      flush();
    }
    addLine('down_kbps', '#007967', false);
    addLine('up_kbps', '#b6561c', true);

    var ticks = w < 520 ? 3 : 6;
    for (var k = 0; k <= ticks; k++) {
      var j = Math.round(k * (a.length - 1) / ticks);
      var tx = document.createElementNS(ns, 'text');
      tx.setAttribute('x', xOf(j)); tx.setAttribute('y', h - 6);
      tx.setAttribute('text-anchor', 'middle'); tx.setAttribute('font-size', '11');
      tx.setAttribute('fill', '#4a6370'); tx.textContent = a[j].time_hk;
      svg.appendChild(tx);
    }

    var cursor = document.createElementNS(ns, 'path');
    cursor.id = 'chartCursor';
    cursor.setAttribute('stroke', '#58727a');
    cursor.setAttribute('stroke-dasharray', '3 2');
    svg.appendChild(cursor);
    showCursor(state.pos);
  }

  function showCursor(i) {
    var a = state.curSeries;
    if (!a || a.length === 0) return;
    state.pos = Math.max(0, Math.min(i, a.length - 1));
    var pt = a[state.pos];
    var cur = el('chartCursor');
    var h = Number(el('mainChart').getAttribute('height') || 228);
    if (cur) cur.setAttribute('d', 'M ' + (state.left + state.pos * state.step) + ' 14 V ' + (h - 28));
    if (!pt.valid) {
      el('chartReadout').textContent = pt.time_hk + ' · NULL 缺测/切段（原因：' + (pt.invalid_reason || 'invalid') + '，不按 0 计入）';
    } else {
      el('chartReadout').textContent = pt.time_hk + '（Δ' + fmt(pt.delta_s) + 's）　下行 ' + fmt(pt.down_kbps) + ' kbit/s　上行 ' + fmt(pt.up_kbps) + ' kbit/s';
    }
  }

  el('mainChart').addEventListener('pointermove', function (e) {
    if (!state.step) return;
    var r = el('mainChart').getBoundingClientRect();
    showCursor(Math.round((e.clientX - r.left - state.left) / state.step));
  });
  el('mainChart').addEventListener('keydown', function (e) {
    if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
      e.preventDefault();
      showCursor(state.pos + (e.key === 'ArrowLeft' ? -1 : 1));
    }
  });
  window.addEventListener('resize', drawChart);

  // TAB 2: History
  function loadHistory() {
    var ifc = el('histIface').value;
    apiGet('/api/v1/history?granularity=' + state.histGran + '&ifname=' + encodeURIComponent(ifc)).then(function (d) {
      var tb = el('histBody');
      clear(tb);
      if (d.available === false) {
        el('histNote').textContent = d.reason || '数据库不可用';
        return;
      }
      var rows = d.rows || [];
      el('histNote').textContent = '接口 ' + ifc + '，粒度：' + (state.histGran === 'hour' ? '小时（留存 30 天）' : '分钟（留存 7 天）') + '，共 ' + rows.length + ' 条记录。';
      rows.slice(-60).reverse().forEach(function (r) {
        var tr = document.createElement('tr');
        tr.appendChild(mk('td', '', fmtHK(r.minute_utc_s || r.hour_utc_s)));
        tr.appendChild(mk('td', '', fmt(r.coverage_pct, 1) + '%'));
        tr.appendChild(mk('td', '', r.down_kbps != null ? fmt(r.down_kbps) : 'NULL'));
        tr.appendChild(mk('td', '', r.up_kbps != null ? fmt(r.up_kbps) : 'NULL'));
        tr.appendChild(mk('td', '', r.eligible_for_peak === false ? '<90% 剔除' : (r.is_estimated ? '跨分估算' : '完整')));
        tb.appendChild(tr);
      });
    });
  }
  el('histIface').onchange = loadHistory;
  el('btnHistMin').onclick = function () {
    state.histGran = 'minute';
    el('btnHistMin').setAttribute('aria-pressed', 'true');
    el('btnHistHour').setAttribute('aria-pressed', 'false');
    loadHistory();
  };
  el('btnHistHour').onclick = function () {
    state.histGran = 'hour';
    el('btnHistMin').setAttribute('aria-pressed', 'false');
    el('btnHistHour').setAttribute('aria-pressed', 'true');
    loadHistory();
  };

  function analyze(url, body, output) {
    if (state.aiBusy) return;
    state.aiBusy = true;
    output.textContent = '分析中…';
    function finish(r) {
      state.aiBusy = false;
      clear(output);
      if (!r || !r.answer) {
        output.textContent = r && r.timeout ? '分析超时' : '分析失败';
        return;
      }
      var a = r.answer, card = mk('div', 'card');
      if (r.analysis_mode === 'local_fallback' || r.error_category) card.appendChild(mk('span','badge b-local','本地结果'));
      if (r.local_device) card.appendChild(mk('strong','',r.local_device));
      card.appendChild(mk('p', '', a.summary));
      var local = (r.local_authoritative || {}).summary;
      var more = [local !== a.summary && local, a.next_check, a.limitations].filter(Boolean);
      if (more.length) {
        var detail = mk('details');
        detail.appendChild(mk('summary','','详情'));
        more.forEach(function(s){detail.appendChild(mk('p','',s));});
        card.appendChild(detail);
      }
      var w = r.window;
      if (w) [['devices','设备流量'],['events','关联事件'],['paths','参考路径'],['wan','全屋 WAN']].forEach(function(p){
        var b=mk('button','',p[1]);
        b.onclick=function(){ask('follow/'+w.Start+'/'+w.End+'/'+(w.Tag||'-')+'/'+p[0]);};
        card.appendChild(b);
      });
      output.appendChild(card);
    }
    function fail(){finish(null);}
    function poll(id,n) {
      if (!n) return finish({timeout:true});
      setTimeout(function(){
        apiGet('/api/v1/assistant/jobs/'+encodeURIComponent(id)).then(function(s){
          if (!s || s.status==='failed' || s.error) return fail();
          if (s.result) return finish(s.result);
          poll(id,n-1);
        },fail);
      },1000);
    }
    body.use_cloud = true;
    body.async = true;
    apiPost(url,body).then(function(job){
      if (job && job.job_id) poll(job.job_id,50);
      else finish(job);
    },fail);
  }

  // TAB 3: Incidents & Rules
  function loadIncidents() {
    apiGet('/api/v1/incidents').then(function (data) {
      state.incidents = data;
      renderIncidentList(el('liveIncidents'), data.live_incidents || []);
      var rb = el('rulesBody');
      clear(rb);
      (data.rules || []).forEach(function (r) {
        var tr = document.createElement('tr');
        tr.appendChild(mk('td', '', r.id + ' ' + r.name));
        tr.appendChild(mk('td', '', r.category));
        tr.appendChild(mk('td', '', r.status_label));
        rb.appendChild(tr);
      });
    });
  }

  function renderIncidentList(container, rows) {
    clear(container);
    if (!rows.length) container.textContent = '暂无事件';
    rows.forEach(function(inc){
      var area = mk('div'), b=mk('button','primary','分析');
      area.appendChild(mk('h3','',inc.title));
      area.appendChild(mk('p','',inc.summary_local));
      b.onclick=function(){
        analyze('/api/v1/incidents/'+encodeURIComponent(inc.id)+'/explain',{},el('explainOutput'));
      };
      area.appendChild(b);
      container.appendChild(area);
    });
  }

  function ask(q){
    if (!q.trim()) return;
    analyze('/api/v1/assistant/ask',{question:q.trim(),source_name:state.sourceName,source_kind:state.sourceKind},el('askOutput'));
  }
  var input=el('askInput');
  [['上传峰值','刚才十分钟哪一段上行最高？'],['网段对比','网段对比'],['谁在上传','谁在上传？'],
   ['队列负载','CAKE 队列和网关负载如何？'],['采集缺口','采集覆盖率和缺口情况？'],
   ['周报','近七天周报'],['线路对比','24 小时路径对比'],['近期事件','24 小时同窗事件'],
   ['今日用量','今天 WAN 用量'],['昨日用量','昨天 WAN 用量'],['设备排行','今天哪个设备上传最多？']].forEach(function(p){
    var b=mk('button','',p[0]);
    b.onclick=function(){if(!state.aiBusy){input.value=p[1];ask(p[1]);}};
    el('quickPrompts').appendChild(b);
  });
  el('btnAsk').onclick=function(){ask(input.value);};
  input.onkeydown=function(e){if(e.key==='Enter' && !e.isComposing) ask(input.value);};

  // TAB 5: Status & Budget
  function loadStatus() {
    apiGet('/api/v1/status').then(function (d) {
      state.status = d;
      var rt = d.runtime || {};
      var ai = d.ai || {};
      var u = ai.usage || {};
      renderBanners(rt);

      var rg = el('runtimeGrid');
      clear(rg);
      [
        ['版本', rt.version || '—'],
        ['平台 / 核心', (rt.goos || '') + '/' + (rt.goarch || '') + ' (P=' + (rt.gomaxprocs || 1) + ')'],
        ['进程内存', rt.process_rss_mib != null ? fmt(rt.process_rss_mib, 1) + ' MiB RSS' : fmt(rt.alloc_mib, 1) + ' MiB'],
        ['DB 体积', fmtBytes(rt.db_file_bytes || 0)]
      ].forEach(function (pair) {
        var x = document.createElement('div');
        x.appendChild(mk('small', '', pair[0]));
        x.appendChild(mk('div', 'num', pair[1]));
        rg.appendChild(x);
      });
      el('storageDetail').textContent = '存储保护：' + ((rt.storage && rt.storage.message) || '—') + '（上限 512 MiB，同盘预留 ≥2 GiB）。';
      el('clockDetail').textContent = '时钟状态：' + ((rt.clock && rt.clock.reason) || '—');

      var ag = el('aiGrid');
      clear(ag);
      [
        ['模型 / 模式', (ai.model || '—') + ' / ' + (ai.mode || '—')],
        ['云分析', ai.allow_live_summaries ? '开启' : '关闭'],
        ['今日次数', (u.daily_count || 0) + (ai.unlimited ? ' 次' : ' / ' + ai.daily_limit)],
        ['本月用量', fmt(u.month_total_committed, 4) + (ai.unlimited ? '' : ' / ' + fmt(ai.monthly_budget, 2)) + ' ' + (ai.currency || 'CNY')]
      ].forEach(function (pair) {
        var x = document.createElement('div');
        x.appendChild(mk('small', '', pair[0]));
        x.appendChild(mk('div', 'num', pair[1]));
        ag.appendChild(x);
      });
      el('aiPricingNote').textContent = ai.key_configured ? '' : '未配置密钥';

      var ub = el('usageBody');
      clear(ub);
      var rec = u.recent || [];
      if (rec.length === 0) {
        var emptyTr = document.createElement('tr');
        var td = mk('td', 'left', '暂无记录');
        td.colSpan = 7;
        emptyTr.appendChild(td);
        ub.appendChild(emptyTr);
      } else {
        rec.forEach(function (r) {
          var tr = document.createElement('tr');
          tr.appendChild(mk('td', '', fmtHK(r.created_at_utc)));
          tr.appendChild(mk('td', '', r.endpoint));
          tr.appendChild(mk('td', '', r.is_synthetic ? '模拟' : '实测'));
          tr.appendChild(mk('td', '', r.model));
          tr.appendChild(mk('td', '', r.status + (r.error_category ? ' / ' + r.error_category : '')));
          tr.appendChild(mk('td', '', String(r.total_tokens || 0)));
          tr.appendChild(mk('td', '', fmt(r.settled_cost != null ? r.settled_cost : r.reserved_cost, 6) + ' ' + r.currency));
          ub.appendChild(tr);
        });
      }
    });
  }

  // Initial load
  loadOverview();
  loadIncidents();
  loadStatus();
})();
