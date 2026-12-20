'use strict';
'require view';
'require rpc';
'require poll';

/*
 * NetMind 1.0.0 LuCI View (Zero External CDN, Plain-Text Safe Rendering, EN / 中文)
 * 6+1 Pages: Overview | Security | Devices | Routes | AI Assistant | Reports | Settings
 */

var callOverview = rpc.declare({ object: 'luci.netmind', method: 'overview', params: ['source', 'kind'] });
var callDevices = rpc.declare({ object: 'luci.netmind', method: 'devices', params: ['hours'] });
var callHistory = rpc.declare({ object: 'luci.netmind', method: 'history', params: ['granularity', 'ifname', 'hours', 'recent', 'source'] });
var callIncidents = rpc.declare({ object: 'luci.netmind', method: 'incidents' });
var callReport = rpc.declare({ object: 'luci.netmind', method: 'report', params: ['period'] });
var callStatus = rpc.declare({ object: 'luci.netmind', method: 'status' });
var callManage = rpc.declare({ object: 'luci.netmind', method: 'manage', params: ['action', 'id', 'value'] });
var callTriggerAIAsk = rpc.declare({ object: 'luci.netmind', method: 'trigger_ai_ask', params: ['question', 'lang', 'source_name', 'source_kind', 'previous_job', 'incident_id'] });
var callTriggerAIExplain = rpc.declare({ object: 'luci.netmind', method: 'trigger_ai_explain', params: ['incident_id', 'question', 'lang'] });
var callAIJob = rpc.declare({ object: 'luci.netmind', method: 'ai_job', params: ['job_id'] });

function nmLang() {
	try {
		var saved = window.localStorage && window.localStorage.getItem('netmind_lang');
		if (saved === 'en' || saved === 'zh') return saved;
	} catch (e) {}
	var nav = (navigator && (navigator.language || navigator.userLanguage)) || '';
	return /^zh/i.test(nav) ? 'zh' : 'en';
}
function isEn() { return nmLang() === 'en'; }
function curSym(cur) {
	if (cur === 'CNY') return '¥';
	if (cur === 'EUR') return '€';
	if (cur === 'GBP') return '£';
	return '$';
}
var NM_EN = {
	'总览': 'Overview', '安全中心': 'Security', '设备档案': 'Devices', '线路质量': 'Routes',
	'AI 助手': 'AI Assistant', '报告': 'Reports', '系统设置': 'Settings',
	'网络健康': 'Network Health', '家庭安全': 'Home Security', '在线设备': 'Online Devices', '出口线路': 'Route Quality',
	'运行正常': 'Healthy', '一切正常': 'All Clear', '点击前往安全中心核查': 'Tap to review in Security Center',
	'近 24 小时无未处理告警': 'No unreviewed alerts in 24h', '点击查看设备档案与行为基线': 'View device profiles & baselines',
	'实时下载': 'Live Download', '实时上传': 'Live Upload', '实时上传（宽带占比）': 'Live Upload (WAN Share)',
	'近一小时下载': '1h Download', '近一小时上传 / 峰值': '1h Upload / Peak', '暂无有效采样区间': 'No valid samples yet',
	'等待首个采样周期…': 'Waiting for first sample window…', '等待 NTP 对时': 'Waiting for NTP Sync',
	'存储写保护': 'Storage Write Guard', '高风险': 'High Risk', '关注': 'Notice', '提示': 'Info',
	'直连': 'Direct', '拦截': 'Blocked', '未知': 'Unknown', '已核实正常': 'Verified Normal',
	'标为正常': 'Mark Normal', '撤销正常': 'Unmark Normal', '标为待核实': 'Flag for Review', '取消待核实': 'Unflag',
	'事件调查详情': 'Investigate', '收起事件调查': 'Hide Investigation', 'AI 分析': 'AI Analysis', '追问': 'Follow Up',
	'问 AI：这个连接有没有可能是木马？': 'Ask AI: Could this be malware?', '临时限制联网（30 分钟）': 'Restrict Internet (30 min)',
	'检测项目': 'Field', '分析结果': 'Observed Result', '目标 IP': 'Target IP', '目标端口': 'Target Port',
	'传输协议': 'Protocol', '首次出现': 'First Seen', '连接次数': 'Connections', '累计上传': 'Total Upload',
	'累计下载': 'Total Download', '历史行为': 'Historical Behavior', '威胁情报': 'Threat Intel', '风险判断': 'Risk Assessment',
	'更新情报库': 'Update Feeds', '立即更新情报库': 'Update Threat Feeds', 'AI 安全体检': 'AI Security Audit',
	'立即测速': 'Run Probe', '近 1 小时': '1h', '近 24 小时': '24h', '近 7 天': '7d',
	'首次接入': 'First Seen', '历史在线时长': 'Online Hours', '日均下载': 'Daily Download', '日均上传': 'Daily Upload',
	'常用连接时间': 'Active Hours', '常见连接目标': 'Common Services', '近 30 天新增目标': '30d New Targets', '当前风险等级': 'Risk Level',
	'AI 网络与安全助手': 'AI Network & Security Assistant', '清空对话': 'Clear Chat', '提问': 'Ask',
	'今日整体正常吗': 'Network healthy today?', '目前内存占用': 'Memory usage?', '延迟/卡顿诊断': 'Why is it laggy?',
	'有没有可疑流量': 'Any suspicious traffic?', '谁在上传': 'Who is uploading?', '在线设备数': 'Online devices?',
	'今日用量': 'Today usage?', '近七天周报': '7-day report', '网段对比': 'Zone comparison', '线路对比': 'Route comparison',
	'云端分析': 'Cloud AI', '本地摘要': 'Local Summary', '建议操作：': 'Recommended: ', '查该时段设备': 'Devices',
	'查关联事件': 'Incidents', '查参考线路': 'Routes', '查全屋用量': 'Total Usage',
	'日报（24 小时）': 'Daily (24h)', '周报（近 7 天）': 'Weekly (7d)', '月报（近 30 天）': 'Monthly (30d)',
	'AI 解读本期报告': 'AI Explain Report', '全屋总下载': 'Total Download', '全屋总上传': 'Total Upload',
	'上行峰值': 'Peak Upload', '安全异常 / 新设备': 'Alerts / New Devices', '采集覆盖率': 'Coverage',
	'活跃设备流量排行': 'Top Active Devices', '出口线路质量汇总': 'Route Quality Summary',
	'设备': 'Device', '网段': 'Zone', '下载': 'Download', '上传': 'Upload', '有效计量': 'Active Time',
	'参考线路': 'Route', '可用率': 'Availability', '中位延迟': 'Median RTT', 'P95 延迟': 'P95 RTT', '成功 / 失败': 'OK / Fail',
	'24 小时 · 分钟': '24h · 1m', '30 天 · 小时': '30d · 1h', '暂无设备记录': 'No device records yet', '暂无探测数据': 'No probe data yet',
	'服务与存储状态': 'Service & Storage', '版本': 'Version', '运行时长': 'Uptime', '进程 RSS 内存': 'Process RSS',
	'5 分钟提交批次': '5m DB Flushes', 'AI 模型用量 ': 'AI Model Usage ', '无限额': 'Unlimited',
	'模型 / 模式': 'Model / Mode', '实测云分析': 'Live Cloud AI', '今日调用': 'Today Calls', '本月费用': 'Month Cost',
	'开启': 'Enabled', '关闭': 'Disabled', '已绑定': 'Bound', '未绑定': 'Not Bound', '试发一条通知': 'Send Test Push',
	'解除绑定': 'Unbind', '保存绑定': 'Save Binding', '时间': 'Time', '来源': 'Origin', '模型': 'Model',
	'状态': 'Status', '费用': 'Cost', '模拟': 'Synthetic', '实测': 'Live', '暂无云端调用记录': 'No cloud AI calls yet',
	'规则': 'Rule', '说明': 'Description', '低': 'Low', '中': 'Medium', '中高': 'Elevated', '高': 'High',
	'国内 HTTPS': 'Primary HTTPS', '境外 HTTPS': 'Secondary HTTPS', '正常': 'Normal', '排查中': 'Flagged', '家中路由器': 'OpenWrt Router',
	'正在结合实时网关数据与事件记录分析…': 'Analyzing live router metrics and incident evidence…',
	'多层安全检测引擎与规则状态（已知威胁 / 异常行为 / 跨事件关联）': '3-Layer Security Detection Engine & Rules (Threat Intel / Behavior / Correlation)',
	'支持自然语言提问路由器内存/CPU/温度、实时网速、延迟与安全联合诊断，所有结论均可展开「证据追溯」。': 'Ask about CPU/RAM/temperature, live bandwidth, lag root cause, or security anomalies. Every reply includes verifiable local evidence.'
};
function trText(s) {
	if (!isEn() || !s) return s;
	var trimmed = s.trim();
	if (NM_EN[trimmed]) return s.replace(trimmed, NM_EN[trimmed]);
	var m;
	if ((m = trimmed.match(/^(\d+)\s*台$/))) return m[1] + ' online';
	if ((m = trimmed.match(/^(\d+)\s*条待核实$/))) return m[1] + ' pending';
	if ((m = trimmed.match(/^证据追溯（(\d+)\s*条原始依据与边界说明）$/))) return 'Evidence Trace (' + m[1] + ' local facts & limitations)';
	if ((m = trimmed.match(/^历史分钟 \/ 小时明细曲线（(.+)）$/))) return 'Historical Minute / Hour Chart (' + m[1] + ')';
	if ((m = trimmed.match(/^在线设备行为画像 · (\d+) 台（更新于 (.+)）$/))) return 'Online Device Profiles · ' + m[1] + ' devices (updated ' + m[2] + ')';
	if ((m = trimmed.match(/^解除限制（剩余 (\d+) 分钟）$/))) return 'Lift Block (' + m[1] + ' min left)';
	if ((m = trimmed.match(/^已限网 · 剩 (\d+) 分$/))) return 'Restricted · ' + m[1] + 'm left';
	return s;
}
function translateSubtree(root) {
	if (!isEn() || !root) return;
	var w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null, false);
	var n;
	while ((n = w.nextNode())) {
		if (n.nodeValue && /[\u4e00-\u9fff]/.test(n.nodeValue)) {
			var next = trText(n.nodeValue);
			if (next !== n.nodeValue) n.nodeValue = next;
		}
	}
	var inputs = root.querySelectorAll('input[placeholder]');
	for (var i = 0; i < inputs.length; i++) {
		var ph = inputs[i].getAttribute('placeholder') || '';
		if (ph.indexOf('Bark') >= 0) inputs[i].setAttribute('placeholder', 'Enter Bark key or push URL');
		else if (/[\u4e00-\u9fff]/.test(ph)) inputs[i].setAttribute('placeholder', 'Ask about CPU/RAM, lag root cause, or security alerts…');
	}
}

function txt(s) { return document.createTextNode(String(s == null ? '' : s)); }
function actionButton(text, fn, cls) {
	return E('button', { type: 'button', 'class': 'nm-btn' + (cls ? ' ' + cls : ''), click: fn }, txt(text));
}
function fmtNum(v, d) {
	return (typeof v === 'number' && isFinite(v)) ? v.toFixed(d == null ? 2 : d) : '—';
}
function fmtBytes(b) {
	if (typeof b !== 'number' || !isFinite(b)) return '—';
	if (b === 0) return '0 B';
	if (b >= 1073741824) return (b / 1073741824).toFixed(2) + ' GB';
	if (b >= 1048576) return (b / 1048576).toFixed(2) + ' MB';
	if (b >= 1024) return (b / 1024).toFixed(1) + ' KB';
	return b + ' B';
}
function fmtRate(kbps) {
	if (typeof kbps !== 'number' || !isFinite(kbps)) return '—';
	if (kbps >= 1000) return (kbps / 1000).toFixed(2) + ' Mbps';
	if (kbps >= 8) return (kbps / 8).toFixed(0) + ' KB/s';
	return kbps.toFixed(1) + ' kbps';
}
function fmtDuration(sec) {
	sec = Math.floor(sec || 0);
	if (sec < 60) return sec + ' 秒';
	var d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
	if (d > 0) return d + ' 天 ' + h + ' 小时';
	if (h > 0) return h + ' 小时 ' + m + ' 分';
	return m + ' 分钟';
}
function fmtTimeHK(unixS) {
	if (!unixS) return '—';
	var d = new Date(unixS * 1000);
	var p = function(n) { return n < 10 ? '0' + n : '' + n; };
	return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' +
		p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
}
function shortGroup(g) { return String(g || ''); }
function nodeBadgeClass(node) {
	if (node === 'DIRECT') return 'nm-badge nm-b-cloud';
	if (node === 'REJECT') return 'nm-badge nm-b-warn';
	return 'nm-badge nm-b-live';
}
function nodeLabel(node) {
	if (node === 'DIRECT') return '直连';
	if (node === 'REJECT') return '拦截';
	return node || '未知';
}
function incidentTitle(inc) {
	if (inc.rule_id === 'P02') {
		var gl = String(inc.subject_alias || '').indexOf('境外') >= 0 || String(inc.title || '').indexOf('境外') >= 0;
		var to = String(inc.title || '').indexOf('超时') >= 0;
		return (gl ? '境外线路' : '国内线路') + (to ? '连续超时' : '响应变慢');
	}
	return inc.title || '网络事件';
}
function severityInfo(inc) {
	var r = inc.rule_id || '';
	if (r === 'S02' || r === 'D02+S02' || inc.severity === 'high') return ['高风险', 'nm-b-warn'];
	if (r === 'S01' || r === 'D02' || r === 'D03' || r === 'D04' || r === 'D05' || r === 'P02' || r === 'H02' || r === 'Q01') return ['关注', 'nm-b-synth'];
	return ['提示', 'nm-b-local'];
}
function riskBadgeClass(lv) {
	if (lv === '高') return 'nm-badge nm-b-warn';
	if (lv === '中高' || lv === '中') return 'nm-badge nm-b-synth';
	return 'nm-badge nm-b-live';
}

function buildSVGChart(series, width, height) {
	var ns = 'http://www.w3.org/2000/svg';
	var svg = document.createElementNS(ns, 'svg');
	svg.setAttribute('viewBox', '0 0 ' + width + ' ' + height);
	svg.style.width = '100%';
	svg.style.height = height + 'px';
	svg.style.display = 'block';

	if (!series || series.length === 0) {
		var t = document.createElementNS(ns, 'text');
		t.setAttribute('x', width / 2);
		t.setAttribute('y', height / 2);
		t.setAttribute('text-anchor', 'middle');
		t.setAttribute('fill', '#4a6370');
		t.textContent = '暂无有效采样区间';
		svg.appendChild(t);
		return svg;
	}

	var left = 52, right = 18, topPad = 14, bottom = height - 26;
	var maxVal = 1;
	series.forEach(function(pt) {
		if (pt.valid && typeof pt.down_kbps === 'number') maxVal = Math.max(maxVal, pt.down_kbps);
		if (pt.valid && typeof pt.up_kbps === 'number') maxVal = Math.max(maxVal, pt.up_kbps);
	});
	var unit = Math.pow(10, Math.floor(Math.log10(maxVal)));
	var yTop = Math.ceil(maxVal / unit * 2) * unit / 2;
	var step = series.length > 1 ? (width - left - right) / (series.length - 1) : 0;
	var xOf = function(i) { return left + i * step; };
	var yOf = function(v) { return bottom - (v / yTop) * (bottom - topPad); };

	for (var g = 0; g <= 4; g++) {
		var val = yTop * g / 4;
		var y = yOf(val);
		var line = document.createElementNS(ns, 'path');
		line.setAttribute('d', 'M ' + left + ' ' + y + ' H ' + (width - right));
		line.setAttribute('stroke', '#dfebeb');
		svg.appendChild(line);
		var lbl = document.createElementNS(ns, 'text');
		lbl.setAttribute('x', left - 6);
		lbl.setAttribute('y', y + 4);
		lbl.setAttribute('text-anchor', 'end');
		lbl.setAttribute('font-size', '11');
		lbl.setAttribute('fill', '#4a6370');
		lbl.textContent = val >= 1000 ? (val / 1000).toFixed(1) + 'M' : Number(val.toFixed(1));
		svg.appendChild(lbl);
	}

	series.forEach(function(pt, i) {
		if (!pt.valid) {
			var rect = document.createElementNS(ns, 'rect');
			rect.setAttribute('x', Math.max(left, xOf(i) - Math.max(3, step / 2)));
			rect.setAttribute('y', topPad);
			rect.setAttribute('width', Math.max(6, step));
			rect.setAttribute('height', bottom - topPad);
			rect.setAttribute('fill', 'rgba(180,83,9,0.12)');
			svg.appendChild(rect);
		}
	});

	function addSeriesPath(field, color, dashed) {
		var seg = [];
		function flush() {
			if (seg.length === 0) return;
			if (seg.length === 1) {
				var c = document.createElementNS(ns, 'circle');
				c.setAttribute('cx', seg[0][0]);
				c.setAttribute('cy', seg[0][1]);
				c.setAttribute('r', '2.5');
				c.setAttribute('fill', color);
				svg.appendChild(c);
			} else {
				var pl = document.createElementNS(ns, 'polyline');
				pl.setAttribute('points', seg.map(function(p) { return p[0].toFixed(1) + ',' + p[1].toFixed(1); }).join(' '));
				pl.setAttribute('fill', 'none');
				pl.setAttribute('stroke', color);
				pl.setAttribute('stroke-width', '2.2');
				if (dashed) pl.setAttribute('stroke-dasharray', '5 3');
				svg.appendChild(pl);
			}
			seg = [];
		}
		series.forEach(function(pt, i) {
			if (pt.valid && typeof pt[field] === 'number') seg.push([xOf(i), yOf(pt[field])]);
			else flush();
		});
		flush();
	}

	addSeriesPath('down_kbps', '#007967', false);
	addSeriesPath('up_kbps', '#c25e1e', true);

	var tickCount = width < 480 ? 3 : 5;
	for (var k = 0; k <= tickCount; k++) {
		var idx = Math.round(k * (series.length - 1) / tickCount);
		var tx = document.createElementNS(ns, 'text');
		tx.setAttribute('x', xOf(idx));
		tx.setAttribute('y', height - 6);
		tx.setAttribute('text-anchor', 'middle');
		tx.setAttribute('font-size', '11');
		tx.setAttribute('fill', '#4a6370');
		tx.textContent = series[idx].time_hk || '';
		svg.appendChild(tx);
	}
	return svg;
}

function buildProbeChart(probes, width, height) {
	var ns = 'http://www.w3.org/2000/svg';
	var svg = document.createElementNS(ns, 'svg');
	svg.setAttribute('viewBox', '0 0 ' + width + ' ' + height);
	svg.style.width = '100%';
	svg.style.height = height + 'px';
	svg.style.display = 'block';

	var cn = [], gl = [];
	(probes || []).slice(-120).forEach(function(p) {
		if (p.Path === '国内 HTTPS') cn.push(p);
		else if (p.Path === '境外 HTTPS') gl.push(p);
	});
	var len = Math.max(cn.length, gl.length);
	if (len === 0) {
		var t = document.createElementNS(ns, 'text');
		t.setAttribute('x', width / 2); t.setAttribute('y', height / 2);
		t.setAttribute('text-anchor', 'middle'); t.setAttribute('fill', '#4a6370');
		t.textContent = '暂无延迟探针记录';
		svg.appendChild(t);
		return svg;
	}
	var maxMs = 50;
	cn.concat(gl).forEach(function(p) { if (p.MS > maxMs) maxMs = p.MS; });
	maxMs = Math.ceil(maxMs / 50) * 50;
	var left = 46, right = 16, topPad = 12, bottom = height - 22;
	var yOf = function(ms) { return bottom - (ms / maxMs) * (bottom - topPad); };

	for (var g = 0; g <= 4; g++) {
		var v = maxMs * g / 4, y = yOf(v);
		var ln = document.createElementNS(ns, 'path');
		ln.setAttribute('d', 'M ' + left + ' ' + y + ' H ' + (width - right));
		ln.setAttribute('stroke', '#dfebeb');
		svg.appendChild(ln);
		var lb = document.createElementNS(ns, 'text');
		lb.setAttribute('x', left - 6); lb.setAttribute('y', y + 4);
		lb.setAttribute('text-anchor', 'end'); lb.setAttribute('font-size', '11'); lb.setAttribute('fill', '#4a6370');
		lb.textContent = Math.round(v) + 'ms';
		svg.appendChild(lb);
	}
	function plot(list, color) {
		if (!list.length) return;
		var step = list.length > 1 ? (width - left - right) / (list.length - 1) : 0;
		var pts = [];
		list.forEach(function(p, i) {
			var x = left + i * step;
			if (p.MS >= 0) {
				pts.push(x.toFixed(1) + ',' + yOf(p.MS).toFixed(1));
			} else {
				if (pts.length > 1) {
					var pl = document.createElementNS(ns, 'polyline');
					pl.setAttribute('points', pts.join(' '));
					pl.setAttribute('fill', 'none'); pl.setAttribute('stroke', color); pl.setAttribute('stroke-width', '2');
					svg.appendChild(pl);
				}
				pts = [];
				var dot = document.createElementNS(ns, 'circle');
				dot.setAttribute('cx', x); dot.setAttribute('cy', topPad + 4); dot.setAttribute('r', '3'); dot.setAttribute('fill', '#dc2626');
				svg.appendChild(dot);
			}
		});
		if (pts.length > 1) {
			var pl2 = document.createElementNS(ns, 'polyline');
			pl2.setAttribute('points', pts.join(' '));
			pl2.setAttribute('fill', 'none'); pl2.setAttribute('stroke', color); pl2.setAttribute('stroke-width', '2');
			svg.appendChild(pl2);
		}
	}
	plot(cn, '#0c6b61');
	plot(gl, '#2563eb');
	return svg;
}

function buildBarChart(items, valKey1, valKey2, labelKey, color1, color2, unitStr) {
	if (!items || !items.length) return E('p', { 'class': 'nm-note' }, '暂无统计数据');
	var maxV = 1;
	items.forEach(function(it) {
		maxV = Math.max(maxV, (it[valKey1] || 0) + (valKey2 ? (it[valKey2] || 0) : 0));
	});
	return E('div', { 'class': 'nm-bars' }, items.map(function(it) {
		var v1 = it[valKey1] || 0, v2 = valKey2 ? (it[valKey2] || 0) : 0;
		var h1 = Math.max(v1 > 0 ? 4 : 0, Math.round((v1 / maxV) * 76));
		var h2 = Math.max(v2 > 0 ? 4 : 0, Math.round((v2 / maxV) * 76));
		var tip = (it[labelKey] || '') + ': ' + fmtNum(v1, v1 % 1 ? 1 : 0) + (valKey2 ? ' / ' + fmtNum(v2, v2 % 1 ? 1 : 0) : '') + (unitStr || '');
		return E('div', { 'class': 'nm-bar-col', title: tip }, [
			E('div', { 'class': 'nm-bar-track' }, [
				valKey2 && h2 ? E('div', { style: 'height:' + h2 + 'px;background:' + color2 + ';border-radius:3px 3px 0 0' }) : E('span'),
				h1 ? E('div', { style: 'height:' + h1 + 'px;background:' + color1 + ';border-radius:' + (h2 ? '0' : '3px 3px 0 0') }) : E('span')
			]),
			E('small', {}, txt(it[labelKey] || ''))
		]);
	}));
}

return view.extend({
	state: {
		tab: 'live',
		iface: 'eth0',
		hours: 24,
		gran: 'minute',
		reportPeriod: 'day',
		eventFilter: 'all',
		overview: null,
		devices: null,
		history: null,
		incidents: null,
		report: null,
		status: null,
		chatHistory: [],
		explainResult: null,
		explainId: null,
		aiBusy: null
	},

	load: function() {
		return Promise.all([
			callOverview('', ''),
			callIncidents(),
			callStatus()
		]);
	},

	render: function(data) {
		var self = this;
		this.state.overview = data[0] || {};
		this.state.incidents = data[1] || {};
		this.state.status = data[2] || {};

		var css = E('style', {}, [
			'.nm-wrap{max-width:1080px;margin:0 auto;font-variant-numeric:tabular-nums;color:#142f39}',
			'.nm-tabs{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0 14px;align-items:center}',
			'.nm-btn{border:1px solid #cad7da;background:#fff;color:#244955;padding:6px 13px;border-radius:8px;cursor:pointer;font-weight:600;font-size:13px}',
			'.nm-btn.active{background:#143e48;color:#fff;border-color:#143e48}',
			'.nm-btn.primary{background:#0c6b61;color:#fff;border-color:#0c6b61}',
			'.nm-btn.danger{background:#fff;color:#b91c1c;border-color:#fca5a5}',
			'.nm-btn:disabled{opacity:.5;cursor:not-allowed}',
			'.nm-card{min-width:0;overflow-x:auto;overflow-wrap:anywhere;background:#fff;border:1px solid #dae2e3;border-radius:12px;padding:16px 18px;margin-bottom:14px}',
			'.nm-card h3{margin:0 0 10px;color:#142f39;font-size:16px}',
			'.nm-hero{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;margin-bottom:14px}',
			'.nm-kpi{background:#fff;border:1px solid #dae2e3;border-radius:12px;padding:14px 16px;cursor:pointer;transition:border-color .15s}',
			'.nm-kpi:hover{border-color:#0c6b61}',
			'.nm-kpi small{color:#4a6370;font-size:12px;display:block}',
			'.nm-kpi strong{font-size:20px;display:block;margin:4px 0 2px;color:#142f39}',
			'.nm-kpi span.sub{font-size:12px;color:#526d7a}',
			'.nm-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:10px 0}',
			'.nm-stat{background:#f4f7f7;border-radius:8px;padding:10px 12px}',
			'.nm-stat small{color:#4a6370;display:block;font-size:12px}',
			'.nm-stat b{font-size:17px;display:block;margin-top:2px}',
			'.nm-badge{display:inline-block;padding:2px 9px;border-radius:99px;font-size:12px;font-weight:600;margin:2px 6px 2px 0}',
			'.nm-b-live{background:#e6f5f1;color:#0c6b61}',
			'.nm-b-synth{background:#fef3c7;color:#92400e}',
			'.nm-b-cloud{background:#e0f2fe;color:#0369a1}',
			'.nm-b-local{background:#eef2f6;color:#334155}',
			'.nm-b-warn{background:#fee2e2;color:#991b1b}',
			'.nm-tbl{width:100%;border-collapse:collapse;font-size:13px}',
			'.nm-tbl th,.nm-tbl td{border-bottom:1px solid #e2e9ea;padding:7px 6px;text-align:right}',
			'.nm-tbl th:first-child,.nm-tbl td:first-child{text-align:left}',
			'.nm-note{font-size:12px;color:#4a6370;margin:6px 0}',
			'.nm-advice{background:#f0fdfa;border-left:3px solid #0c6b61;padding:10px 12px;border-radius:0 8px 8px 0;margin:8px 0;font-size:13px;line-height:1.6}',
			'.nm-chain{background:#fffbeb;border:1px solid #fde68a;border-radius:10px;padding:12px 14px;margin-bottom:10px}',
			'.nm-chat-u{background:#e6f5f1;border-radius:12px;padding:8px 14px;margin:10px 0 6px auto;max-width:80%;font-weight:600;width:fit-content}',
			'.nm-chat-a{background:#f8fafb;border:1px solid #dae2e3;border-radius:12px;padding:12px 14px;margin:4px 0 12px}',
			'.nm-bars{display:flex;align-items:flex-end;gap:6px;height:102px;padding-top:10px;overflow-x:auto}',
			'.nm-bar-col{flex:1;min-width:26px;display:flex;flex-direction:column;align-items:center;gap:4px}',
			'.nm-bar-track{width:100%;max-width:28px;height:78px;display:flex;flex-direction:column;justify-content:flex-end;background:#f1f5f6;border-radius:4px;overflow:hidden}',
			'.nm-bar-col small{font-size:10px;color:#4a6370;white-space:nowrap}',
			'.nm-card summary{cursor:pointer;color:#0c6b61;font-weight:600;margin-top:6px}',
			'.nm-wrap .nm-card input.nm-input{min-width:0;background:#f6f9fa!important;color:#142f39!important;width:100%;padding:9px 12px;border:1px solid #cad7da;border-radius:8px;box-sizing:border-box;margin:6px 0}'
		].join(''));

		var root = E('div', { 'class': 'nm-wrap' }, [
			css,
			E('div', { 'id': 'nm-banner' }),
			E('div', { 'class': 'nm-tabs', 'id': 'nm-tabs' }),
			E('div', { 'id': 'nm-body' })
		]);

		this.rootEl = root;
		this.renderTabs();
		this.renderBody();

		poll.add(function() {
			if (self.state.tab === 'devices' || self.state.tab === 'routes') return self.reloadDevices();
			if (self.state.tab !== 'live') return;
			return callOverview('', '').then(function(ov) {
				self.state.overview = ov || {};
				self.renderBody();
			});
		}, 10);

		return root;
	},

	switchTab: function(id) {
		var self = this;
		self.state.tab = id;
		self.renderTabs();
		if (id === 'devices' || id === 'routes' || id === 'settings') self.reloadDevices();
		if (id === 'incidents') {
			callIncidents().then(function(inc) { self.state.incidents = inc || {}; self.renderBody(); });
		} else if (id === 'reports') {
			self.reloadReport();
		} else if (id === 'settings') {
			callStatus().then(function(st) { self.state.status = st || {}; self.renderBody(); });
		} else if (id === 'live') {
			callOverview('', '').then(function(ov) { self.state.overview = ov || {}; self.renderBody(); });
		}
		self.renderBody();
	},

	renderTabs: function() {
		var self = this;
		var tabs = [
			['live', '总览'],
			['incidents', '安全中心'],
			['devices', '设备档案'],
			['routes', '线路质量'],
			['ask', 'AI 助手'],
			['reports', '报告'],
			['settings', '系统设置']
		];
		var el = this.rootEl.querySelector('#nm-tabs');
		el.innerHTML = '';
		tabs.forEach(function(t) {
			el.appendChild(E('button', {
				type: 'button',
				'class': 'nm-btn' + (self.state.tab === t[0] ? ' active' : ''),
				click: function() { self.switchTab(t[0]); }
			}, trText(t[1])));
		});
		el.appendChild(E('button', {
			type: 'button',
			'class': 'nm-btn',
			style: 'margin-left:auto',
			click: function() {
				try { window.localStorage.setItem('netmind_lang', isEn() ? 'zh' : 'en'); } catch (e) {}
				self.renderTabs();
				self.renderBody();
			}
		}, isEn() ? '中文' : 'EN'));
	},

	renderBanner: function() {
		var el = this.rootEl.querySelector('#nm-banner');
		el.innerHTML = '';
		var rt = (this.state.overview && this.state.overview.runtime) || (this.state.status && this.state.status.runtime) || {};
		if (rt.clock && rt.clock.synced === false) {
			el.appendChild(E('div', { 'class': 'nm-card', style: 'border-color:#f59e0b;background:#fffbeb' }, [
				E('span', { 'class': 'nm-badge nm-b-synth' }, '等待 NTP 对时'),
				E('span', {}, rt.clock.reason || '未对时前仅计算实时速率，暂不写入历史。')
			]));
		}
		if (rt.storage_ok === false && rt.storage) {
			el.appendChild(E('div', { 'class': 'nm-card', style: 'border-color:#dc2626;background:#fef2f2' }, [
				E('span', { 'class': 'nm-badge nm-b-warn' }, '存储写保护'),
				E('span', {}, rt.storage.message || '数据库写保护已触发，保持内存监测，暂停付费 AI。')
			]));
		}
	},

	renderBody: function() {
		this.renderBanner();
		var body = this.rootEl.querySelector('#nm-body');
		body.innerHTML = '';
		switch (this.state.tab) {
			case 'live': body.appendChild(this.viewLive()); break;
			case 'incidents': body.appendChild(this.viewIncidents()); break;
			case 'devices': body.appendChild(this.viewDevices()); break;
			case 'routes': body.appendChild(this.viewRoutes()); break;
			case 'ask': body.appendChild(this.viewAsk()); break;
			case 'reports': body.appendChild(this.viewReports()); break;
			case 'settings': body.appendChild(this.viewSettings()); break;
		}
		translateSubtree(this.rootEl);
	},

	reloadDevices: function() {
		var self = this;
		return callDevices(this.state.hours || 24).then(function(x) {
			self.state.devices = x || {};
			self.renderBody();
		});
	},

	reloadReport: function() {
		var self = this;
		return Promise.all([
			callReport(self.state.reportPeriod || 'day'),
			callHistory(self.state.gran, self.state.iface, self.state.gran === 'minute' ? 24 : 720, 1, 'r4s-live')
		]).then(function(arr) {
			self.state.report = arr[0] || {};
			self.state.history = arr[1] || {};
			self.renderBody();
		});
	},

	manage: function(cmd, id, value) {
		var self = this;
		return callManage(cmd, id || '', value || '').then(function(r) {
			if (!r || !r.ok) { window.alert((r && r.message) || '操作未完成'); return; }
			if (cmd === 'review') return callIncidents().then(function(v) { self.state.incidents = v; self.renderBody(); });
			self.reloadDevices();
			if (cmd === 'test' || cmd === 'probe') {
				window.setTimeout(function() {
					if (self.state.tab === 'routes' || self.state.tab === 'settings') self.reloadDevices();
				}, 9000);
			}
		}).catch(function() { window.alert('操作失败，请核对权限和网络。'); });
	},

	// 1. 总览 (Dashboard)
	viewLive: function() {
		var self = this;
		var ov = this.state.overview || {};
		if (ov.error) {
			return E('div', { 'class': 'nm-card' }, [E('b', {}, '无法连接 netmindd：'), E('span', {}, ov.message || ov.error)]);
		}
		var rep = ov.report;
		var sum = ov.summary || {};
		if (!rep || !rep.interfaces || !rep.interfaces.length) {
			return E('div', { 'class': 'nm-card' }, '等待首个采样周期…');
		}
		var h = rep.health || {};
		var q = rep.queues || {};
		var cur = rep.interfaces.find(function(x) { return x.meta.ifname === self.state.iface; }) || rep.interfaces[0];
		this.state.iface = cur.meta.ifname;
		var lastPt = (cur.series && cur.series.length) ? cur.series[cur.series.length - 1] : {};

		var cpuCur = h.current_cpu_pct != null ? h.current_cpu_pct : h.cpu_mean_pct;
		var tempCur = h.current_temp_c != null ? h.current_temp_c : h.max_temp_c;
		var memStr = (h.mem_total_gib && h.current_mem_used_gib != null)
			? ((h.current_mem_used_gib < 1 ? (h.current_mem_used_gib * 1024).toFixed(0) + ' MB' : fmtNum(h.current_mem_used_gib) + ' GB') + ' / ' + fmtNum(h.mem_total_gib) + ' GB（' + fmtNum(h.current_mem_used_pct, 1) + '%）')
			: ('可用 ' + fmtNum(h.min_mem_avail_gib) + ' GB');

		var unrev = sum.unreviewed_alerts || 0;
		var cnMs = sum.cn_probe_ms >= 0 ? sum.cn_probe_ms + ' ms' : '—';
		var glMs = sum.global_probe_ms >= 0 ? sum.global_probe_ms + ' ms' : '—';

		// Hero 4 KPI cards matching Image 5 #1
		var hero = E('div', { 'class': 'nm-hero' }, [
			E('div', { 'class': 'nm-kpi', click: function() { self.switchTab('ask'); self.ask('今天整体正常吗？'); } }, [
				E('span', { 'class': 'nm-badge ' + (sum.health_level === 'warn' ? 'nm-b-warn' : 'nm-b-live') }, '网络健康'),
				E('strong', {}, txt(sum.health_text || '运行正常')),
				E('span', { 'class': 'sub' }, txt('CPU ' + fmtNum(cpuCur, 1) + '% · ' + fmtNum(tempCur, 1) + ' °C · 内存 ' + fmtNum(h.current_mem_used_pct, 1) + '%'))
			]),
			E('div', { 'class': 'nm-kpi', click: function() { self.switchTab('incidents'); } }, [
				E('span', { 'class': 'nm-badge ' + (unrev > 0 ? 'nm-b-synth' : 'nm-b-live') }, '家庭安全'),
				E('strong', {}, txt(unrev > 0 ? unrev + ' 条待核实' : '一切正常')),
				E('span', { 'class': 'sub' }, txt(unrev > 0 ? '点击前往安全中心核查' : '近 24 小时无未处理告警'))
			]),
			E('div', { 'class': 'nm-kpi', click: function() { self.switchTab('devices'); } }, [
				E('span', { 'class': 'nm-badge nm-b-cloud' }, '在线设备'),
				E('strong', {}, txt((sum.online_devices || 0) + ' 台')),
				E('span', { 'class': 'sub' }, txt(sum.top_device_name ? '当前最活跃：' + sum.top_device_name : '点击查看设备档案与行为基线'))
			]),
			E('div', { 'class': 'nm-kpi', click: function() { self.switchTab('routes'); } }, [
				E('span', { 'class': 'nm-badge ' + (sum.core_ok ? 'nm-b-live' : 'nm-b-warn') }, '出口线路'),
				E('strong', {}, txt(cnMs + ' / ' + glMs)),
				E('span', { 'class': 'sub' }, txt('国内 / 境外 · OpenClash ' + (sum.core_ok ? '正常' : '未就绪')))
			])
		]);

		var ifaceBar = E('div', { 'class': 'nm-tabs' }, rep.interfaces.map(function(is) {
			return E('button', {
				type: 'button',
				'class': 'nm-btn' + (is.meta.ifname === cur.meta.ifname ? ' active' : ''),
				click: function() { self.state.iface = is.meta.ifname; self.renderBody(); }
			}, is.meta.label || is.meta.code);
		}));

		var stats = E('div', { 'class': 'nm-grid' }, [
			E('div', { 'class': 'nm-stat' }, [E('small', {}, '实时下载'), E('b', {}, fmtRate(lastPt.down_kbps))]),
			E('div', { 'class': 'nm-stat' }, [E('small', {}, cur.meta.ifname === 'eth0' ? '实时上传（宽带占比）' : '实时上传'), E('b', {}, fmtRate(lastPt.up_kbps) + (cur.meta.ifname === 'eth0' && sum.upload_util_pct != null ? ' (' + fmtNum(sum.upload_util_pct, 1) + '%)' : ''))]),
			E('div', { 'class': 'nm-stat' }, [E('small', {}, '近一小时下载'), E('b', {}, fmtBytes(cur.down_bytes))]),
			E('div', { 'class': 'nm-stat' }, [E('small', {}, '近一小时上传 / 峰值'), E('b', {}, fmtBytes(cur.up_bytes) + ' / ' + fmtRate(cur.up_peak_kbps))])
		]);

		var cards = [
			hero,
			E('div', { 'class': 'nm-card' }, [
				E('div', {}, [
					E('span', { 'class': 'nm-badge nm-b-live' }, ov.served_from === 'memory_ring' ? '实时监测' : '历史'),
					E('span', { 'class': 'nm-note' }, (rep.start_hk || '') + ' – ' + (rep.end_hk || '') + (cur.coverage_pct < 95 ? ' · 覆盖率 ' + fmtNum(cur.coverage_pct, 1) + '%' : ''))
				]),
				ifaceBar,
				stats,
				buildSVGChart(cur.series, 760, 210)
			])
		];

		// OpenClash联动卡片 when viewing Proxy (eth1.50)
		var oc = ov.openclash || {};
		if (cur.meta.ifname === 'eth1.50') {
			cards.push(this.renderOpenClashCard(oc));
		}

		// Router Health & CAKE Queue card
		var totalDrops = 0, maxBacklog = 0;
		var qLines = (q.interfaces || []).map(function(qi) {
			totalDrops += (qi.drops_delta || 0);
			maxBacklog = Math.max(maxBacklog, qi.max_backlog_pkts || 0);
			return E('p', { 'class': 'nm-note' }, qi.ifname + '（' + qi.from_hk + '–' + qi.to_hk + '）：丢包 +' + qi.drops_delta + '，整形超限 +' + qi.overlimits_delta + '，最大积压 ' + qi.max_backlog_pkts + ' 包');
		});
		cards.push(E('div', { 'class': 'nm-card' }, [
			E('h3', {}, '路由器状态与出口队列'),
			E('p', {}, '内存已用 ' + memStr + ' · CPU 当前 ' + fmtNum(cpuCur, 1) + '%（均值 ' + fmtNum(h.cpu_mean_pct, 1) + '%）· 温度 ' + fmtNum(tempCur, 1) + ' °C（最高 ' + fmtNum(h.max_temp_c, 1) + ' °C）· 连接数 ' + (q.ct_min != null ? q.ct_min + '–' + q.ct_max : '—') + ' / ' + (q.ct_limit || 65535)),
			E('p', {}, E('span', { 'class': 'nm-badge ' + (totalDrops > 0 || maxBacklog > 10 ? 'nm-b-warn' : 'nm-b-live') }, totalDrops === 0 && maxBacklog === 0 ? '出口队列畅通' : '队列出现丢包或积压')),
			E('details', {}, [E('summary', {}, '队列详细统计')].concat(qLines))
		]));

		return E('div', {}, cards);
	},

	renderOpenClashCard: function(oc) {
		var devRows = (oc.devices || []).map(function(d) {
			var nodeCells = (d.nodes || []).map(function(n) {
				var gs = (n.groups || []).map(shortGroup).join('·');
				return E('span', { 'class': nodeBadgeClass(n.node) }, txt(nodeLabel(n.node) + (gs ? ' (' + gs + ')' : '') + ' ×' + n.links));
			});
			return E('tr', {}, [
				E('td', {}, [E('b', {}, txt(d.name || d.ip)), E('span', { 'class': 'nm-note' }, txt('  ' + d.ip))]),
				E('td', { style: 'text-align:left' }, nodeCells.length ? nodeCells : [E('span', { 'class': 'nm-note' }, '当前空闲')]),
				E('td', {}, txt('' + (d.links || 0)))
			]);
		});
		var grpChips = (oc.groups || []).map(function(g) {
			return E('span', { 'class': nodeBadgeClass(g.now) }, txt(shortGroup(g.group) + ' → ' + nodeLabel(g.now) + (g.delay > 0 ? ' ' + g.delay + 'ms' : '')));
		});
		return E('div', { 'class': 'nm-card' }, [
			E('h3', {}, [txt('OpenClash 代理节点联动 '), E('span', { 'class': 'nm-badge ' + (oc.available ? 'nm-b-live' : 'nm-b-warn') }, oc.available ? '已联动' : '未就绪')]),
			grpChips.length ? E('div', { style: 'margin-bottom:10px' }, [E('small', { 'class': 'nm-note', style: 'display:block;margin-bottom:4px' }, '当前策略组出口：')].concat(grpChips)) : E('span'),
			E('table', { 'class': 'nm-tbl' }, [
				E('thead', {}, E('tr', {}, [E('th', {}, '设备'), E('th', { style: 'text-align:left' }, '当前挂靠节点（策略组）'), E('th', {}, '连接数')])),
				E('tbody', {}, devRows.length ? devRows : [E('tr', {}, E('td', { colspan: 3 }, '暂无代理网段设备记录'))])
			])
		]);
	},

	// 2. 安全中心 (Security Center)
	viewIncidents: function() {
		var self = this, data = self.state.incidents || {}, rows = data.live_incidents || [];
		var groups = data.correlated_groups || [];
		var trend = data.risk_trend || [];
		var invMap = data.investigations || {};
		var threat = data.threat || {};

		var secAlerts = 0, unrev = 0, newDevs = 0;
		rows.forEach(function(inc) {
			if (inc.user_label !== '正常') unrev++;
			if (inc.rule_id === 'D01') newDevs++;
			else if (inc.rule_id !== 'H01') secAlerts++;
		});

		var filtered = rows.filter(function(inc) {
			if (self.state.eventFilter === 'pending') return inc.user_label !== '正常';
			if (self.state.eventFilter === 'normal') return inc.user_label === '正常';
			return true;
		});

		var out = [];
		// Top Security Summary + 7-day Risk Trend
		out.push(E('div', { 'class': 'nm-card' }, [
			E('h3', {}, '安全态势与近 7 天风险趋势'),
			E('div', { 'class': 'nm-grid' }, [
				E('div', { 'class': 'nm-stat' }, [E('small', {}, '异常与线路告警'), E('b', {}, '' + secAlerts)]),
				E('div', { 'class': 'nm-stat' }, [E('small', {}, '待核实事件'), E('b', {}, '' + unrev)]),
				E('div', { 'class': 'nm-stat' }, [E('small', {}, '新设备接入记录'), E('b', {}, '' + newDevs)]),
				E('div', { 'class': 'nm-stat' }, [E('small', {}, '跨事件关联链'), E('b', {}, '' + groups.length)])
			]),
			buildBarChart(trend, 'new_devices', 'alerts', 'date', '#94a3b8', '#ea580c', ' 条'),
			E('p', { 'class': 'nm-note' }, '橙色：异常/安全/线路告警　｜　灰色：新设备首次登记提醒　｜　支持人工确认后对可疑设备执行带倒计时的受控临时限网。')
		]));

		// Local Threat Intelligence Engine Card
		var srcBadges = (threat.sources || []).map(function(s) {
			return E('span', { 'class': 'nm-badge ' + (s.count > 0 ? 'nm-b-live' : 'nm-b-local'), style: 'margin-right:6px;margin-bottom:4px' },
				txt(s.name + ': ' + (s.count > 0 ? s.count + ' 条' : (s.error || '未拉取'))));
		});
		out.push(E('div', { 'class': 'nm-card' }, [
			E('div', { style: 'display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px' }, [
				E('div', {}, [
					E('h3', { style: 'margin:0' }, '本地多源威胁情报库（第一层防御 · 零隐私外发）'),
					E('p', { 'class': 'nm-note', style: 'margin:4px 0 0' },
						threat.ready
							? ('已本地加载 ' + (threat.source_count || 0) + ' 个情报源，共 ' + (threat.total_count || 0) + ' 条恶意 IP/网段（更新于 ' + fmtTimeHK(threat.updated_at) + '）')
							: '本地情报库尚未缓存，点击右侧按钮直接下载公开开源黑名单至 R4S 本地进行毫秒级比对。')
				]),
				actionButton(threat.refreshing ? '正在更新情报库…' : '更新本地威胁情报库', function() {
					self.manage('refresh_intel', '', '');
				}, 'primary')
			]),
			srcBadges.length ? E('div', {}, srcBadges) : E('span')
		]));

		// Cross-Event Correlation Timelines (Image 2)
		if (groups.length) {
			out.push(E('div', { 'class': 'nm-card' }, [
				E('h3', {}, '跨事件关联分析（2 小时合并时间线）')
			].concat(groups.map(function(g) {
				return E('div', { 'class': 'nm-chain' }, [
					E('div', {}, [
						E('span', { 'class': 'nm-badge ' + (g.severity === 'high' ? 'nm-b-warn' : 'nm-b-synth') }, g.count + ' 条关联'),
						E('b', {}, txt(g.device_label))
					]),
					E('p', { 'class': 'nm-note' }, txt(g.summary)),
					E('ul', { style: 'margin:6px 0 0 18px;padding:0;font-size:13px' }, (g.steps || []).map(function(st) {
						return E('li', {}, txt(st.time_hk + ' · [' + st.rule_id + '] ' + st.title + (st.user_label ? '（' + (st.user_label === '排查中' ? '待核实' : st.user_label) + '）' : '')));
					}))
				]);
			}))));
		}

		// Filter bar
		out.push(E('div', { 'class': 'nm-tabs' }, [
			['all', '全部 (' + rows.length + ')'],
			['pending', '待处理 (' + unrev + ')'],
			['normal', '已确认正常 (' + (rows.length - unrev) + ')']
		].map(function(pair) {
			return actionButton(pair[1], function() { self.state.eventFilter = pair[0]; self.renderBody(); }, self.state.eventFilter === pair[0] ? 'active' : '');
		})));

		// Event Timeline Cards + p3 Structured Investigation Panel
		if (!filtered.length) {
			out.push(E('div', { 'class': 'nm-card' }, '当前筛选条件下暂无事件。'));
		} else {
			filtered.forEach(function(inc) {
				var sev = severityInfo(inc);
				var inv = invMap[inc.id] || {};
				var labelText = inc.user_label === '排查中' ? '待核实' : (inc.user_label || '');
				var isNorm = inc.user_label === '正常';
				var isPend = inc.user_label === '排查中';
				var invOpen = self.state.investigateId === inc.id;
				var nowS = Math.floor(Date.now() / 1000);
				var remMin = inv.device_restricted && inv.restrict_until_s > nowS ? Math.max(1, Math.ceil((inv.restrict_until_s - nowS) / 60)) : 0;

				var invBox = E('span');
				if (invOpen) {
					var tblRows = [
						['目标 IP', (inv.dst_ip || '—') + (inv.service && inv.service !== '—' ? '（' + inv.service + '）' : '')],
						['目标端口', inv.dst_port ? String(inv.dst_port) : '—'],
						['传输协议', inv.proto || '—'],
						['首次出现', inv.first_seen_text || '—'],
						['连接次数', inv.hit_count ? (inv.hit_count + ' 次') : '—'],
						['累计上传', inv.has_target ? fmtBytes(inv.tx_bytes || 0) : '—'],
						['累计下载', inv.has_target ? fmtBytes(inv.rx_bytes || 0) : '—'],
						['历史行为', inv.history_behavior || '暂无记录'],
						['威胁情报', inv.threat_intel || '暂无记录'],
						['风险判断', (inv.risk_judgment || '常规观察') + '（风险等级：' + (inv.risk_level || '低') + '）']
					];
					invBox = E('div', { style: 'margin-top:12px;padding:14px;border-radius:10px;border:1px solid #cbd5e1;background:#f8fafc' }, [
						E('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-bottom:8px' }, [
							E('b', { style: 'font-size:14px' }, txt('事件调查详情 · Incident ' + (inv.incident_no || '#0001'))),
							E('span', { 'class': riskBadgeClass(inv.risk_level || '低') }, txt('风险：' + (inv.risk_level || '低')))
						]),
						E('table', { 'class': 'nm-tbl', style: 'margin:0 0 10px' }, [
							E('thead', {}, E('tr', {}, [E('th', { style: 'text-align:left;width:32%' }, '检测项目'), E('th', { style: 'text-align:left' }, '分析结果')])),
							E('tbody', {}, tblRows.map(function(pair) {
								return E('tr', {}, [E('td', { style: 'text-align:left;font-weight:600' }, txt(pair[0])), E('td', { style: 'text-align:left' }, txt(pair[1]))]);
							}))
						]),
						E('div', { 'class': 'nm-tabs', style: 'margin:0' }, [
							actionButton('问 AI：这个连接有没有可能是木马？', function() {
								if (self.state.aiBusy) return;
								self.state.explainId = inc.id;
								self.analyze('explainResult', function() { return callTriggerAIExplain(inc.id, isEn() ? 'Could this connection be malware?' : '这个连接有没有可能是木马？', nmLang()); });
							}, 'primary'),
							inv.can_restrict ? actionButton(remMin > 0 ? ('解除限制（剩余 ' + remMin + ' 分钟）') : '临时限制联网（30 分钟）', function() {
								if (remMin > 0) {
									if (window.confirm('确认立即解除该设备的临时联网限制？')) self.manage('unrestrict', inv.device_tag, '');
								} else {
									if (window.confirm('确认临时限制设备「' + (inv.device_label || inv.device_tag) + '（' + inv.device_ip + '）」的外网访问 30 分钟？（仅限外网，局域网仍可通信，到期自动解除）')) {
										self.manage('restrict', inv.device_tag, '30|' + inc.id);
									}
								}
							}) : E('span')
						])
					]);
				}

				out.push(E('div', { 'class': 'nm-card' }, [
					E('div', {}, [
						E('span', { 'class': 'nm-badge ' + sev[1] }, sev[0]),
						inv.incident_no ? E('span', { 'class': 'nm-badge nm-b-local', style: 'margin-right:6px' }, txt(inv.incident_no)) : E('span'),
						E('b', { style: 'font-size:15px' }, txt(incidentTitle(inc))),
						labelText ? E('span', { 'class': 'nm-badge ' + (isNorm ? 'nm-b-live' : 'nm-b-synth'), style: 'margin-left:8px' }, txt(labelText)) : E('span'),
						remMin > 0 ? E('span', { 'class': 'nm-badge nm-b-warn', style: 'margin-left:6px' }, txt('已限网 · 剩 ' + remMin + ' 分')) : E('span')
					]),
					E('p', { 'class': 'nm-note' }, txt(fmtTimeHK(inc.end_utc_s) + '  ·  ' + (inv.device_label || inc.device_label || inc.subject_alias || '家中路由器'))),
					E('p', { style: 'margin:6px 0 10px' }, txt(inc.summary_local)),
					E('div', { 'class': 'nm-tabs', style: 'margin:0' }, [
						actionButton(invOpen ? '收起事件调查' : '事件调查详情', function() {
							self.state.investigateId = invOpen ? '' : inc.id;
							self.renderBody();
						}, invOpen ? 'active' : 'primary'),
						actionButton('AI 分析', function() {
							if (self.state.aiBusy) return;
							self.state.explainId = inc.id;
							self.analyze('explainResult', function() { return callTriggerAIExplain(inc.id, '', nmLang()); });
						}),
						actionButton(isNorm ? '撤销正常' : '标为正常', function() { self.manage('review', inc.id, isNorm ? '' : '正常'); }),
						actionButton(isPend ? '取消待核实' : '标为待核实', function() { self.manage('review', inc.id, isPend ? '' : '排查中'); })
					]),
					invBox,
					self.state.explainId === inc.id ? E('div', {}, [
                            self.renderAnswerBox(self.state.explainResult, self.state.aiBusy === 'explainResult'),
                            self.state.explainResult && self.state.explainResult.answer ? actionButton('追问', function() {
                                self.state.chatIncident = inc.id;
                                self.state.previousJob = self.state.explainJob;
                                self.state.chatHistory = [{ q: inc.title, res: self.state.explainResult }];
                                self.switchTab('ask');
                            }) : E('span')
                        ]) : E('span')
				]));
			});
		}

		// Detection layers & rules
		out.push(E('details', { 'class': 'nm-card' }, [
			E('summary', {}, '多层安全检测引擎与规则状态（已知威胁 / 异常行为 / 跨事件关联）'),
			E('p', { 'class': 'nm-note' }, '第一层：本地多源威胁情报库毫秒级离线比对（零隐私外发）；第二层：按设备自身行为画像检测新设备、深夜上传、上传激增、短时高并发、陌生外部服务器高频连接、规律性周期连接；第三层：2 小时跨事件合并关联。'),
			E('table', { 'class': 'nm-tbl' }, [
				E('thead', {}, E('tr', {}, [E('th', {}, '规则'), E('th', {}, '状态'), E('th', { style: 'text-align:left' }, '说明')])),
				E('tbody', {}, (data.rules || []).map(function(r) {
					return E('tr', {}, [E('td', {}, txt(r.id + ' ' + r.name)), E('td', {}, txt(r.status_label)), E('td', { style: 'text-align:left' }, txt(r.reason || ''))]);
				}))
			])
		]));

		return E('div', {}, out);
	},

	// 3. 设备档案 (Devices & Full p2 Behavioral Profiles)
	viewDevices: function() {
		var self = this, v = this.state.devices || {}, s = v.snapshot || {}, byID = {}, cards = [];
		var baselines = v.baselines || {};
		var profiles = v.profiles || {};
		var nowS = Math.floor(Date.now() / 1000);
		(v.totals || []).forEach(function(t) { byID[t.Tag] = t; });

		cards.push(E('div', { 'class': 'nm-card' }, [
			E('h3', {}, v.fresh ? '在线设备行为画像 · ' + (s.devices || []).length + ' 台（更新于 ' + fmtTimeHK(s.stamp) + '）' : '采集尚未就绪或已过期'),
			E('p', { 'class': 'nm-note' }, 'AP ' + (s.ap ? '正常' : '未知') + ' · OpenClash 分流 ' + (s.core ? '正常' : '未就绪') + (s.unmatched ? ' · 未归属 ' + s.unmatched : '')),
			E('div', { 'class': 'nm-tabs', style: 'margin-bottom:0' }, [1, 24, 168].map(function(h) {
				var lbl = h === 1 ? '近 1 小时' : (h === 24 ? '近 24 小时' : '近 7 天');
				return actionButton(lbl, function() { self.state.hours = h; self.reloadDevices(); }, h === (self.state.hours || 24) ? 'active' : '');
			}))
		]));

		(s.devices || []).forEach(function(d) {
			var t = byID[d.id] || {};
			delete byID[d.id];
			var bl = baselines[d.id] || {};
			var pf = profiles[d.id] || {};
			var routine = (v.routines || {})[d.id] || '';
			var nodes = d.nodes || {};
			var nodeBadges = Object.keys(nodes).sort(function(a, b) { return nodes[b] - nodes[a]; }).map(function(nk) {
				return E('span', { 'class': nodeBadgeClass(nk) }, txt(nodeLabel(nk) + ' ×' + nodes[nk]));
			});
			var svcBadges = (pf.top_services || []).map(function(sv) {
				return E('span', { 'class': 'nm-badge nm-b-cloud', style: 'margin-right:6px' }, txt(sv));
			});
			var routeLines = Object.keys(d.routes || {}).map(function(rk) { return shortGroup(rk) + ' ×' + d.routes[rk]; });
			var blText = bl.ready
				? ('15 分钟上传基线中位 ' + fmtNum(bl.median_up_mb, 2) + ' MB（已建模 ' + bl.windows + ' 窗口）' + (bl.link_p95 ? ' · 连接常值 P95: ' + bl.link_p95 + ' 条' : ''))
				: ('行为基线学习中（已积累 ' + (bl.windows || 0) + '/7 个有效 15 分钟窗口）' + (bl.link_p95 ? ' · 连接常值 P95: ' + bl.link_p95 + ' 条' : ''));
			var remMin = pf.restricted && pf.restrict_until_s > nowS ? Math.max(1, Math.ceil((pf.restrict_until_s - nowS) / 60)) : 0;
			var recentTargets = pf.recent_targets || [];

			cards.push(E('div', { 'class': 'nm-card' }, [
				E('div', {}, [
					E('b', { style: 'font-size:16px;margin-right:8px' }, txt(d.name)),
					E('span', { 'class': 'nm-badge nm-b-live' }, txt(d.zone + ' · ' + d.state)),
					E('span', { 'class': riskBadgeClass(pf.risk_level || '低'), style: 'margin-left:6px' }, txt('风险：' + (pf.risk_level || '低'))),
					routine ? E('span', { 'class': 'nm-badge nm-b-cloud', style: 'margin-left:6px' }, txt('活动中：' + routine)) : E('span'),
					remMin > 0 ? E('span', { 'class': 'nm-badge nm-b-warn', style: 'margin-left:6px' }, txt('已临时限网 · 剩 ' + remMin + ' 分')) : E('span'),
					bl.events_24h > 0 ? E('span', { 'class': 'nm-badge nm-b-synth', style: 'margin-left:6px' }, txt('24h 事件 ' + bl.events_24h + ' 条')) : E('span')
				]),
				E('p', { 'class': 'nm-note' }, txt('IP ' + d.ip + (d.wifi ? ' · 无线 ' + d.wifi : '') + ' · 活跃连接 ' + (d.Links || 0) + ' 条')),
				nodeBadges.length ? E('div', { style: 'margin:6px 0' }, [E('small', { 'class': 'nm-note', style: 'margin-right:6px' }, '挂靠节点：')].concat(nodeBadges)) : E('span'),
				// p2 Device Behavior Profile Grid
				E('div', { 'class': 'nm-grid' }, [
					E('div', { 'class': 'nm-stat' }, [E('small', {}, '首次接入'), E('b', {}, txt(pf.first_seen_date || '今日'))]),
					E('div', { 'class': 'nm-stat' }, [E('small', {}, '历史在线时长'), E('b', {}, txt((pf.online_hours ? fmtNum(pf.online_hours, 1) : '0.0') + ' 小时'))]),
					E('div', { 'class': 'nm-stat' }, [E('small', {}, '日均下载'), E('b', {}, fmtBytes(pf.daily_down_bytes || 0))]),
					E('div', { 'class': 'nm-stat' }, [E('small', {}, '日均上传'), E('b', {}, fmtBytes(pf.daily_up_bytes || 0))]),
					E('div', { 'class': 'nm-stat' }, [E('small', {}, '常用连接时间'), E('b', { style: 'font-size:15px' }, txt(pf.usual_hours || '样本积累中'))]),
					E('div', { 'class': 'nm-stat' }, [E('small', {}, '近 30 天新增目标'), E('b', {}, txt((pf.new_targets_30d || 0) + ' 个'))]),
					E('div', { 'class': 'nm-stat' }, [E('small', {}, '所选时段下载 / 上传'), E('b', { style: 'font-size:15px' }, txt('↓' + fmtBytes(t.Down || 0) + ' / ↑' + fmtBytes(t.Up || 0)))]),
					E('div', { 'class': 'nm-stat' }, [E('small', {}, '最近周期增量'), E('b', { style: 'font-size:15px' }, d.Sec && v.fresh ? '↓' + fmtBytes(d.Down) + ' ↑' + fmtBytes(d.Up) : '等待周期')])
				]),
				svcBadges.length ? E('div', { style: 'margin:6px 0' }, [E('small', { 'class': 'nm-note', style: 'margin-right:6px' }, '常见连接目标：')].concat(svcBadges)) : E('p', { 'class': 'nm-note' }, '常见连接目标：正在积累连接画像…'),
				E('p', { 'class': 'nm-note' }, txt('行为基线：' + blText)),
				recentTargets.length ? E('details', { style: 'margin-top:6px' }, [
					E('summary', {}, '近期外部连接目标明细（本地统计 · ' + recentTargets.length + ' 项）'),
					E('table', { 'class': 'nm-tbl', style: 'margin-top:6px' }, [
						E('thead', {}, E('tr', {}, [E('th', { style: 'text-align:left' }, '目标 IP / 归属'), E('th', {}, '端口/协议'), E('th', {}, '次数'), E('th', {}, '上传/下载'), E('th', {}, '威胁情报')])),
						E('tbody', {}, recentTargets.map(function(rt) {
							return E('tr', {}, [
								E('td', { style: 'text-align:left' }, txt((rt.dst_ip || rt.host || '—') + (rt.service ? '（' + rt.service + '）' : '（未知外部）'))),
								E('td', {}, txt((rt.dst_port || '—') + '/' + (rt.proto || 'TCP'))),
								E('td', {}, txt(String(rt.hit_count || 1))),
								E('td', {}, txt('↑' + fmtBytes(rt.tx_bytes || 0) + ' ↓' + fmtBytes(rt.rx_bytes || 0))),
								E('td', {}, rt.threat_hits ? E('span', { 'class': 'nm-badge nm-b-warn' }, txt('命中: ' + rt.threat_hits)) : txt('暂无记录'))
							]);
						}))
					])
				]) : E('span'),
				routeLines.length ? E('details', { style: 'margin-top:4px' }, [E('summary', {}, 'OpenClash 策略分流明细（' + routeLines.length + ' 项）'), E('p', { 'class': 'nm-note' }, txt(routeLines.join('　|　')))]) : E('span'),
				E('div', { 'class': 'nm-tabs', style: 'margin:10px 0 0' }, [
					d.known ? actionButton('AI 诊断', function() { self.follow({ Tag: d.id, Start: s.stamp - (self.state.hours || 24) * 3600, End: s.stamp }, 'devices'); }, 'primary') : E('span'),
					d.known ? actionButton(routine ? '结束活动 · ' + routine : '标记 1h 正常活动', function() {
						var n = routine ? '' : window.prompt('未来一小时降低上传提醒，输入：备份 / 游戏更新 / 摄像头', '备份');
						if (n !== null) self.manage('routine', d.id, n);
					}) : E('span'),
					d.known ? actionButton(remMin > 0 ? ('解除限网（剩 ' + remMin + ' 分）') : '临时限制联网', function() {
						if (remMin > 0) {
							if (window.confirm('确认立即解除「' + d.name + '」的临时联网限制？')) self.manage('unrestrict', d.id, '');
						} else {
							var mins = window.prompt('临时限制「' + d.name + '（' + d.ip + '）」的外网访问分钟数（5-120，到期自动解除，局域网保留通信）', '30');
							if (mins !== null && parseInt(mins, 10) > 0) self.manage('restrict', d.id, String(parseInt(mins, 10)));
						}
					}) : E('span'),
					actionButton('修改备注', function() {
						var n = window.prompt('输入设备备注（清空恢复默认）', d.name);
						if (n !== null) self.manage('rename', d.id, n);
					})
				])
			]));
		});

		var offKeys = Object.keys(byID);
		if (offKeys.length) {
			cards.push(E('div', { 'class': 'nm-card' }, [
				E('h3', {}, '近期离线设备（所选时段有流量）'),
				E('table', { 'class': 'nm-tbl' }, [
					E('thead', {}, E('tr', {}, [E('th', {}, '设备'), E('th', {}, '网段'), E('th', {}, '下载'), E('th', {}, '上传')])),
					E('tbody', {}, offKeys.map(function(k) {
						var t = byID[k];
						return E('tr', {}, [E('td', {}, txt((v.names || {})[k] || ('设备 ' + k.slice(0, 5)))), E('td', {}, txt(t.Zone || '—')), E('td', {}, fmtBytes(t.Down)), E('td', {}, fmtBytes(t.Up))]);
					}))
				])
			]));
		}
		return E('div', {}, cards);
	},

	// 4. 线路质量 (Routes & OpenClash Node Load / Advice)
	viewRoutes: function() {
		var self = this, v = this.state.devices || {}, oc = v.openclash || {}, probes = v.probes || [];
		var advice = oc.advice || [];

		// Compute 24h CN / Global stats from probes
		var statOf = function(pathName) {
			var ms = [], fails = 0, latest = -1;
			probes.forEach(function(p) {
				if (p.Path !== pathName) return;
				if (p.MS >= 0) { ms.push(p.MS); latest = p.MS; } else fails++;
			});
			ms.sort(function(a, b) { return a - b; });
			var total = ms.length + fails;
			return {
				latest: latest,
				med: ms.length ? (ms[Math.floor((ms.length - 1) / 2)] + ms[Math.floor(ms.length / 2)]) / 2 : -1,
				p95: ms.length ? ms[Math.floor((ms.length * 95 - 1) / 100)] : -1,
				avail: total ? (ms.length * 100 / total).toFixed(1) + '%' : '—',
				fails: fails,
				total: total
			};
		};
		var cn = statOf('国内 HTTPS'), gl = statOf('境外 HTTPS');

		var cards = [];
		// Advice card
		cards.push(E('div', { 'class': 'nm-card' }, [
			E('h3', {}, '自动调度建议（只读参考）')
		].concat((advice.length ? advice : ['正在收集线路数据…']).map(function(line) {
			return E('div', { 'class': 'nm-advice' }, txt(line));
		}))));

		// Probe KPIs + SVG latency chart + Controls
		cards.push(E('div', { 'class': 'nm-card' }, [
			E('h3', {}, '国内 / 境外参考线路延迟与丢包'),
			E('div', { 'class': 'nm-tabs' }, [
				actionButton('立即测速', function() { self.manage('probe'); }, 'primary'),
				actionButton(v.scheduled ? '关闭每分钟定时探测' : '开启每分钟定时探测', function() { self.manage('schedule', '', v.scheduled ? 'off' : 'on'); })
			]),
			E('div', { 'class': 'nm-grid' }, [
				E('div', { 'class': 'nm-stat' }, [E('small', {}, '国内 HTTPS（最新 / 中位 / P95）'), E('b', {}, (cn.latest >= 0 ? cn.latest : '—') + ' / ' + (cn.med >= 0 ? Math.round(cn.med) : '—') + ' / ' + (cn.p95 >= 0 ? Math.round(cn.p95) : '—') + ' ms')]),
				E('div', { 'class': 'nm-stat' }, [E('small', {}, '国内可用率 / 失败'), E('b', {}, cn.avail + '（失败 ' + cn.fails + '）')]),
				E('div', { 'class': 'nm-stat' }, [E('small', {}, '境外 HTTPS（最新 / 中位 / P95）'), E('b', {}, (gl.latest >= 0 ? gl.latest : '—') + ' / ' + (gl.med >= 0 ? Math.round(gl.med) : '—') + ' / ' + (gl.p95 >= 0 ? Math.round(gl.p95) : '—') + ' ms')]),
				E('div', { 'class': 'nm-stat' }, [E('small', {}, '境外可用率 / 失败'), E('b', {}, gl.avail + '（失败 ' + gl.fails + '）')])
			]),
			buildProbeChart(probes, 760, 180),
			E('p', { 'class': 'nm-note' }, '青绿色：国内 HTTPS（小米 204）　｜　蓝色：境外 HTTPS（Google 204）　｜　顶部红点：超时/失败')
		]));

		// Per-node aggregated traffic & load table
		var nodeRows = (oc.nodes || []).map(function(n) {
			return E('tr', {}, [
				E('td', {}, E('span', { 'class': nodeBadgeClass(n.node) }, txt(nodeLabel(n.node)))),
				E('td', { style: 'text-align:left' }, txt((n.groups || []).map(shortGroup).join(' · ') || '—')),
				E('td', {}, txt(n.devices + ' 台')),
				E('td', {}, txt('' + n.links)),
				E('td', {}, fmtBytes(n.down || 0)),
				E('td', {}, fmtBytes(n.up || 0))
			]);
		});
		cards.push(E('div', { 'class': 'nm-card' }, [
			E('h3', {}, 'OpenClash 活跃节点负载与当前连接流量'),
			E('table', { 'class': 'nm-tbl' }, [
				E('thead', {}, E('tr', {}, [E('th', {}, '出站节点'), E('th', { style: 'text-align:left' }, '关联策略组'), E('th', {}, '承载设备'), E('th', {}, '活跃连接'), E('th', {}, '当前连接下行'), E('th', {}, '当前连接上行')])),
				E('tbody', {}, nodeRows.length ? nodeRows : [E('tr', {}, E('td', { colspan: 6 }, '当前暂无活跃代理连接'))])
			])
		]));

		// Per-device node mapping + strategy groups
		cards.push(this.renderOpenClashCard(oc));

		// Recent 10 probe records collapsible
		cards.push(E('details', { 'class': 'nm-card' }, [
			E('summary', {}, '最近 10 次线路探测明细')
		].concat(probes.slice(-10).reverse().map(function(q) {
			return E('p', { 'class': 'nm-note' }, txt(fmtTimeHK(q.Stamp) + ' · ' + q.Path + ' · ' + (q.MS < 0 ? '失败 (' + (q.Result || '') + ')' : q.MS + ' ms' + (q.FirstMS >= 0 ? '（首字节 ' + q.FirstMS + ' ms）' : ''))));
		}))));

		return E('div', {}, cards);
	},

	// 5. AI 助手 (Multi-turn Chat + Evidence Traceability)
	analyze: function(key, request, qLabel) {
		var self = this, state = self.state;
		if (state.aiBusy) return;
		state.aiBusy = key;
		if (key === 'explainResult') state.explainResult = null;
		if (key === 'chat') state.pendingQuestion = qLabel || '';
		self.renderBody();
		function finish(value) {
			state.aiBusy = null;
			if (key === 'chat') {
				state.chatHistory.push({ q: state.pendingQuestion || '网络诊断', res: value });
				if (state.chatHistory.length > 20) state.chatHistory.shift();
				state.pendingQuestion = '';
			} else {
				state[key] = value;
			}
			self.renderBody();
			callStatus().then(function(s) { state.status = s; }).catch(function() {});
		}
		function failed() { finish({ error: '分析失败，请稍后重试' }); }
		function wait(id, n) {
			if (!n) return finish({ error: '分析超时' });
			setTimeout(function() {
				callAIJob(id).then(function(s) {
					if (!s || s.error || s.status === 'failed') return failed();
					if (s.result) {
                        if (key === 'chat') state.previousJob = id;
                        else if (key === 'explainResult') state.explainJob = id;
                        return finish(s.result);
                    }
					wait(id, n - 1);
				}, failed);
			}, n > 48 ? 600 : 1000);
		}
		Promise.resolve().then(request).then(function(job) {
			if (job && job.job_id) wait(job.job_id, 50);
			else if (job && job.answer) finish(job);
			else failed();
		}, failed);
	},

	renderAnswerBox: function(r, isBusy) {
		var self = this;
		if (isBusy) return E('div', { 'class': 'nm-chat-a', role: 'status' }, '正在结合实时网关数据与事件记录分析…');
		if (!r) return E('span');
		if (r.error || !r.answer) return E('div', { 'class': 'nm-chat-a', role: 'alert' }, txt(r.error || '暂无结果'));
		var a = r.answer, parts = [];
		var hdr = [];
		if (r.local_device) hdr.push(E('span', { 'class': 'nm-badge nm-b-live' }, txt(r.local_device)));
		hdr.push(E('span', { 'class': 'nm-badge ' + (r.analysis_mode === 'cloud' ? 'nm-b-cloud' : 'nm-b-local') }, r.analysis_mode === 'cloud' ? '云端分析' : '本地摘要'));
		if (r.settled_cost != null) hdr.push(E('span', { 'class': 'nm-note' }, txt('¥' + fmtNum(r.settled_cost, 4))));
		parts.push(E('div', { style: 'margin-bottom:6px' }, hdr));
		parts.push(E('p', { style: 'white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.75;margin:4px 0 8px' }, txt(r.mobile_summary || a.summary)));
		if (a.next_check && a.next_check !== a.summary) {
			parts.push(E('div', { 'class': 'nm-advice' }, [E('b', {}, '建议操作：'), txt(a.next_check)]));
		}
		if (a.alternatives && a.alternatives.length) {
			parts.push(E('p', { 'class': 'nm-note' }, txt('其他可能：' + a.alternatives.join('；'))));
		}
		// Verifiable Evidence Traceability (Image 6 #4!)
		var evs = r.evidence_details || [];
		if (evs.length || a.limitations) {
			var evRows = evs.map(function(ev) {
				return E('tr', {}, [E('td', {}, E('b', {}, txt(ev.id))), E('td', {}, txt(ev.kind)), E('td', { style: 'text-align:left' }, txt(ev.summary))]);
			});
			var detChildren = [E('summary', {}, '证据追溯（' + evs.length + ' 条原始依据与边界说明）')];
			if (evRows.length) {
				detChildren.push(E('table', { 'class': 'nm-tbl', style: 'margin-top:6px' }, [
					E('thead', {}, E('tr', {}, [E('th', {}, '编号'), E('th', {}, '类型'), E('th', { style: 'text-align:left' }, '本地实测事实')])),
					E('tbody', {}, evRows)
				]));
			}
			if (a.limitations) detChildren.push(E('p', { 'class': 'nm-note' }, txt('边界说明：' + a.limitations)));
			parts.push(E('details', {}, detChildren));
		}
		if (r.window) {
			parts.push(E('div', { 'class': 'nm-tabs', style: 'margin:10px 0 0' }, [
				['devices', '查该时段设备'], ['events', '查关联事件'], ['paths', '查参考线路'], ['wan', '查全屋用量']
			].map(function(pair) {
				return actionButton(pair[1], function() { self.follow(r.window, pair[0]); });
			})));
		}
		return E('div', { 'class': 'nm-chat-a', 'aria-live': 'polite' }, parts);
	},

	follow: function(w, kind) {
		if (this.state.aiBusy) return;
		this.state.tab = 'ask';
		this.renderTabs();
		var names = { devices: '延伸查询：该时段设备流量', events: '延伸查询：该时段关联事件', paths: '延伸查询：该时段参考线路', wan: '延伸查询：该时段全屋用量' };
		this.ask('follow/' + w.Start + '/' + w.End + '/' + (w.Tag || '-') + '/' + kind, names[kind] || '延伸查询');
	},

	ask: function(q, labelOverride) {
		q = String(q || '').trim();
		if (!q || this.state.aiBusy) return;
		var st = this.state;
		this.analyze('chat', function() { return callTriggerAIAsk(q, nmLang(), '', '', st.previousJob || '', st.chatIncident || ''); }, labelOverride || q);
	},

	viewAsk: function() {
		var self = this;
		var input = E('input', {
			type: 'text', 'class': 'nm-input',
			placeholder: '直接提问，例如“目前内存占用多少？”或“为什么今天打 Xbox 延迟这么高？”',
			maxlength: 180,
			keydown: function(e) { if (e.key === 'Enter' && !e.isComposing) { e.preventDefault(); var v = input.value; input.value = ''; self.ask(v); } }
		});
		var presets = [
			['今日整体正常吗', '今天整体正常吗？'],
			['目前内存占用', '目前内存占用多少？'],
			['延迟/卡顿诊断', '为什么现在延迟高或网速慢？'],
			['有没有可疑流量', '有没有可疑流量？'],
			['谁在上传', '谁在上传？'],
			['在线设备数', '现在有几台设备在线？'],
			['今日用量', '今天用了多少流量？'],
			['近七天周报', '近七天周报'],
			['网段对比', '各网段流量对比如何？'],
			['线路对比', '24 小时路径对比']
		];
		var thread = [];
		self.state.chatHistory.forEach(function(turn) {
			thread.push(E('div', { 'class': 'nm-chat-u' }, txt(turn.q)));
			thread.push(self.renderAnswerBox(turn.res, false));
		});
		if (self.state.aiBusy === 'chat') {
			thread.push(E('div', { 'class': 'nm-chat-u' }, txt(self.state.pendingQuestion || '…')));
			thread.push(self.renderAnswerBox(null, true));
		}
		return E('div', { 'class': 'nm-card' }, [
			E('div', { style: 'display:flex;justify-content:space-between;align-items:center' }, [
				E('h3', { style: 'margin:0' }, 'AI 网络与安全助手'),
				self.state.chatHistory.length ? actionButton('清空对话', function() { self.state.chatHistory = []; self.state.previousJob = ''; self.state.chatIncident = ''; self.renderBody(); }) : E('span')
			]),
			E('div', { 'class': 'nm-tabs' }, presets.map(function(p) { return actionButton(p[0], function() { self.ask(p[1]); }); })),
			E('div', {}, thread.length ? thread : [E('p', { 'class': 'nm-note' }, '支持自然语言提问路由器内存/CPU/温度、实时网速、延迟与安全联合诊断，所有结论均可展开「证据追溯」。')]),
			E('div', { style: 'display:flex;gap:8px;align-items:center;margin-top:10px' }, [
				input,
				E('button', { type: 'button', 'class': 'nm-btn primary', style: 'flex:none', disabled: !!self.state.aiBusy, click: function() { var v = input.value; input.value = ''; self.ask(v); } }, '提问')
			])
		]);
	},

	// 6. 报告 (Daily / Weekly / Monthly Reports + Historical Rollups)
	viewReports: function() {
		var self = this, rep = self.state.report || {}, tr = rep.traffic || {}, sec = rep.security || {};
		var hist = self.state.history || {};

		var periodBar = E('div', { 'class': 'nm-tabs' }, [
			['day', '日报（24 小时）'],
			['week', '周报（近 7 天）'],
			['month', '月报（近 30 天）']
		].map(function(p) {
			return actionButton(p[1], function() {
				self.state.reportPeriod = p[0];
				self.reloadReport();
			}, self.state.reportPeriod === p[0] ? 'active' : '');
		}).concat([
			actionButton('AI 解读本期报告', function() {
				var q = self.state.reportPeriod === 'day' ? '今天整体正常吗？' : '近七天周报';
				self.switchTab('ask');
				self.ask(q);
			}, 'primary')
		]));

		var cards = [];
		cards.push(E('div', { 'class': 'nm-card' }, [
			E('h3', {}, (rep.label || '网络与安全报告') + (rep.start_hk ? ' · ' + rep.start_hk + ' 至 ' + rep.end_hk : '')),
			periodBar,
			E('div', { 'class': 'nm-grid' }, [
				E('div', { 'class': 'nm-stat' }, [E('small', {}, '全屋总下载'), E('b', {}, fmtBytes(tr.down_bytes || 0))]),
				E('div', { 'class': 'nm-stat' }, [E('small', {}, '全屋总上传'), E('b', {}, fmtBytes(tr.up_bytes || 0))]),
				E('div', { 'class': 'nm-stat' }, [E('small', {}, '上行峰值'), E('b', {}, fmtRate(tr.peak_up_kbps) + (tr.peak_up_time ? ' (' + tr.peak_up_time.slice(6) + ')' : ''))]),
				E('div', { 'class': 'nm-stat' }, [E('small', {}, '安全异常 / 新设备'), E('b', {}, (sec.security_alerts || 0) + ' / ' + (sec.new_device_notices || 0))]),
				E('div', { 'class': 'nm-stat' }, [E('small', {}, '采集覆盖率'), E('b', {}, fmtNum(tr.coverage_pct, 1) + '%')])
			]),
			E('p', { 'class': 'nm-note' }, '全屋流量趋势（青绿：下载 MB ｜ 橙色：上传 MB）：'),
			buildBarChart(tr.trend || [], 'down_mb', 'up_mb', 'label', '#0c6b61', '#ea580c', ' MB')
		]));

		// Top devices in report
		var topRows = (rep.top_devices || []).map(function(d) {
			return E('tr', {}, [
				E('td', {}, txt(d.name)),
				E('td', {}, txt(d.zone)),
				E('td', {}, fmtBytes(d.down)),
				E('td', {}, fmtBytes(d.up)),
				E('td', {}, txt(fmtNum(d.valid_min, 1) + ' 分'))
			]);
		});
		cards.push(E('div', { 'class': 'nm-card' }, [
			E('h3', {}, '活跃设备流量排行' + (self.state.reportPeriod === 'month' ? '（设备明细保留近 7 天）' : '')),
			E('table', { 'class': 'nm-tbl' }, [
				E('thead', {}, E('tr', {}, [E('th', {}, '设备'), E('th', {}, '网段'), E('th', {}, '下载'), E('th', {}, '上传'), E('th', {}, '有效计量')])),
				E('tbody', {}, topRows.length ? topRows : [E('tr', {}, E('td', { colspan: 5 }, '暂无设备记录'))])
			])
		]));

		// Route quality in report
		var routeRows = (rep.routes || []).map(function(rt) {
			return E('tr', {}, [
				E('td', {}, txt(rt.label || rt.path)),
				E('td', {}, txt(fmtNum(rt.availability_pct, 1) + '%')),
				E('td', {}, txt(Math.round(rt.median_ms) + ' ms')),
				E('td', {}, txt(Math.round(rt.p95_ms) + ' ms')),
				E('td', {}, txt(rt.success + ' / ' + rt.failures))
			]);
		});
		cards.push(E('div', { 'class': 'nm-card' }, [
			E('h3', {}, '出口线路质量汇总'),
			E('table', { 'class': 'nm-tbl' }, [
				E('thead', {}, E('tr', {}, [E('th', {}, '参考线路'), E('th', {}, '可用率'), E('th', {}, '中位延迟'), E('th', {}, 'P95 延迟'), E('th', {}, '成功 / 失败')])),
				E('tbody', {}, routeRows.length ? routeRows : [E('tr', {}, E('td', { colspan: 5 }, '暂无探测数据'))])
			])
		]));

		// Collapsible Historical Minute/Hour Rollups
		var hRows = hist.rows || [];
		var ifaceNames = ((self.state.overview && self.state.overview.report && self.state.overview.report.interfaces) || []).map(function(x) { return x.meta.ifname; });
		if (!ifaceNames.length) ifaceNames = ['eth0', 'br-lan'];
		cards.push(E('details', { 'class': 'nm-card' }, [
			E('summary', {}, '历史分钟 / 小时明细曲线（' + self.state.iface + '）'),
			E('div', { 'class': 'nm-tabs' }, [
				actionButton('24 小时 · 分钟', function() { self.state.gran = 'minute'; self.reloadReport(); }, self.state.gran === 'minute' ? 'active' : ''),
				actionButton('30 天 · 小时', function() { self.state.gran = 'hour'; self.reloadReport(); }, self.state.gran === 'hour' ? 'active' : '')
			].concat(ifaceNames.map(function(ifc) {
				return actionButton(ifc, function() { self.state.iface = ifc; self.reloadReport(); }, self.state.iface === ifc ? 'active' : '');
			}))),
			buildSVGChart(hRows.map(function(r) {
				return { time_hk: fmtTimeHK(r.minute_utc_s || r.hour_utc_s).slice(self.state.gran === 'minute' ? 11 : 5, 16), valid: r.valid_s > 0, up_kbps: r.up_kbps, down_kbps: r.down_kbps };
			}), 760, 180)
		]));

		return E('div', {}, cards);
	},

	// 7. 系统设置 (Bark, Backups, Audit, AI Ledger)
	viewSettings: function() {
		var self = this, st = self.state.status || {}, rt = st.runtime || {}, ai = st.ai || {}, u = ai.usage || {}, storage = rt.storage || {};
		var dev = self.state.devices || {}, p = dev.push || st.push || {};
		var field = E('input', { type: 'password', 'class': 'nm-input', autocomplete: 'off', placeholder: '输入 Bark 密钥或推送地址' });

		var ledgerRows = (u.recent || []).map(function(r) {
			return E('tr', {}, [
				E('td', {}, fmtTimeHK(r.created_at_utc)),
				E('td', {}, r.is_synthetic ? '模拟' : '实测'),
				E('td', {}, r.model),
				E('td', {}, r.status + (r.error_category ? ' (' + r.error_category + ')' : '')),
				E('td', {}, '' + (r.total_tokens || 0)),
				E('td', {}, curSym(ai.currency) + fmtNum(r.settled_cost != null ? r.settled_cost : r.reserved_cost, 4))
			]);
		});

		return E('div', {}, [
			E('div', { 'class': 'nm-card' }, [
				E('h3', {}, [txt('iPhone Bark 推送通知 '), E('span', { 'class': 'nm-badge ' + (p.ready ? 'nm-b-live' : 'nm-b-local') }, p.ready ? '已绑定' : '未绑定')]),
				E('p', { 'class': 'nm-note' }, txt(p.message || '仅本地事件箱')),
				p.ready ? E('div', { 'class': 'nm-tabs' }, [
					actionButton('试发一条通知', function() { self.manage('test'); }, 'primary'),
					actionButton('解除绑定', function() { if (window.confirm('删除推送地址并停止外发？')) self.manage('disable'); }, 'danger')
				]) : E('div', {}, [
					field,
					E('div', { 'class': 'nm-tabs' }, [
						actionButton('保存绑定', function() {
							if (location.protocol !== 'https:') { window.alert('请使用 HTTPS 管理入口绑定凭据'); return; }
							self.manage('save', '', field.value);
							field.value = '';
						}, 'primary')
					])
				])
			]),
			E('div', { 'class': 'nm-card' }, [
				E('h3', {}, '服务与存储状态'),
				E('div', { 'class': 'nm-grid' }, [
					E('div', { 'class': 'nm-stat' }, [E('small', {}, '版本'), E('b', {}, rt.version || '—')]),
					E('div', { 'class': 'nm-stat' }, [E('small', {}, '运行时长'), E('b', {}, fmtDuration(rt.uptime_seconds))]),
					E('div', { 'class': 'nm-stat' }, [E('small', {}, '进程 RSS 内存'), E('b', {}, rt.process_rss_mib != null ? fmtNum(rt.process_rss_mib, 1) + ' MB' : '—')]),
					E('div', { 'class': 'nm-stat' }, [E('small', {}, '5 分钟提交批次'), E('b', {}, '' + (rt.flush_count || 0))])
				]),
				E('p', { 'class': 'nm-note' }, '存储：' + (storage.message || '—') + ' · 数据库 ' + fmtBytes(rt.db_file_bytes || 0) + ' / 512 MB'),
				dev.backup ? E('p', { 'class': 'nm-note' }, '每日数据库备份：' + (dev.backup.stamp ? fmtTimeHK(dev.backup.stamp) + ' · ' + fmtBytes(dev.backup.bytes) + ' · 已校验' : '等待首次校验')) : E('span'),
				(dev.audit && dev.audit.length) ? E('details', {}, [E('summary', {}, '24 / 72 小时常驻运行审计')].concat(dev.audit.map(function(a) {
					return E('p', { 'class': 'nm-note' }, txt(a.hours + ' 小时 · ' + (!a.ok ? '尚无采样' : (a.window_reached ? '已满窗' : '观察中') + ' · ' + a.samples + ' 次记录 · RSS 峰值 ' + fmtNum(a.rss_peak_mib, 1) + ' MB · 核心缺失 ' + (a.core_missing || 0) + ' 次 · 服务缺失 ' + (a.services_missing || 0) + ' 次')));
				}))) : E('span')
			]),
			E('div', { 'class': 'nm-card' }, [
				E('h3', {}, [txt('AI 模型用量 '), ai.unlimited ? E('span', { 'class': 'nm-badge nm-b-live' }, '无限额') : E('span')]),
				E('div', { 'class': 'nm-grid' }, [
					E('div', { 'class': 'nm-stat' }, [E('small', {}, '模型 / 模式'), E('b', {}, (ai.model || '—') + ' / ' + (ai.mode || '—'))]),
					E('div', { 'class': 'nm-stat' }, [E('small', {}, '实测云分析'), E('b', {}, ai.allow_live_summaries ? '开启' : '关闭')]),
					E('div', { 'class': 'nm-stat' }, [E('small', {}, '今日调用'), E('b', {}, (u.daily_count || 0) + (ai.unlimited ? ' 次' : ' / ' + ai.daily_limit))]),
					E('div', { 'class': 'nm-stat' }, [E('small', {}, '本月费用'), E('b', {}, curSym(ai.currency) + fmtNum(u.month_total_committed, 4) + (ai.unlimited ? '' : ' / ' + fmtNum(ai.monthly_budget, 2)))])
				]),
				E('table', { 'class': 'nm-tbl' }, [
					E('thead', {}, E('tr', {}, [E('th', {}, '时间'), E('th', {}, '来源'), E('th', {}, '模型'), E('th', {}, '状态'), E('th', {}, 'Tokens'), E('th', {}, '费用')])),
					E('tbody', {}, ledgerRows.length ? ledgerRows : [E('tr', {}, E('td', { colspan: 6 }, '暂无云端调用记录'))])
				])
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
