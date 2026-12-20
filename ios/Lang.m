#import "Lang.h"

static NSString *const kNMLangKey = @"nm_lang_mode";

NMLangMode NMGetLangMode(void) {
  NSInteger v = [[NSUserDefaults standardUserDefaults] integerForKey:kNMLangKey];
  if (v == NMLangModeZH || v == NMLangModeEN)
    return (NMLangMode)v;
  return NMLangModeAuto;
}

void NMSetLangMode(NMLangMode mode) {
  [[NSUserDefaults standardUserDefaults] setInteger:mode forKey:kNMLangKey];
  [[NSUserDefaults standardUserDefaults] synchronize];
}

BOOL NMIsEnglish(void) {
  NMLangMode mode = NMGetLangMode();
  if (mode == NMLangModeZH)
    return NO;
  if (mode == NMLangModeEN)
    return YES;
  NSString *pref = NSLocale.preferredLanguages.firstObject ?: @"en";
  return ![pref hasPrefix:@"zh"];
}

static NSDictionary<NSString *, NSString *> *enTable(void) {
  static NSDictionary<NSString *, NSString *> *dict;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    dict = @{
      // Tabs & Navigation
      @"总览" : @"Overview",
      @"设备" : @"Devices",
      @"事件" : @"Events",
      @"问答" : @"Assistant",
      @"安全" : @"Security",
      @"安全中心" : @"Security Center",
      @"设置" : @"Settings",
      @"刷新" : @"Refresh",
      @"好" : @"OK",
      @"取消" : @"Cancel",
      @"确定" : @"Confirm",
      @"清除" : @"Clear",

      // Gateway.m errors & pairing
      @"请先配对网关" : @"Pair with your R4S gateway first",
      @"无法连接。请检查局域网权限、管理 Wi-Fi 和 R4S 的证书指纹。" :
          @"Unable to connect. Check Local Network permission, LAN Wi-Fi, and the R4S certificate fingerprint.",
      @"配对码无效或移动账号未启用" : @"Invalid pairing code or mobile account disabled",
      @"会话已失效或权限不足，请重新刷新" : @"Session expired or insufficient permission — tap Refresh",
      @"请求未完成" : @"Request incomplete",
      @"请在设置中配对" : @"Pair your gateway in Settings",
      @"未获取会话" : @"Failed to create session",
      @"请选择已知网关" : @"Please choose a recognized gateway",
      @"钥匙串不可用，请核对签名" : @"Keychain unavailable — check app signing",
      @"连接 R4S" : @"Connect to Router",
      @"连接路由器" : @"Connect to Router",
      @"配对网关" : @"Pair Gateway",
      @"粘贴 pair-mobile.sh 输出的 netmind:// 配对串，或直接输入配对码。" :
          @"Paste the netmind:// pairing URI from pair-mobile.sh, or paste your token.",
      @"当前网关地址：%@" : @"Gateway Address: %@",
      @"设置路由器地址" : @"Set Router Address",
      @"路由器地址" : @"Router Address",
      @"输入 OpenWrt 局域网 IP 或域名（如 192.168.1.1）" :
          @"Enter OpenWrt LAN IP or hostname (e.g. 192.168.1.1)",
      @"请输入有效的局域网路由器地址（如 192.168.1.1）" :
          @"Enter a valid LAN router IP or local hostname (e.g. 192.168.1.1)",
      @"粘贴电脑上 netmind-mobile.txt 的配对码。无需管理员密码。" :
          @"Paste the pairing URI from pair-mobile.sh. No admin password needed.",
      @"家庭网络监控与 AI 诊断助手" : @"Home Network Monitor & AI Diagnostics",
      @"未连接" : @"Not Connected",
      @"正在读取网关…" : @"Connecting to gateway…",

      // Units & Time
      @"%lld 秒" : @"%lld s",
      @"%lld 分钟" : @"%lld min",
      @"%lld 小时 %lld 分" : @"%lldh %lldm",
      @"%lld 天 %lld 小时" : @"%lldd %lldh",
      @"%.1f 小时" : @"%.1f h",
      @"%.0f 次" : @"%.0f hits",
      @"%.0f 个" : @"%.0f",
      @"%ld 台" : @"%ld",
      @"%ld 连接" : @"%ld conns",
      @"%@ 条连接" : @"%@ conns",
      @"%@ 条关联" : @"%@ linked",
      @"%lu 条合并链" : @"%lu chains",
      @"%lu 项" : @"%lu",
      @"%ld/%lu 规则在线" : @"%ld/%lu active",
      @"峰值 %@" : @"Peak %@",
      @"━━  下行     ┄┄  上行" : @"━━  Down     ┄┄  Up",
      @"下行和上行趋势" : @"Download and upload trend",

      // Overview
      @"全屋" : @"WAN",
      @"直连" : @"Direct",
      @"代理" : @"Proxy",
      @"游戏" : @"Game",
      @"管理" : @"LAN",
      @"管理网" : @"LAN",
      @"拦截" : @"Blocked",
      @"未知节点" : @"Unknown Node",
      @"网络健康" : @"Network Health",
      @"家庭安全" : @"Home Security",
      @"在线设备" : @"Online Devices",
      @"出口线路（国内 / 境外）" : @"Routes (CN / Global)",
      @"出口" : @"Routes",
      @"线路" : @"Routes",
      @"一切正常" : @"All Clear",
      @"%ld 条待核实" : @"%ld to review",
      @"点按进入安全中心" : @"Tap for Security Center",
      @"点按查看全部设备" : @"Tap for all devices",
      @"点按查看线路" : @"Tap for routes",
      @"活跃：%@" : @"Active: %@",
      @"等待测速" : @"Pending probe",
      @"等待首个采集周期…" : @"Waiting for first sample…",
      @"近一小时累计" : @"Past 1h Total",
      @"上行占宽带 %.1f%%" : @"Upload %.1f%% of cap",
      @"历史" : @"History",
      @"历史趋势" : @"History",
      @"周期报告" : @"Reports",
      @"网络报告" : @"Reports",
      @"网络与安全报告" : @"Network & Security Report",
      @"路由器状态" : @"Router Health",
      @"内存已用 %@ / %@（%.1f%%）" : @"RAM %@ / %@ (%.1f%%)",
      @"可用内存 %.2f GB" : @"Free RAM %.2f GB",
      @"出口队列畅通（无丢包积压）" : @"CAKE queue clear (0 drops)",
      @"队列丢包 +%lld · 最大积压 %lld 包" : @"Queue drops +%lld · Max backlog %lld pkts",
      @"分流核心正常" : @"OpenClash OK",
      @"分流正常" : @"Proxy OK",
      @"分流未就绪" : @"Proxy Not Ready",
      @"OpenClash 设备节点" : @"OpenClash Device Nodes",
      @"OpenClash 状态未就绪" : @"OpenClash not ready",
      @"已联动" : @"Synced",
      @"等待连接" : @"Idle",
      @"当前暂无代理网段设备记录" : @"No active devices in Proxy VLAN",
      @"当前策略组出口" : @"Active Policy Groups",
      @"暂无活跃代理连接" : @"No active proxy connections",
      @"更新于 %@" : @"Updated %@",
      @"空闲" : @"Idle",

      // History & Reports
      @"按分钟汇总" : @"Per Minute",
      @"按小时汇总" : @"Per Hour",
      @"24 小时" : @"24h",
      @"30 天" : @"30d",
      @"覆盖 %.0f%%" : @"Cov %.0f%%",
      @"暂无已落盘的历史记录" : @"No persisted history yet",
      @"日报 24h" : @"Daily 24h",
      @"周报 7天" : @"Weekly 7d",
      @"月报 30天" : @"Monthly 30d",
      @"%@ – %@  ·  上行峰值 %@" : @"%@ – %@  ·  Peak Up %@",
      @"上行峰值 %@   ·   安全异常 %.0f 条   ·   新设备 %.0f 台" :
          @"Peak Up %@  ·  Alerts %.0f  ·  New Devices %.0f",
      @"AI 解读本期报告" : @"AI Report Summary",
      @"AI 报告解读" : @"AI Report Summary",
      @"活跃设备排行" : @"Top Active Devices",
      @"国内线路（小米 204）" : @"Domestic Route (Mi 204)",
      @"境外线路（Google 204）" : @"Overseas Route (Google 204)",
      @"可用率 %.1f%% · 中位 %.0f ms · P95 %.0f ms · 失败 %.0f 次" :
          @"Avail %.1f%% · Med %.0f ms · P95 %.0f ms · Fail %.0f",

      // Devices & Behavior Profile (p2)
      @"1 小时" : @"1h",
      @"7 天" : @"7d",
      @"近 1 小时" : @"Past 1h",
      @"近 24 小时" : @"Past 24h",
      @"近 7 天" : @"Past 7d",
      @"采集已过期，以下为最后一次快照" : @"Snapshot stale — showing last captured state",
      @"在线 %lu 台  ·  %@" : @"%lu Online  ·  %@",
      @"%@  ·  未归属 %ld" : @"%@  ·  Unmatched %ld",
      @"%@ 更多操作" : @"%@ Actions",
      @"已限网" : @"Restricted",
      @"已限网 %ld分" : @"Blocked %ldm",
      @"风险 %@" : @"Risk: %@",
      @"风险：%@" : @"Risk: %@",
      @"风险等级：%@" : @"Risk: %@",
      @"常见目标：%@" : @"Top targets: %@",
      @"查看设备档案" : @"View Device Profile",
      @"近期离线设备" : @"Recently Offline Devices",
      @"设备 %@" : @"Device %@",
      @"出口线路质量" : @"Route Quality",
      @"立即测速" : @"Probe Now",
      @"国内 %@    ·    境外 %@" : @"CN %@    ·    Global %@",
      @"失败" : @"Failed",
      @"%@   %@   %@" : @"%@   %@   %@",
      @"网段：%@   ·   状态：%@" : @"VLAN: %@   ·   State: %@",
      @"IP 地址：%@" : @"IP Address: %@",
      @"无线接口：%@" : @"Wi-Fi Interface: %@",
      @"设备行为画像" : @"Device Behavior Profile",
      @"首次接入" : @"First Seen",
      @"今日" : @"Today",
      @"历史在线时间" : @"Total Online Time",
      @"日均下载" : @"Daily Avg Download",
      @"日均上传" : @"Daily Avg Upload",
      @"常用连接时间" : @"Usual Active Hours",
      @"常见连接目标" : @"Common Destinations",
      @"近 30 天新增外部目标" : @"New Targets (30d)",
      @"正在积累画像…" : @"Learning profile…",
      @"样本积累中" : @"Learning…",
      @"%@流量" : @"%@ Traffic",
      @"最近周期：↓ %@  ↑ %@  ·  活跃连接 %.0f 条" :
          @"Latest interval: ↓ %@  ↑ %@  ·  %.0f active conns",
      @"上传与并发基线" : @"Upload & Concurrency Baseline",
      @"15 分钟上传中位 %.2f MB（已建模 %.0f 个窗口）" :
          @"15m upload median %.2f MB (%.0f windows modeled)",
      @"基线学习中（已积累 %.0f / 7 个 15 分钟窗口）" :
          @"Learning baseline (%.0f / 7 15m windows)",
      @"%@\n常见并发连接 P95：%.0f 条" : @"%@\nTypical concurrency P95: %.0f conns",
      @"近期外部连接目标" : @"Recent External Targets",
      @"情报命中" : @"Intel Hit",
      @"未知外部" : @"Unknown",
      @"累计 %.0f 次  ·  ↑ %@  ↓ %@" : @"%.0f hits  ·  ↑ %@  ↓ %@",
      @"当前挂靠 OpenClash 节点" : @"Active OpenClash Nodes",
      @"策略分流明细" : @"Policy Routing Breakdown",
      @"AI 诊断" : @"AI Diagnose",
      @"AI 诊断这台设备" : @"AI Diagnose Device",
      @"标记活动" : @"Mark Activity",
      @"标记 1 小时正常活动" : @"Mark 1h Expected Activity",
      @"结束%@" : @"End %@",
      @"结束%@标记" : @"End %@ Tag",
      @"备份" : @"Backup",
      @"游戏更新" : @"Game Update",
      @"摄像头" : @"Camera",
      @"备注" : @"Rename",
      @"设备备注" : @"Device Alias",
      @"修改设备备注" : @"Rename Device",
      @"修改本地备注" : @"Edit Local Alias",
      @"留空可恢复默认名称" : @"Leave blank to restore default name",
      @"设备操作" : @"Device Actions",
      @"该设备" : @"this device",

      // Controlled Security Response
      @"临时限制联网" : @"Temporary Block",
      @"临时限制联网（受控响应）" : @"Temporary Internet Block",
      @"解除临时限网（剩余 %ld 分钟）" : @"Lift Block (%ldm left)",
      @"解除临时联网限制" : @"Lift Temporary Block",
      @"立即恢复「%@」的外网连接？" : @"Restore internet access for \"%@\" immediately?",
      @"立即恢复「%@」的外网访问？" : @"Restore internet access for \"%@\" immediately?",
      @"立即解除" : @"Restore Now",
      @"解除限制" : @"Lift Block",
      @"选择受控限网时长" : @"Select Block Duration",
      @"受控安全响应" : @"Controlled Response",
      @"限制外网 %@ 分钟（到期自动恢复）" : @"Block Internet for %@ min (auto-expires)",
      @"确认临时限制联网" : @"Confirm Temporary Block",
      @"将暂时拦截「%@（%@）」的外网访问 %@ 分钟（局域网保持畅通，到期内核自动释放）。" :
          @"Block external internet for \"%@ (%@)\" for %@ min. LAN stays reachable and the kernel lifts the block automatically.",
      @"将暂时拦截「%@（%@）」的外网访问 %@ 分钟（局域网保持通信，到期内核自动解除）。" :
          @"Block external internet for \"%@ (%@)\" for %@ min. LAN stays reachable and the kernel lifts the block automatically.",
      @"确认限制" : @"Block Now",

      // Events & Incident Investigation (p3)
      @"全部" : @"All",
      @"待处理" : @"Pending",
      @"已正常" : @"Normal",
      @"暂无待处理事件" : @"No pending events",
      @"暂无事件记录" : @"No events recorded",
      @"点按进入事件调查详情，左滑可快速分析或标记" :
          @"Tap for full investigation; swipe left to analyze or label",
      @"分析" : @"Analyze",
      @"正常" : @"Normal",
      @"撤销正常" : @"Unmark Normal",
      @"待核实" : @"Investigate",
      @"取消待核实" : @"Clear Flag",
      @"标为正常" : @"Mark Normal",
      @"已标为正常" : @"Marked Normal",
      @"标为待核实" : @"Flag for Review",
      @"已标待核实" : @"Flagged",
      @"事件调查" : @"Incident Investigation",
      @"事件分析" : @"Event Analysis",
      @"连接取证与行为分析" : @"Connection Forensics",
      @"目标 IP" : @"Destination IP",
      @"目标端口" : @"Port",
      @"传输协议" : @"Protocol",
      @"首次出现" : @"First Seen",
      @"连接次数" : @"Connections",
      @"累计上传" : @"Total Upload",
      @"累计下载" : @"Total Download",
      @"历史行为" : @"History",
      @"威胁情报" : @"Threat Intel",
      @"风险判断" : @"Assessment",
      @"常规观察" : @"Routine",
      @"暂无记录" : @"No hits",
      @"AI 深度取证研判" : @"AI Forensic Assessment",
      @"结合历史行为、流量统计、端口协议、本地威胁情报与同设备关联事件，明确区分「已确认的事实」与「推测」。" :
          @"Combines history, traffic stats, ports, local threat intel, and correlated events — separating confirmed facts from hypotheses.",
      @"问 AI：这个连接有没有可能是木马？" : @"Ask AI: Could this be malware?",
      @"AI 安全研判" : @"AI Security Review",
      @"这个连接有没有可能是木马？" : @"Could this connection be malware?",
      @"常规事件解读" : @"Standard Event Summary",
      @"分析事件：%@（%@）" : @"Analyze: %@ (%@)",
      @"设备：%@" : @"Device: %@",
      @"家中路由器" : @"Home Router",
      @"未识别设备" : @"Unidentified Device",

      // Event Copy
      @"新设备接入" : @"New Device Joined",
      @"可以使用家里的网络和带宽。" : @"Device can access home network and bandwidth.",
      @"深夜持续上传" : @"Late-Night Upload",
      @"设备在深夜大量外传数据，建议核对。" : @"Sustained upload during late-night hours.",
      @"上传量明显增加" : @"Upload Spike",
      @"视频通话和游戏可能会卡顿。" : @"May affect video calls and online gaming.",
      @"短时间大量建立连接" : @"Connection Burst",
      @"可能是应用更新，也可能存在异常连接。" : @"Could be app updates or unusual connection activity.",
      @"频繁连接陌生外部服务器" : @"Unfamiliar External Server",
      @"检测到高频访问历史上未出现的新服务器，点按进入调查。" :
          @"Repeated connections to a newly seen external server. Tap to investigate.",
      @"出现规律性周期连接" : @"Periodic Beaconing Detected",
      @"跨多时段反复回连未知外部服务器，建议核查后台程序。" :
          @"Regular multi-hour callbacks to an unknown external server.",
      @"已拦截风险地址" : @"Threat Address Blocked",
      @"这次访问没有成功。" : @"Connection attempt was blocked.",
      @"尝试连接风险地址" : @"Threat Connection Attempt",
      @"尚未确认是否连上。" : @"Connection was not confirmed established.",
      @"连上了风险地址" : @"Threat Intel Match",
      @"这台设备可能有安全风险。" : @"This device contacted a flagged external address.",
      @"多维异常关联" : @"Correlated Multi-Signal Alert",
      @"上传异常同时伴随新连接线索，建议优先检查该设备。" :
          @"Upload anomaly combined with suspicious connection clues.",
      @"上传接近满速" : @"Upload Saturated",
      @"其他设备上网或打游戏可能变慢。" : @"Other devices may experience lag.",
      @"境外线路连续超时" : @"Overseas Route Timeout",
      @"境外线路响应变慢" : @"Overseas Route Slow",
      @"国内线路连续超时" : @"Domestic Route Timeout",
      @"国内线路响应变慢" : @"Domestic Route Slow",
      @"代理出口或境外节点偏慢，访问外网可能卡顿。" :
          @"Proxy exit or overseas node latency elevated.",
      @"国内参考线路偏慢，打开国内网页或服务可能卡顿。" :
          @"Domestic route latency elevated.",
      @"网络记录中断" : @"Telemetry Gap",
      @"这段时间的用量统计可能不完整。" : @"Usage metrics for this window may be incomplete.",
      @"存储写保护" : @"Storage Write-Protected",
      @"新记录暂时无法写入 SD 卡。" : @"New records paused to protect storage.",
      @"路由器负载较高" : @"High Router Load",
      @"家里网络响应可能变慢。" : @"Home network response may slow down.",
      @"出口队列拥堵" : @"Queue Congestion",
      @"语音通话或联机游戏可能卡顿。" : @"Voice calls or gaming may lag.",
      @"网络变化" : @"Network Event",
      @"可点按查看详情。" : @"Tap to inspect details.",

      // Security Center (Tab 5)
      @"LIVE · 高风险防护预警" : @"LIVE · High-Risk Protection Alert",
      @"发现 %ld 项高风险关联" : @"%ld High-Risk Alerts",
      @"三层防线已拦截/标记异常 · 建议立即核查" :
          @"Multi-layer defense flagged anomalies — review recommended",
      @"LIVE · 正在保护家庭网络" : @"LIVE · Protecting Your Home Network",
      @"守护中 · %ld 条待核实" : @"Protected · %ld To Review",
      @"三层防线持续运行 · 点按下方快速体检或核查" :
          @"3-layer defense active · Run AI scan or inspect below",
      @"LIVE · 三层主动防线在线" : @"LIVE · 3-Layer Active Defense",
      @"正在保护家庭网络" : @"Home Network Protected",
      @"三层防护持续运行 · 本地脱敏分析 · 零隐私外发" :
          @"3-layer defense running · Local privacy-first analysis",
      @"告警 %ld" : @"Alerts %ld",
      @"新设备 %ld" : @"New %ld",
      @"关联 %lu" : @"Chains %lu",
      @"AI 安全体检" : @"AI Security Scan",
      @"处理事件" : @"Review Events",
      @"近 7 天风险趋势" : @"7-Day Risk Trend",
      @"告警" : @"Alerts",
      @"新设备" : @"New Devices",
      @"跨事件关联分析" : @"Cross-Event Correlation",
      @"AI 研判该关联链" : @"AI Analyze Chain",
      @"关联事件研判" : @"Correlation Analysis",
      @"研判关联链：%@" : @"Analyze chain: %@",
      @"无异常链" : @"Clean",
      @"同一设备 2 小时内若连续触发多项异常，将自动合并为时间线并提级告警。" :
          @"Multiple anomalies from the same device within 2h auto-merge into a timeline.",
      @"三层防护矩阵" : @"3-Layer Defense Matrix",
      @"运行中" : @"Active",
      @"第一层 · 本地多源威胁情报库" : @"Layer 1 · Local Multi-Feed Threat Intel",
      @"本地多源情报库已加载 %.0f 源 / %.0f 条恶意 IP · 绝不外发记录" :
          @"%.0f feeds / %.0f threat IPs loaded locally · Zero privacy leak",
      @"本地离线信誉引擎就绪 · 点下方按钮一键拉取开源情报库" :
          @"Local engine ready · Tap below to sync public feeds",
      @"第二层 · 设备行为画像监测" : @"Layer 2 · Device Behavior Profiling",
      @"新设备 · 深夜上传 · 陌生外连 · 周期心跳 · 高并发" :
          @"New devices · Night upload · Unknown IPs · Beacons · Bursts",
      @"第三层 · 跨事件关联与受控响应" : @"Layer 3 · Correlation & Controlled Response",
      @"2 小时异常合并 · AI 取证研判 · 受控限时限网" :
          @"2h timeline merge · AI forensics · Timed internet block",
      @"更新情报库" : @"Sync Intel",
      @"规则状态" : @"Rules",
      @"暂无规则信息" : @"No rule metadata available",
      @"当前重点关注" : @"Needs Attention",
      @"点按进入事件调查" : @"Tap to investigate",

      // Assistant / Chat (Tab 4)
      @"NetMind 助手" : @"NetMind Assistant",
      @"直接提问路由器内存、温度、实时网速、延迟原因、在线设备或安全风险。" :
          @"Ask about router RAM, temperature, live speed, gaming lag, devices, or security risks.",
      @"问点什么，例如“目前内存占用”" : @"Ask anything, e.g. \"Current memory usage\"",
      @"输入问题" : @"Ask a question",
      @"发送问题" : @"Send",
      @"快捷提问" : @"Quick Prompts",
      @"快捷问题" : @"Quick Prompts",
      @"正在分析" : @"Analyzing",
      @"正在结合实时数据分析…" : @"Analyzing live telemetry…",
      @"分析失败，请稍后重试。" : @"Analysis failed — please try again.",
      @"分析超时，请稍后再试。" : @"Analysis timed out — please try again.",
      @"暂无可用分析结果。" : @"No analysis available.",
      @"建议操作" : @"Recommended Action",
      @"其他参考" : @"Other Possibilities",
      @"查看 %lu 条数据依据" : @"View %lu Evidence Items",
      @"\n边界：%@" : @"\nLimits: %@",
      @"查看该时段设备流量" : @"Device traffic in this window",
      @"查看该时段全屋用量" : @"WAN usage in this window",
      @"查看该时段关联事件" : @"Events in this window",
      @"查看该时段出口线路" : @"Route quality in this window",
      @"延伸查询" : @"Follow-up",

      // Quick prompt display labels
      @"今天整体正常吗？" : @"Is my network healthy today?",
      @"目前内存占用多少？" : @"Current memory usage?",
      @"为什么打游戏延迟高或卡顿？" : @"Why is gaming laggy right now?",
      @"为什么打游戏延迟高 / 卡顿？" : @"Why is gaming laggy?",
      @"为什么现在延迟高或网速慢？" : @"Why is latency high or speed slow?",
      @"有没有可疑流量？" : @"Any suspicious traffic?",
      @"谁在上传？" : @"Who is uploading?",
      @"现在有几台设备在线？" : @"How many devices are online?",
      @"路由器温度和 CPU 负载" : @"Router CPU & temperature",
      @"路由器温度多少？" : @"Router temperature?",
      @"磁盘还有多少空间？" : @"How much storage is free?",
      @"今天用了多少流量？" : @"Data usage today?",
      @"近七天周报" : @"7-day weekly report",
      @"有没有新设备？" : @"Any new devices?",
      @"各网段流量对比" : @"Compare VLAN traffic",
      @"各网段流量对比如何？" : @"How do VLANs compare?",

      // Settings (Page 8)
      @"运行正常" : @"Healthy",
      @"写保护" : @"Read-Only",
      @"服务已运行 %@  ·  占用 %.1f MB" : @"Uptime %@  ·  RAM %.1f MB",
      @"存储剩余 %.2f GB  ·  已提交 %.0f 批" : @"Free %.2f GB  ·  %.0f flushes",
      @"模型用量" : @"AI Usage",
      @"无限额" : @"Unlimited",
      @"模型：%@\n今日已用 %.0f 次   ·   本月 ¥%.4f" :
          @"Model: %@\nToday: %.0f calls   ·   Month: ¥%.4f",
      @"Bark 通知" : @"Bark Push Alerts",
      @"已绑定" : @"Connected",
      @"未绑定" : @"Not Connected",
      @"已开启异常事件推送" : @"Real-time anomaly alerts enabled",
      @"绑定 Bark 后可在异常事件发生时收到 iPhone 推送" :
          @"Connect Bark to receive instant iPhone alerts on suspicious activity.",
      @"试发通知" : @"Send Test",
      @"解绑" : @"Disconnect",
      @"解除 Bark 绑定" : @"Disconnect Bark",
      @"解绑后将停止向 iPhone 推送异常提醒。" :
          @"You will stop receiving iPhone anomaly notifications.",
      @"绑定 Bark" : @"Connect Bark",
      @"推送设置" : @"Push Setup",
      @"输入 Bark 密钥或推送地址" : @"Enter Bark device key or push URL",
      @"网关连接" : @"Gateway Connection",
      @"重新配对" : @"Re-pair",
      @"清除配对码" : @"Clear Pairing",
      @"清除此机配对码" : @"Clear Pairing Code",
      @"清除后需要重新粘贴配对码才能连接 R4S。" :
          @"You will need to paste the pairing code again to connect to R4S.",
      @"语言 / Language" : @"Language",
      @"跟随系统" : @"System",
      @"连接了新地址" : @"Connected to New Addresses",
      @"应用加载内容时也会出现，暂不能判断有害。" : @"Can happen during normal app loading; not confirmed harmful.",
      @"反复访问同一地址" : @"Repeated Access to Same Address",
      @"可能是后台同步，尚无证据表明设备被控制。" : @"May be background sync; no evidence of device compromise.",
      @"复制地址" : @"Copy Addresses",
      @"已复制地址列表" : @"Address list copied",
    };
  });
  return dict;
}

NSString *NML(NSString *zh) {
  if (!zh.length || !NMIsEnglish())
    return zh ?: @"";
  return enTable()[zh] ?: zh;
}

static NSDictionary<NSString *, NSString *> *backendExactMap(void) {
  static NSDictionary<NSString *, NSString *> *m;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    m = @{
      // Device states
      @"无线关联" : @"Wi-Fi",
      @"近期可达" : @"Reachable",
      @"代理活跃" : @"Proxy Active",
      @"仅有租约" : @"DHCP Lease",
      @"地址冲突" : @"IP Conflict",
      // Risk levels & judgments
      @"低" : @"Low",
      @"中" : @"Medium",
      @"中高" : @"Elevated",
      @"高" : @"High",
      @"常规观察" : @"Routine",
      @"需要调查" : @"Investigate",
      @"优先调查" : @"High Priority",
      @"已核实正常" : @"Verified Normal",
      // Target history & threat intel
      @"暂无记录" : @"No hits",
      @"暂无连接明细" : @"No target details",
      @"未出现" : @"First seen",
      @"未出现（近 24 小时首次连接）" : @"New (first seen <24h)",
      @"近期新出现目标" : @"Recently observed",
      @"未知外部服务器" : @"Unknown External",
      @"未知外部" : @"Unknown",
      @"样本积累中" : @"Learning baseline",
      @"全天常驻（00:00–24:00）" : @"Always on (00:00–24:00)",
      @"全天间歇在线" : @"Intermittent",
      // Services / Vendors
      @"腾讯" : @"Tencent",
      @"腾讯云" : @"Tencent Cloud",
      @"苹果" : @"Apple",
      @"字节跳动" : @"ByteDance",
      @"一加/OPPO" : @"OnePlus/OPPO",
      @"小米" : @"Xiaomi",
      @"华为" : @"Huawei",
      @"微软 / Xbox" : @"Microsoft / Xbox",
      @"微软" : @"Microsoft",
      @"阿里" : @"Alibaba",
      @"阿里云" : @"Alibaba Cloud",
      @"高德" : @"Amap",
      @"哔哩哔哩" : @"Bilibili",
      @"百度" : @"Baidu",
      @"百度云" : @"Baidu Cloud",
      @"京东" : @"JD",
      @"网易" : @"NetEase",
      @"小红书" : @"Xiaohongshu",
      @"美团" : @"Meituan",
      @"拼多多" : @"PDD",
      @"中国电信" : @"China Telecom",
      @"中国移动" : @"China Mobile",
      @"中国联通" : @"China Unicom",
      @"NTP 校时" : @"NTP Time",
      // Routines & Paths & Push messages
      @"备份" : @"Backup",
      @"游戏更新" : @"Game Update",
      @"摄像头" : @"Camera",
      @"国内 HTTPS" : @"Domestic HTTPS",
      @"境外 HTTPS" : @"Overseas HTTPS",
      @"推送服务已接收" : @"Push delivered",
      @"已保存，可试发" : @"Saved — ready to test",
      @"发送中" : @"Sending…",
      @"发送失败，请核对地址与网络" : @"Send failed — check URL & network",
      @"R4S 网关" : @"R4S Gateway",
      // Rule status
      @"已启用" : @"Active",
      @"观察模式" : @"Observing",
      @"按标定值评估" : @"Calibrated",
      @"按需 / 可定时" : @"Scheduled / On-demand",
      @"等待更新情报库" : @"Pending Intel Sync",
      @"证据不足" : @"Standby",
      @"正常" : @"Normal",
      @"排查中" : @"Flagged",
      @"待核实" : @"Flagged",
    };
  });
  return m;
}

NSString *NMBackend(NSString *raw) {
  if (!raw.length || !NMIsEnglish())
    return raw ?: @"";
  NSString *hit = backendExactMap()[raw];
  if (hit)
    return hit;
  // Pattern translations for dynamic backend strings
  if ([raw hasPrefix:@"今天 "])
    return [@"Today " stringByAppendingString:[raw substringFromIndex:3]];
  if ([raw hasPrefix:@"昨天 "])
    return [@"Yesterday " stringByAppendingString:[raw substringFromIndex:3]];
  if ([raw hasPrefix:@"设备 "])
    return [@"Device " stringByAppendingString:[raw substringFromIndex:3]];
  if ([raw hasPrefix:@"终端 "])
    return [@"Device " stringByAppendingString:[raw substringFromIndex:3]];
  if ([raw hasPrefix:@"命中 "] && [raw containsString:@"个情报源"]) {
    NSString *s = [raw stringByReplacingOccurrencesOfString:@"命中 " withString:@"Matched "];
    s = [s stringByReplacingOccurrencesOfString:@" 个情报源（" withString:@" feeds ("];
    s = [s stringByReplacingOccurrencesOfString:@"）" withString:@")"];
    s = [s stringByReplacingOccurrencesOfString:@"、" withString:@", "];
    return s;
  }
  if ([raw hasPrefix:@"常规目标（已持续 "] && [raw hasSuffix:@" 天）"]) {
    NSString *days = [raw substringWithRange:NSMakeRange(9, raw.length - 12)];
    return [NSString stringWithFormat:@"Regular target (%@d)", days];
  }
  if ([raw hasPrefix:@"本地情报库在线（"]) {
    NSString *s = [raw stringByReplacingOccurrencesOfString:@"本地情报库在线（" withString:@"Local Intel ("];
    s = [s stringByReplacingOccurrencesOfString:@" 源 / " withString:@" feeds / "];
    s = [s stringByReplacingOccurrencesOfString:@" 条）" withString:@")"];
    return s;
  }
  return raw;
}
