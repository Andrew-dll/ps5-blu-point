'use strict';
'require view';
'require form';
'require uci';
'require ui';
'require fs';
'require poll';

return view.extend({
	load: function() {
		return uci.load('ps5blu');
	},

	handleAction: function(cmd) {
		return fs.exec('/etc/init.d/ps5blu', [cmd]).then(function(res) {
			ui.addNotification(null, E('p', '已执行：/etc/init.d/ps5blu ' + cmd + '（退出码 ' + res.code + '）'), 'info');
			return uci.load('ps5blu');
		});
	},

	render: function() {
		var m, s, o;

		m = new form.Map('ps5blu', 'PS5 Blu-Point 越狱',
			'PS5 开机联网自动越狱（DHCPv6 预认证 RCE → Relapse → kexp + elfldr）。适用固件 13.60（8.00–13.60 均有偏移表）。' +
			'启用后路由器会在 LAN 口附加地址 10.77.0.1/24 并持续监听 PS5 的 DHCPv6 Solicit；PS5 端需手动设置 IP 10.77.0.2 / 网关 10.77.0.1 / DNS 10.77.0.1。');

		s = m.section(form.NamedSection, 'main', 'ps5blu', '基本设置');

		o = s.option(form.Flag, 'enabled', '开机自动运行', '勾选并保存后路由器每次开机都会自动启动越狱守护进程。');
		o.rmempty = false;

		o = s.option(form.Value, 'iface', '监听接口', '默认 br-lan（LAN 网桥）。');
		o.default = 'br-lan';

		o = s.option(form.ListValue, 'firmware', 'PS5 固件版本', '13.60 选 13.60；不确定可选 13.60 并打开下方“失败回退”。');
		o.value('13.60', '13.60（推荐 / 默认）');
		['13.42','13.40','13.20','13.00','12.70','12.60','12.40','12.20','12.02','12.00','11.60','11.40','11.20','11.00','10.60','10.40','10.20','10.01','10.00','9.60','9.40','9.20','9.00','8.60','8.40','8.20','8.00'].forEach(function(v){ o.value(v, v); });
		o.default = '13.60';

		o = s.option(form.Flag, 'auto_fallback', '失败时自动回退相邻版本', '自动依次尝试其他固件（没有指纹探测，按版本顺序试配）。');
		o.default = '1'; o.rmempty = false;

		o = s.option(form.Value, 'target_ip', 'PS5 目标 IP', 'PS5 手动设置的 IPv4 地址。');
		o.default = '10.77.0.2';

		o = s.option(form.Value, 'host_ip', '路由器本机附加地址', '会临时加到监听接口上的 /24 地址（网关 / DNS）。');
		o.default = '10.77.0.1';

		o = s.option(form.ListValue, 'payload', '越狱载荷');
		o.value('relapse', 'relapse（完整越狱：提权 + kexp + elfldr）');
		o.default = 'relapse';

		o = s.option(form.Value, 'interval', '重试间隔（秒）');
		o.default = '30';

		o = s.option(form.DummyValue, '_actions', '服务控制');
		o.render = function() {
			return E('div', {}, [
				E('button', { 'class': 'btn cbi-button-apply', 'style': 'margin-right:8px', 'click': function() { return fs.exec('/etc/init.d/ps5blu', ['restart']).then(function(r){ ui.addNotification(null, E('p', '已重启 PS5 Blu-Point 服务'), 'info'); }); } }, '重启服务'),
				E('button', { 'class': 'btn cbi-button-action', 'style': 'margin-right:8px', 'click': function() { return fs.exec('/etc/init.d/ps5blu', ['stop']).then(function(r){ ui.addNotification(null, E('p', '已停止服务'), 'info'); }); } }, '停止服务'),
				E('button', { 'class': 'btn', 'style': 'margin-right:8px', 'click': function() { return fs.exec('/etc/init.d/ps5blu', ['start']).then(function(r){ ui.addNotification(null, E('p', '已启动服务'), 'info'); }); } }, '启动服务'),
				E('button', { 'class': 'btn', 'click': function() { window.open('/cgi-bin/luci/admin/status/logs', '_blank'); } }, '打开系统日志（搜 ps5blu）')
			]);
		};

		o = s.option(form.DummyValue, '_hint', '使用说明');
		o.render = function() {
			return E('div', { 'style': 'line-height:1.8' }, [
				E('p', '① PS5：设置 → 网络 → 设定互联网连接 → 有线 → 手动设置：IP 10.77.0.2，掩码 255.255.255.0，网关 10.77.0.1，DNS 10.77.0.1。'),
				E('p', '② 路由器本页勾选“开机自动运行”并“保存并应用”（或点“重启服务”）。'),
				E('p', '③ PS5 重启，或在 PS5 上点“测试互联网连接”，约 16 秒后自动完成越狱（relapse → kexp → elfldr）。'),
				E('p', '④ 运行日志：ssh 到路由器执行 logger 查看或 cat /tmp/ps5blu.log。'),
				E('p', '注意：越狱后 PS5 网络栈处于非标准状态，PSN 登录/测速可能异常，重启主机即恢复；14.42 及以上已修补，不支持。')
			]);
		};

		return m.render();
	}
});
