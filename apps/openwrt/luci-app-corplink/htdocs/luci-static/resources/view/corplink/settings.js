'use strict';
'require view';
'require form';
'require poll';
'require rpc';
'require uci';

var callServiceList = rpc.declare({
	object: 'service',
	method: 'list',
	params: [ 'name' ],
	expect: { '': {} }
});

/**
 * Check whether the corplink procd service has at least one running instance.
 */
function getServiceRunning() {
	return L.resolveDefault(callServiceList('corplink'), {}).then(function(res) {
		try {
			var instances = res.corplink && res.corplink.instances;
			if (!instances) {
				return false;
			}
			var keys = Object.keys(instances);
			for (var i = 0; i < keys.length; i++) {
				if (instances[keys[i]].running) {
					return true;
				}
			}
		} catch (e) {
			return false;
		}
		return false;
	});
}

/**
 * Extract the port number from a listen address such as "0.0.0.0:13140" or "[::]:13140".
 */
function parsePort(addr, fallback) {
	if (!addr) {
		return fallback;
	}
	var idx = addr.lastIndexOf(':');
	if (idx === -1) {
		return fallback;
	}
	var port = addr.slice(idx + 1).trim();
	if (!/^\d+$/.test(port)) {
		return fallback;
	}
	return port;
}

/**
 * Build the direct HTTP URL for the corplink web panel on the current router host.
 */
function buildPanelURL(panelListen) {
	var port = parsePort(panelListen, '13140');
	var host = window.location.hostname;
	if (host.indexOf(':') !== -1 && host.charAt(0) !== '[') {
		host = '[' + host + ']';
	}
	return 'http://' + host + ':' + port + '/';
}

function renderStatus(isRunning, panelURL) {
	var badge = isRunning
		? E('span', { 'style': 'color:#2b9a66;font-weight:600;' }, '运行中')
		: E('span', { 'style': 'color:#ce2c31;font-weight:600;' }, '未运行');

	var nodes = [
		E('span', { 'style': 'margin-right:12px;' }, [ '服务状态：', badge ])
	];

	if (isRunning) {
		nodes.push(E('a', {
			'class': 'btn cbi-button cbi-button-apply',
			'href': panelURL,
			'target': '_blank',
			'rel': 'noopener noreferrer'
		}, '在新窗口打开控制面板'));
	}

	return E('div', { 'style': 'display:flex;align-items:center;gap:12px;flex-wrap:wrap;' }, nodes);
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('corplink'),
			getServiceRunning()
		]);
	},

	render: function(data) {
		var isRunning = data[1];
		var panelListen = uci.get('corplink', 'main', 'panel_listen') || '0.0.0.0:13140';
		var panelURL = buildPanelURL(panelListen);

		var m = new form.Map('corplink', 'CorpLink',
			'飞连（CorpLink）用户态 WireGuard 代理与控制面板。登录、选节点与测速请在「控制面板」标签页操作。');

		var statusSection = m.section(form.TypedSection);
		statusSection.anonymous = true;
		statusSection.render = function() {
			var statusBox = E('div', {
				'id': 'corplink_status_box',
				'class': 'cbi-section',
				'style': 'padding:12px 16px;'
			}, renderStatus(isRunning, panelURL));

			poll.add(function() {
				return getServiceRunning().then(function(running) {
					var el = document.getElementById('corplink_status_box');
					if (el) {
						var currentPanel = uci.get('corplink', 'main', 'panel_listen') || '0.0.0.0:13140';
						L.dom.content(el, renderStatus(running, buildPanelURL(currentPanel)));
					}
				});
			}, 5);

			return statusBox;
		};

		var s = m.section(form.NamedSection, 'main', 'corplink', '基本设置');
		s.anonymous = false;
		s.addremove = false;

		var o = s.option(form.Flag, 'enabled', '启用服务');
		o.rmempty = false;

		o = s.option(form.Value, 'proxy_listen', '混合代理监听地址',
			'同时提供 SOCKS5 与 HTTP 代理；局域网设备访问请监听 0.0.0.0:3710。');
		o.default = '0.0.0.0:3710';
		o.placeholder = '0.0.0.0:3710';
		o.rmempty = false;

		o = s.option(form.Value, 'panel_listen', '控制面板监听地址',
			'内嵌控制面板与 Clash 订阅监听地址，默认 0.0.0.0:13140。面板无鉴权，请勿暴露到公网。');
		o.default = '0.0.0.0:13140';
		o.placeholder = '0.0.0.0:13140';
		o.rmempty = false;

		o = s.option(form.Value, 'dns_listen', '本地 DNS 监听地址',
			'填 off 关闭本地 DNS（默认）；如需启用可填 127.0.0.1:10053 或 0.0.0.0:10053。');
		o.default = 'off';
		o.placeholder = 'off';
		o.rmempty = false;

		o = s.option(form.Value, 'data_dir', '数据目录',
			'存放 config.json、session.json 与 dpop 设备私钥，请务必放在持久化目录（勿放 /tmp）。');
		o.default = '/etc/corplink';
		o.placeholder = '/etc/corplink';
		o.rmempty = false;

		o = s.option(form.Value, 'mtu', '隧道 MTU',
			'0 表示使用服务端下发值；若 PPPoE 链路大包异常可改为 1420 或 1280。');
		o.datatype = 'uinteger';
		o.default = '0';
		o.placeholder = '0';
		o.rmempty = true;

		return m.render();
	}
});
