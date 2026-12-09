'use strict';
'require view';
'require rpc';
'require uci';

var callServiceList = rpc.declare({
	object: 'service',
	method: 'list',
	params: [ 'name' ],
	expect: { '': {} }
});

/**
 * Check whether the corplink procd service is currently running.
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
 * Build the panel base URL using the current router hostname and configured panel port.
 */
function buildPanelBaseURL(panelListen) {
	var port = parsePort(panelListen, '13140');
	var host = window.location.hostname;
	if (host.indexOf(':') !== -1 && host.charAt(0) !== '[') {
		host = '[' + host + ']';
	}
	return 'http://' + host + ':' + port + '/';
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
		var baseURL = buildPanelBaseURL(panelListen);
		var embedURL = baseURL + '?embed=1';

		if (!isRunning) {
			return E('div', { 'class': 'cbi-map' }, [
				E('h2', {}, 'CorpLink 控制面板'),
				E('div', { 'class': 'cbi-section', 'style': 'padding:20px;' }, [
					E('p', { 'style': 'margin-bottom:12px;' }, 'CorpLink 服务当前未运行，请先在「基本设置」中启用服务。'),
					E('a', {
						'class': 'btn cbi-button cbi-button-apply',
						'href': L.url('admin/services/corplink/settings')
					}, '前往基本设置')
				])
			]);
		}

		var iframeEl = E('iframe', {
			'id': 'corplink_panel_frame',
			'src': embedURL,
			'style': 'width:100%;height:calc(100vh - 195px);min-height:640px;border:1px solid rgba(128,128,128,0.25);border-radius:8px;background:transparent;'
		});

		var toolbar = E('div', {
			'style': 'display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:10px;'
		}, [
			E('span', { 'style': 'font-size:13px;opacity:0.8;' }, '面板地址：' + baseURL),
			E('div', { 'style': 'display:flex;gap:8px;' }, [
				E('button', {
					'class': 'btn cbi-button',
					'click': function() {
						iframeEl.src = embedURL;
					}
				}, '刷新面板'),
				E('a', {
					'class': 'btn cbi-button cbi-button-apply',
					'href': baseURL,
					'target': '_blank',
					'rel': 'noopener noreferrer'
				}, '新窗口打开')
			])
		]);

		return E('div', { 'class': 'cbi-map' }, [
			toolbar,
			iframeEl
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
