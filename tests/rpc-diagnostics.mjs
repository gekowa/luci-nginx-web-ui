import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runInNewContext } from 'node:vm';

const source = readFileSync(new URL('../openwrt/luci-app-nginx-webui/htdocs/luci-static/resources/nginx-webui/rpc.js', import.meta.url), 'utf8');
const id = 'fixture-cert', version = 'production-0000000000000001-import-' + 'a'.repeat(64);
const code = 'managed-conflict';
const diagnostic = { siteIndex: 0, pathIndex: -1, rowPath: [0, 1], code };
function rpc(result, translate = s => s) {
	const env = { _: translate, baseclass: { extend: o => o }, rpc: { declare: () => async () => result } };
	return runInNewContext(`String.prototype.format = function(...args) { return this.replace(/%s/g, () => args.shift()); }; (function() { ${source}\n })()`, env);
}

test('a staged import keeps only its validated public material identity in the message', async () => {
	for (const d of [diagnostic, undefined]) {
		const client = rpc({ ok: false, code: d ? code : 'candidate-rejected', diagnostic: d, id, version, message: 'fixture-detail', sites: ['fixture-detail'] });
		await assert.rejects(client.call('importCert'), e => e.message.endsWith(` — ${id} / ${version}`) && !e.message.includes('fixture-detail') && !e.diagnostic);
	}
});

test('invalid identity pairs do not escape an import failure', async () => {
	for (const pair of [{ id: '../fixture-detail', version }, { id, version: 'fixture-detail' }, { id, version: version.replace('0001', '0000') }]) {
		const client = rpc({ ok: false, code, diagnostic, ...pair, message: 'fixture-detail' });
		await assert.rejects(client.call('importCert'), e => !e.message.includes('fixture-detail') && !e.message.includes(id) && !e.diagnostic);
	}
});

test('a form rejection keeps four original coordinates and no unrelated identity', async () => {
	const client = rpc({ ok: false, code, diagnostic: { ...diagnostic, extra: 'fixture-detail' }, id, version, message: 'fixture-detail' });
	await assert.rejects(client.call('apply'), e => e.code === code && JSON.stringify(e.diagnostic) === JSON.stringify(diagnostic) && e.message.endsWith('Site 1, defaults, row 1.2') && !e.message.includes(id) && !e.message.includes('fixture-detail'));
});

test('unlocated status translates known errors without borrowing a row or free text', () => {
	const client = rpc(null, s => s === 'Nginx rejected the candidate configuration.' ? 'Nginx 拒绝了候选配置。' : s);
	for (const lastDiagnostic of [undefined, { ...diagnostic, message: 'fixture-detail' }]) {
		assert.equal(client.lastError({ lastError: 'candidate-rejected', lastDiagnostic, message: 'fixture-detail' }), 'Nginx 拒绝了候选配置。');
	}
	assert.equal(client.lastError({ lastError: 'fixture-detail', lastDiagnostic: diagnostic }), 'Nginx 拒绝了候选配置。');
	assert.equal(client.lastError({ lastError: 'no confirmed generation' }), 'no confirmed generation');
});
