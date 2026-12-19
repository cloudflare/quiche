// Run with node --test tests/reload.test.cjs and Playwright installed.
const assert = require('node:assert/strict');
const path = require('node:path');
const test = require('node:test');
const { chromium, webkit } = require('playwright');

// Record exactly which parser received the bytes, drew a chart or was freed.
const renderer = `
    export default function init() {}
    window.draws = [];
    window.freed = [];
    export function new_qlog_dancer(name) {
        let data = '';
        return {
            process_chunk(bytes) { data += new TextDecoder().decode(bytes); },
            populate_datastore() {}, populate_seriesstore() {},
            draw_connection_overview() { window.draws.push([name, data]); },
            draw_cc_plot() {}, draw_rtt_plot() {},
            get_chart_info() { return [{}, {}]; },
            populate_event_table(id) {
                const table = document.createElement('table');
                table.className = 'log-dancer-table';
                table.innerHTML = '<thead><tr><th>Trace</th></tr></thead><tbody></tbody>';
                table.tBodies[0].insertRow().insertCell().textContent = name;
                document.getElementById(id).replaceChildren(table);
            },
            free() { window.freed.push(name); },
        };
    }
`;

for (const engine of [chromium, webkit]) {
    test(engine.name() + ' overlapping trace selections', async t => {
        const browser = await engine.launch();
        t.after(() => browser.close());
        const page = await browser.newPage();
        const errors = [];
        page.on('pageerror', error => errors.push(error.message));
        await page.route('**/*', route => {
            const url = new URL(route.request().url());
            if (url.host !== 'example.test') return route.abort();
            if (url.pathname === '/pkg/qlog_dancer.js') {
                return route.fulfill({ contentType: 'text/javascript', body: renderer });
            }
            const file = url.pathname.slice(1);
            if (!['index.html', 'qlog-dancer.css', 'qlog-dancer-ui.js'].includes(file)) {
                return route.abort();
            }
            return route.fulfill({ path: path.join(__dirname, '..', file) });
        });
        await page.goto('https://example.test/index.html');
        await page.evaluate(() => {
            window.pendingReads = [];
            const stream = File.prototype.stream;
            File.prototype.stream = function () {
                // Hold the read open until the next selection cancels it.
                if (this.name === 'slow.sqlog') {
                    const slow = new ReadableStream({
                        start(controller) { controller.enqueue(new Uint8Array([65])); },
                        cancel() { throw new Error('cancel failed'); },
                    });
                    window.pendingReads.push(slow);
                    return slow;
                }
                if (this.name === 'retry.sqlog') {
                    File.prototype.stream = stream;
                    throw new Error('open failed');
                }
                return stream.call(this);
            };
        });
        const input = page.locator('#input');
        const select = name => input.setInputFiles({
            name, mimeType: 'text/plain', buffer: Buffer.from(name),
        });

        await select('slow.sqlog');
        await page.locator('#loading').waitFor();
        await select('fast.sqlog');
        await page.locator('#load-complete').waitFor();
        assert.deepEqual(await page.evaluate(() => window.freed), ['slow.sqlog']);

        // A failed enhancement can leave the original table detached.
        await page.evaluate(() => {
            window.DataTable = class {
                constructor() {
                    document.querySelector('#events-container table').remove();
                    throw new Error('init failed');
                }
                static Api = class {
                    destroy() { throw new Error('destroy failed'); }
                };
            };
        });
        await page.click('#event-list-btn');
        await page.click('#render-events-btn');
        await page.locator('#events-loading').waitFor({ state: 'hidden' });
        const events = page.locator('#events-container');
        assert.deepEqual(await events.locator('td').allTextContents(), ['fast.sqlog']);

        await select('slow.sqlog');
        await page.locator('#loading').waitFor();
        await select('retry.sqlog');
        assert.equal(await page.locator('#load-error').isVisible(), true);
        assert.match(await page.locator('#load-error').innerText(), /open failed/);
        assert.equal(await input.inputValue(), '');
        assert.equal(await page.locator('#loading').isVisible(), false);
        assert.equal(await page.locator('#loaded-trace').innerText(), 'Loaded fast.sqlog.');
        assert.deepEqual(await page.evaluate(() => window.freed), ['slow.sqlog', 'slow.sqlog']);

        assert.deepEqual(await events.locator('td').allTextContents(), ['fast.sqlog']);
        await select('retry.sqlog');
        await page.getByText('Loaded retry.sqlog.', { exact: true }).waitFor();
        assert.equal(await page.locator('#load-error').isVisible(), false);
        assert.equal(await events.innerText(), '');
        assert.deepEqual(await page.evaluate(() => window.draws), [
            ['fast.sqlog', 'fast.sqlog'],
            ['retry.sqlog', 'retry.sqlog'],
        ]);
        assert.deepEqual(await page.evaluate(() => window.freed),
            ['slow.sqlog', 'slow.sqlog', 'fast.sqlog']);
        assert.deepEqual(await page.evaluate(() => window.pendingReads.map(s => s.locked)),
            [false, false]);
        assert.deepEqual(errors, []);
    });
}
