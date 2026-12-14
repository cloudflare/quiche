// Run with node --test tests/zoom.test.cjs and Playwright installed.
const assert = require('node:assert/strict');
const path = require('node:path');
const test = require('node:test');
const { chromium, webkit } = require('playwright');

// Keep the browser event handlers and layout real. Only replace the Wasm
// module so the test can observe the bounds passed back to each renderer.
const renderer = `
    export default function init() {}
    export function new_qlog_dancer() {
        window.draws = [];
        function draw(...args) { window.draws.push(args); }
        return {
            process_chunk() {}, populate_datastore() {}, total_packets_sent() {},
            populate_seriesstore() {}, draw_connection_overview() {},
            draw_cc_plot() {}, draw_rtt_plot() {},
            draw_flow_control: draw, draw_packet_received: draw,
            get_chart_info() {
                return [
                    { left: 100, top: 40, width: 1000, height: 320 },
                    { x_min: 10, x_max: 110, y_min: 0, y_max: 1000 },
                ];
            },
        };
    }
`;

for (const engine of [chromium, webkit]) {
    test(engine.name() + ' zoom on scaled canvases', async t => {
        const browser = await engine.launch();
        t.after(() => browser.close());
        const page = await browser.newPage({ viewport: { width: 640, height: 320 } });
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
        await page.setInputFiles('#input', {
            name: 'sample.sqlog', mimeType: 'text/plain', buffer: Buffer.from('{}'),
        });
        await page.waitForSelector('#load-complete');
        await page.addStyleTag({ content: `
            body { padding-bottom: 100vh }
            .canvassy { width: 600px; height: 200px }
        ` });
        const lastDraw = () => page.evaluate(() => window.draws.at(-1));

        for (const [button, id, from, to] of [
            ['flow-control', 'flow_control_canvas', 425, 175],
            ['pkt-rx', 'pkt-rx-canvas', 175, 425],
        ]) {
            await page.click('#' + button + '-btn');
            assert.deepEqual(await lastDraw(), [id, false, null, null]);
            const canvas = page.locator('#' + id);
            // Place the plot near the viewport top on a scrolled page.
            await canvas.evaluate(el => window.scrollBy(0, el.getBoundingClientRect().top + 15));
            const { x, y } = await canvas.boundingBox();
            assert.ok(Math.abs(y + 15) < 1);
            await page.mouse.move(x + 548, y + 25);
            const tip = await page.locator('#tooltip').boundingBox();
            assert.ok(tip && tip.x >= 0 && tip.x + tip.width <= 640);
            assert.ok(tip.y >= 0 && tip.y + tip.height <= 320);

            await page.mouse.move(x + from, y + 100);
            await page.mouse.down();
            await page.mouse.move(x + to, y + 100, { steps: 4 });
            await page.mouse.up();
            assert.deepEqual(await lastDraw(), [id, false, 35, 85]);
            assert.equal(await page.locator('.rectangle').count(), 0);
            await page.click('#' + button + '-toggle-legend-btn');
            assert.deepEqual(await lastDraw(), [id, true, 35, 85]);
        }

        await page.click('#pkt-rx-reset-btn');
        assert.deepEqual(await lastDraw(), ['pkt-rx-canvas', true, null, null]);
        await page.click('#flow-control-toggle-legend-btn');
        assert.deepEqual(await lastDraw(), ['flow_control_canvas', false, 35, 85]);
        await page.click('#flow-control-reset-btn');
        assert.deepEqual(await lastDraw(), ['flow_control_canvas', false, null, null]);
        assert.deepEqual(errors, []);
    });
}
