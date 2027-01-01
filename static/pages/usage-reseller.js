// resource usage for resellers, only load and percents
(function () {
    const POINTS = 60;
    const clock = Date.parse(window.serverTime) - Date.now();
    const past = (window.recentUsage || []).filter(s => Date.now() + clock - Date.parse(s.ts.replace(' ', 'T')) < 6 * 36e5).slice(-POINTS);

    function chart(id, lines, unit, y) {
        const dark = () => document.documentElement.classList.contains('dark');
        const th = { ...opChart.theme(), tick: dark() ? '#b3b3b3' : '#525252' }, ink = () => opChart.ink(), gray = () => opChart.rgb(dark() ? '163,163,163' : '115,115,115');
        const tooltip = opChart.tooltip();
        tooltip.callbacks = { label: c => c.dataset.label + ': ' + +c.parsed.y.toFixed(2) + unit };
        return new Chart(document.getElementById(id), {
            type: 'line',
            data: {
                labels: past.map(s => s.ts.slice(11, 16)),
                datasets: lines.map(([label, pick, dash], i) => ({
                    label, data: past.map(pick), borderColor: i ? gray : ink, pointHoverBackgroundColor: i ? gray : ink, borderDash: dash || [],
                    borderWidth: i ? 2 : 2.5, pointRadius: 0, pointHoverRadius: 4, cubicInterpolationMode: 'monotone',
                    fill: lines.length === 1 ? 'start' : false, backgroundColor: lines.length === 1 ? opChart.fade : (i ? gray : ink)
                }))
            },
            plugins: [opChart.cursor],
            options: {
                responsive: true, maintainAspectRatio: false, animation: false,
                interaction: { mode: 'index', intersect: false },
                plugins: { legend: { display: false }, tooltip },
                scales: {
                    x: { ticks: { color: th.tick, maxTicksLimit: 6, maxRotation: 0, autoSkipPadding: 24 }, grid: { display: false } },
                    y: { min: 0, grid: { color: th.grid }, ticks: { color: th.tick, maxTicksLimit: 5, callback: v => +v.toFixed(2) + unit }, ...y }
                }
            }
        });
    }

    function add(c, values) {
        const next = (list, v) => [...list, v].slice(-POINTS);
        c.data.labels = next(c.data.labels, new Date(Date.now() + clock).toLocaleTimeString('en-GB'));
        c.data.datasets.forEach((d, i) => { d.data = next(d.data, values[i]); });
        c.update('none');
    }

    function tile(key, percent) {
        const box = document.querySelector(`[data-tile="${key}"]`), ring = box.querySelector('[data-usage-ring]');
        box.querySelector('[data-usage-value]').textContent = Math.round(percent) + '%';
        ring.setAttribute('stroke-dasharray', Math.min(100, percent) + ' 100');
        box.dataset.tone = { bad: 'full', warn: 'warm' }[opUse(percent)] || '';
        ring.setAttribute('class', opUse(percent) === 'bad' ? 'stroke-red-500' : opUse(percent) ? 'stroke-yellow-500' : 'stroke-gray-900 dark:stroke-gray-50');
    }

    const load = chart('chart-load', [['1 min', s => +s.load['1m']], ['5 min', s => +s.load['5m']], ['15 min', s => +s.load['15m'], [4, 3]]], '', { suggestedMax: 1 });
    const cpu = chart('chart-cpu', [['CPU', s => s.cpu_pct]], '%', { suggestedMax: 20 });
    const ram = chart('chart-ram', [['RAM', s => s.mem.pct]], '%', { max: 100 });

    // the next reading waits for the last one, a hidden tab asks for nothing
    function poll(resource, ms, show) {
        const again = () => setTimeout(run, ms);
        const run = () => document.hidden ? again() : fetch('/json/' + resource).then(r => r.ok ? r.json() : Promise.reject()).then(show).catch(() => {}).finally(again);
        run();
    }
    poll('load', 2000, d => {
        const now = [d.load1min, d.load5min, d.load15min];
        document.getElementById('load-now').textContent = now.map(v => v.toFixed(2)).join(' / ');
        add(load, now);
    });
    poll('cpu', 1000, d => { tile('cpu', d.total); add(cpu, [d.total]); });
    poll('memory', 2000, d => { tile('ram', d.ram_info.percent); add(ram, [d.ram_info.percent]); });
    poll('disk', 60000, d => { if (d[0]) tile('disk', d[0].percent); });
})();
