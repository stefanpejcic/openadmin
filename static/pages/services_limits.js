// a limit goes up and down in steps that fit its size
function limStep(value, way) {
    const v = Number(value) || 0, size = way < 0 ? v - .001 : v, step = size < .5 ? .1 : size < 2 ? .25 : size < 8 ? .5 : 1;
    const next = way > 0 ? Math.floor(v / step + 1.0001) * step : Math.ceil(v / step - 1.0001) * step;
    // one step down never takes the limit off, that has its own button
    return String(Math.round((next > 0 ? next : v || .1) * 1000) / 1000);
}
const limNum = n => String(Math.round(n * (n < 1 ? 1000 : 10)) / (n < 1 ? 1000 : 10));
const limServer = kind => Number(document.querySelector('[data-total="' + kind + '"]').dataset.server) || 0;

// what the typed number means on this server
function limSays(kind, value, row) {
    const v = Number(value), all = limServer(kind), unit = kind === 'cpu' ? 'cores' : 'GB', used = Number(row.dataset[kind + 'Used']);
    if (value === '' || isNaN(v)) return 'Type a number.';
    if (v === 0) return 'No limit, it may use everything this server has.';
    if (used && v < used) return kind === 'ram' ? 'It uses ' + limNum(used) + ' GB right now, with less it can be stopped.' : 'It uses ' + limNum(used) + ' cores right now, it will run slower.';
    if (all && v > all) return 'More than this server has, ' + all + ' ' + unit + '.';
    return all ? Math.max(1, Math.round(v / all * 100)) + '% of this server.' : '';
}

// only what changed is sent, false when nothing did
function limSend(form) {
    const fields = [...form.querySelectorAll('input[type=number]')], changed = fields.filter(f => f.dataset.same !== 'true');
    if (!changed.length) return false;
    fields.forEach(f => { f.disabled = !changed.includes(f); });
    return true;
}
addEventListener('pageshow', () => document.querySelectorAll('.lim-form input[type=number]').forEach(f => { f.disabled = false; }));

(function () {
    const rows = [...document.querySelectorAll('tbody[data-limits-row]')], tone = p => p >= 95 ? 'is-bad' : p >= 80 ? 'is-warn' : '';
    const limitOf = (row, kind) => Number(row.querySelector('[data-limit="' + kind + '"]')?.dataset.value) || 0;
    const size = b => { if (!b) return '0 MB'; const mb = b / 1048576; return mb >= 1024 ? (mb / 1024).toFixed(1) + ' GB' : (mb < 10 ? mb.toFixed(1) : Math.round(mb)) + ' MB'; };

    // every limit next to the others on a bar as long as the server
    function totals() {
        document.querySelectorAll('[data-total]').forEach(box => {
            const kind = box.dataset.total, server = Number(box.dataset.server), unit = kind === 'cpu' ? ' cores' : ' GB';
            const parts = rows.map(r => [r, limitOf(r, kind)]).filter(p => p[1] > 0).sort((a, b) => b[1] - a[1]);
            const free = rows.filter(r => r.querySelector('[data-limit="' + kind + '"]') && !limitOf(r, kind)).length;
            const sum = parts.reduce((n, p) => n + p[1], 0), scale = Math.max(sum, server) || 1;
            box.querySelector('[data-sum]').textContent = limNum(sum) + unit;
            // services without a limit count too
            const read = rows.filter(r => r.dataset[kind + 'Used'] !== undefined), now = read.reduce((n, r) => n + Number(r.dataset[kind + 'Used']), 0);
            const amount = v => kind === 'cpu' ? v.toFixed(2) + unit : size(v * 1073741824);
            box.querySelector('[data-used]').textContent = read.length ? amount(now) : '–';
            const track = box.querySelector('[data-track]');
            track.replaceChildren(...parts.map(([row, v]) => {
                const b = document.createElement('button'), name = row.dataset.sortName, used = Number(row.dataset[kind + 'Used']) || 0;
                b.type = 'button';
                b.style.width = v / scale * 100 + '%';
                b.className = tone(used / v * 100);
                b.title = name + ': uses ' + amount(used) + ' now, limit ' + limNum(v) + unit;
                b.setAttribute('aria-label', b.title);
                b.innerHTML = '<i></i><span></span><small></small>';
                b.firstChild.style.width = Math.min(100, used / v * 100) + '%';
                b.children[1].textContent = name;
                b.lastChild.textContent = amount(used) + ' of ' + limNum(v) + unit;
                b.addEventListener('click', () => { row.scrollIntoView({ block: 'center' }); row.querySelector('[data-limit="' + kind + '"] button').focus(); });
                return b;
            }));
            if (sum > server) {
                const end = document.createElement('u');
                end.style.insetInlineStart = server / scale * 100 + '%';
                track.append(end);
            }
            box.querySelector('[data-note]').textContent = (sum > server ? 'Together the limits are over what the server has, that is fine while they are not all busy at once.' : limNum(server - sum) + unit + ' stay outside the limits, for websites and the system.') + (free ? ' Without a limit: ' + free + '.' : '');
        });
        document.querySelector('.lim-totals').hidden = !rows.length;
    }
    totals();
    rows.forEach(row => ['cpu', 'ram'].forEach(kind => {
        const cell = row.querySelector('[data-limit="' + kind + '"]'), v = limitOf(row, kind), all = limServer(kind);
        if (cell) cell.querySelector('[data-share]').textContent = v && all ? Math.max(1, Math.round(v / all * 100)) + '% of the server' : 'Up to the whole server';
    }));

    const live = rows.filter(r => r.dataset.usageContainer);
    if (!live.length) return;
    fetch('/services/limits/usage', { cache: 'no-store' })
        .then(r => { if (!r.ok) throw new Error(r.status); return r.json(); })
        .then(stats => {
            live.forEach(row => {
                const s = stats[row.dataset.usageContainer], dot = row.querySelector('[data-status]'), status = row.querySelector('[data-status-text]');
                if (!s) { status.textContent = 'not running'; return; }
                const used = { cpu: s.cpu / 100, ram: s.mem_usage / 1073741824 }, pct = {};
                for (const kind of ['cpu', 'ram']) {
                    row.dataset[kind + 'Used'] = used[kind];
                    const cell = row.querySelector('[data-limit="' + kind + '"]'), v = limitOf(row, kind);
                    if (!cell) continue;
                    pct[kind] = v ? used[kind] / v * 100 : null;
                    cell.querySelector('[data-usage-' + kind + ']').textContent = kind === 'cpu' ? used.cpu.toFixed(2) : size(s.mem_usage);
                    const bar = cell.querySelector('[data-ring]'), shown = Math.min(100, pct[kind] ?? used[kind] / limServer(kind) * 100);
                    bar.style.width = shown + '%';
                    bar.className = tone(pct[kind] || 0);
                    bar.parentNode.setAttribute('aria-valuenow', Math.round(shown));
                }
                row.querySelector('[data-usage-pids]').textContent = s.pids;
                row.dataset.sortCpu = pct.cpu != null ? pct.cpu : s.cpu;
                row.dataset.sortRam = s.mem_usage;
                row.dataset.sortPids = s.pids;
                const worst = Math.max(pct.cpu || 0, pct.ram || 0);
                dot.className = 'size-2 shrink-0 rounded-full ' + (worst >= 95 ? 'bg-red-500' : worst >= 80 ? 'bg-yellow-500' : 'bg-emerald-500');
                status.textContent = worst >= 80 ? 'close to its limit' : 'running';
            });
            totals();
            // a sort from the address had no numbers to go by until now
            window.dispatchEvent(new CustomEvent('limits-usage'));
        })
        .catch(() => live.forEach(row => { row.querySelector('[data-status-text]').textContent = 'usage unavailable'; }));
})();
