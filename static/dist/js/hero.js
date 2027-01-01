// the hero of the dashboard, it shows what the top bar and the usage chart already fetched and asks for nothing itself
(function () {
    const hero = document.querySelector('.op-hero'), srv = hero && hero.querySelector('.srv');
    if (!srv) return;
    const NS = 'http://www.w3.org/2000/svg';
    const tone = p => p >= 95 ? 'is-bad' : p >= 80 ? 'is-warn' : '';
    const mark = (el, p) => { el.classList.remove('is-warn', 'is-bad'); if (tone(p)) el.classList.add(tone(p)); };

    // every digit is a strip of 0-9 that slides, screen readers get the plain number
    function roll(key, value, unit) {
        const el = hero.querySelector('[data-roll="' + key + '"]');
        if (el.dataset.now === String(value)) return;
        el.dataset.now = value;
        const text = value.toLocaleString('en-US'), old = el.querySelectorAll('i');
        const digits = text.replace(/\D/g, '').length;
        if (old.length !== digits) {
            el.innerHTML = '<span class="sr-only"></span><span aria-hidden="true">' + [...text].map(c => /\d/.test(c) ? '<i style="--n:0"></i>' : c).join('') + (unit ? '<small>' + unit + '</small>' : '') + '</span>';
            el.offsetWidth;
        }
        el.querySelector('.sr-only').textContent = text + unit;
        const nums = text.replace(/\D/g, '');
        el.querySelectorAll('i').forEach((d, i) => d.style.setProperty('--n', nums[i]));
    }

    let cells = [];
    function cores(list) {
        const box = srv.querySelector('[data-cores]');
        if (cells.length !== list.length) {
            const n = Math.min(list.length, 144), root = Math.ceil(Math.sqrt(n)), even = [root, root + 1, root + 2, root + 3].find(c => n % c === 0 && c * c <= n * 2.5), cols = even || root, size = 80 / cols, gap = Math.min(4, size * .16);
            const rows = Math.ceil(n / cols), high = 80 / rows;
            box.textContent = '';
            cells = Array.from({ length: n }, (_, i) => {
                const r = document.createElementNS(NS, 'rect');
                for (const [k, v] of Object.entries({ x: (i % cols) * size + gap / 2, y: Math.floor(i / cols) * high + gap / 2, width: size - gap, height: high - gap, rx: Math.min(3, size * .12), class: 'core' })) r.setAttribute(k, v);
                box.append(r);
                return r;
            });
        }
        cells.forEach((r, i) => { r.style.setProperty('--v', .4 + Math.min(1, list[i] / 100) ** .6 * .6); mark(r, list[i]); });
    }

    function show(d) {
        if (d.cpu) {
            const list = Array.isArray(d.cpu.servers) ? d.cpu.servers.map(s => s.avg) : Object.entries(d.cpu).filter(([k]) => /\d/.test(k)).sort((a, b) => a[0].replace(/\D/g, '') - b[0].replace(/\D/g, '')).map(e => e[1]);
            if (list.length) {
                // the same number as in the top bar, a master shows its busiest server
                const pct = Array.isArray(d.cpu.servers) ? Math.max(...list) : list.reduce((a, b) => a + b, 0) / list.length;
                cores(list);
                hero.style.setProperty('--cpu', .4 + Math.min(1, pct / 100) * .6);
                roll('cpu', Math.round(pct), '%');
                mark(hero.querySelector('[data-k=cpu]'), pct);
            }
        }
        const ram = parseFloat(document.getElementById('sse_memory')?.textContent);
        if (d.memory && !isNaN(ram)) {
            roll('memory', Math.round(ram), '%');
            mark(hero.querySelector('[data-k=memory]'), ram);
            const sticks = srv.querySelectorAll('[data-ram]');
            sticks.forEach((s, i) => { s.style.transform = 'scaleY(' + Math.max(0, Math.min(1, ram / 100 * sticks.length - i)) + ')'; mark(s, ram); });
        }
        const full = parseFloat(document.getElementById('sse_disk')?.textContent);
        if (d.disk && !isNaN(full)) {
            roll('disk', Math.round(full), '%');
            mark(hero.querySelector('[data-k=disk]'), full);
            // one bay for each partition, a master has one for each server
            const master = d.disk[0] && d.disk[0].device === 'Fullest server';
            const all = new Map((master ? d.disk.slice(1) : d.disk.filter(m => !m.mountpoint.startsWith('/mnt'))).filter(m => m.percent != null).map(m => [m.device, m.percent]));
            [...all.values()].slice(0, 8).forEach((p, i) => {
                const bay = srv.querySelectorAll('[data-bay]')[i];
                bay.classList.add('is-on');
                mark(bay, p);
                bay.querySelector('[data-fill]').style.transform = 'scaleY(' + Math.min(1, p / 100) + ')';
            });
        }
    }

    // open web connections of the last health check, the light of the network runs faster with more of them
    addEventListener('op-history', e => {
        const n = e.detail.web_conn;
        if (typeof n !== 'number') return;
        hero.querySelector('[data-k=net]').closest('li').hidden = false;
        roll('net', n, '');
        srv.classList.toggle('is-net', n > 0);
        srv.style.setProperty('--net', Math.max(.35, 2.6 / (1 + Math.log2(1 + n))).toFixed(2) + 's');
    });
    addEventListener('op-usage', e => show(e.detail));
    // layout.js has put the last known numbers in the top bar by now
    addEventListener('DOMContentLoaded', () => { try { show(JSON.parse(localStorage.getItem('sseData') || '{}')); } catch {} });
})();
