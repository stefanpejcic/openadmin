// the world with day and night, a click takes the nearest city, the green strip has the same time as the picked one
(function () {
    const box = document.getElementById('tz'), sel = document.getElementById('timezone'), svg = box.querySelector('svg');
    const input = box.querySelector('input[type=search]'), list = box.querySelector('ul'), go = box.querySelector('button[type=submit]');
    const Z = window.opTimezones.zones, now = box.dataset.current, R = Math.PI / 180;
    const X = l => (l + 180) / 360 * 1000, Y = l => (80 - l) / 140 * 430;
    const city = n => n.includes('/') && !n.startsWith('Etc/') ? n.split('/').slice(1).reverse().join(', ').replace(/_/g, ' ') : n.replace('Etc/', '');
    const fmt = (tz, o) => new Intl.DateTimeFormat('en-GB', { timeZone: tz, ...o }).format(new Date());
    const cache = {};
    function off(tz) {
        if (tz in cache) return cache[tz];
        try {
            const s = new Intl.DateTimeFormat('en-US', { timeZone: tz, timeZoneName: 'longOffset' }).formatToParts(new Date()).find(p => p.type === 'timeZoneName').value.match(/([+-])(\d+):(\d+)/);
            cache[tz] = s ? (s[1] === '-' ? -1 : 1) * (+s[2] * 60 + +s[3]) : 0;
        } catch (e) { cache[tz] = null; }
        return cache[tz];
    }
    const label = m => m === null ? '' : 'UTC' + (m < 0 ? '−' : '+') + Math.floor(Math.abs(m) / 60) + (m % 60 ? ':' + String(Math.abs(m) % 60).padStart(2, '0') : '');
    const el = (name, attrs, parent) => { const e = document.createElementNS('http://www.w3.org/2000/svg', name); for (const k in attrs) e.setAttribute(k, attrs[k]); parent?.append(e); return e; };

    el('path', { d: window.opTimezones.land }, el('clipPath', { id: 'tz-land' }, el('defs', {}, svg)));
    el('path', { class: 'tz-land', d: window.opTimezones.land }, svg);
    const strip = el('rect', { class: 'tz-strip', height: 430, width: 1000 / 24 }, svg), on = el('rect', { class: 'tz-strip is-land', height: 430, width: 1000 / 24 }, el('g', { 'clip-path': 'url(#tz-land)' }, svg));
    const night = el('path', { class: 'tz-night' }, svg);
    const pins = Z.filter(z => off(z[0]) !== null).map(z => { const c = el('circle', { class: 'tz-pin', cx: X(z[2]), cy: Y(z[1]), r: 1.6 }, svg); el('title', {}, c).textContent = city(z[0]) + ', ' + label(off(z[0])); return [z, c]; });
    const mark = el('g', { class: 'tz-mark' }, svg); el('circle', { r: 11 }, mark); el('circle', { r: 5 }, mark);

    function sun() {
        const d = new Date(), n = (d - Date.UTC(d.getUTCFullYear(), 0, 0)) / 864e5;
        const lat = -23.44 * Math.cos(2 * Math.PI * (n + 10) / 365) || .01, lon = -15 * (d.getUTCHours() + d.getUTCMinutes() / 60 - 12), line = [];
        for (let l = -180; l <= 180; l += 3) line.push(X(l).toFixed(1) + ' ' + Math.max(0, Math.min(430, Y(Math.atan(-Math.cos((l - lon) * R) / Math.tan(lat * R)) / R))).toFixed(1));
        const pole = lat < 0 ? 0 : 430;
        night.setAttribute('d', 'M0 ' + pole + 'L' + line.join('L') + 'L1000 ' + pole + 'Z');
    }
    function tick() {
        const tz = sel.value;
        box.querySelector('[data-time]').textContent = off(tz) === null ? '' : fmt(tz, { hour: '2-digit', minute: '2-digit' });
        box.querySelector('[data-sec]').textContent = off(tz) === null ? '' : ':' + String(new Date().getSeconds()).padStart(2, '0');
    }
    function show() {
        const tz = sel.value, m = off(tz), p = Z.find(z => z[0] === tz), d = m === null || off(now) === null ? 0 : m - off(now), h = Math.floor(Math.abs(d) / 60), min = Math.abs(d) % 60;
        box.querySelector('h2').textContent = city(tz);
        box.querySelector('[data-date]').textContent = m === null ? tz : fmt(tz, { weekday: 'long', day: 'numeric', month: 'long' }) + ', ' + label(m);
        box.querySelector('[data-diff]').textContent = tz === now ? 'The server uses this timezone' : d ? [h ? h + (h > 1 ? ' hours' : ' hour') : '', min ? min + ' minutes' : ''].filter(Boolean).join(' ') + (d < 0 ? ' behind' : ' ahead of') + ' the server now' : 'Same time as the server now';
        for (const r of [strip, on]) { r.style.display = m === null ? 'none' : ''; if (m !== null) r.setAttribute('x', X((m / 4 + 540) % 360 - 180 - 7.5)); }
        pins.forEach(([z, c]) => c.classList.toggle('is-same', off(z[0]) === m));
        mark.style.display = p ? '' : 'none';
        if (p) mark.style.transform = 'translate(' + X(p[2]) + 'px,' + Y(p[1]) + 'px)';
        go.disabled = tz === now;
        go.textContent = tz === now ? 'Current timezone' : 'Change timezone';
        tick();
    }
    function pick(tz) { sel.value = tz; sel.dispatchEvent(new Event('change', { bubbles: true })); }
    svg.addEventListener('click', e => {
        const b = svg.getBoundingClientRect(), la = 80 - (e.clientY - b.top) / b.height * 140, lo = (e.clientX - b.left) / b.width * 360 - 180;
        let best = 1e9, name;
        for (const [z] of pins) {
            const l = Math.abs(z[2] - lo), x = Math.min(l, 360 - l) * Math.cos(la * R), q = x * x + (z[1] - la) ** 2;
            if (q < best && [...sel.options].some(o => o.value === z[0])) { best = q; name = z[0]; }
        }
        if (name) pick(name);
    });
    function search() {
        const q = input.value.trim().toLowerCase().replace(/_/g, ' ').replace('-', '−');
        list.textContent = '';
        const found = !q ? [] : [...sel.options].map(o => o.value).filter(n => (n.toLowerCase().replace(/_/g, ' ').replace('-', '−') + ' ' + label(off(n)).toLowerCase()).includes(q));
        // cities with a place on the map before old names of the same zones
        found.sort((a, b) => Z.some(z => z[0] === b) - Z.some(z => z[0] === a));
        for (const n of found.slice(0, 30)) {
            const li = document.createElement('li'), b = document.createElement('button'), s = document.createElement('span');
            b.type = 'button'; b.textContent = city(n); s.textContent = off(n) === null ? '' : fmt(n, { hour: '2-digit', minute: '2-digit' }) + ', ' + label(off(n));
            b.append(s); b.addEventListener('click', () => { pick(n); input.value = ''; search(); input.focus(); }); li.append(b); list.append(li);
        }
        box.querySelector('[data-none]').hidden = !q || found.length > 0;
    }
    input.addEventListener('input', search);
    input.parentElement.addEventListener('keydown', e => {
        const all = [...list.querySelectorAll('button')], i = all.indexOf(document.activeElement);
        if (e.key === 'Escape') { input.value = ''; search(); input.focus(); }
        else if (e.key === 'Enter' && e.target === input) { e.preventDefault(); all[0]?.click(); }
        else if (all.length && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) { e.preventDefault(); (all[i + (e.key === 'ArrowDown' ? 1 : -1)] || input).focus(); }
    });
    document.addEventListener('pointerdown', e => { if (!input.parentElement.contains(e.target) && input.value) { input.value = ''; search(); } });
    sel.addEventListener('change', show);
    sun(); show();
    setInterval(tick, 1000); setInterval(() => { sun(); show(); }, 60000);
})();
