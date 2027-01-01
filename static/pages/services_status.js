// the header and the groups are made from the table, so with several servers they count what the table shows
(function () {
    const table = document.getElementById('exiting_users'), rows = [...table.querySelectorAll('tr.svc-row')];
    if (!rows.length) return;
    if ([...table.tHead.rows[0].cells].some(c => c.textContent.trim() === 'Real Name')) table.classList.add('svc-one');
    const marks = row => [...row.querySelectorAll('[data-svc]')];
    const has = (el, state) => el.dataset.svc.split(' ').includes(state);
    // a waiting restart needs a look too
    rows.forEach(row => row.querySelectorAll('[data-restart-needed]').forEach(b => {
        const mark = (b.closest('td').querySelector('[data-svc]') || marks(row)[0]);
        if (mark && !has(mark, 'attention')) mark.dataset.svc += ' attention';
    }));

    const all = rows.flatMap(marks), count = state => all.filter(m => has(m, state)).length;
    const down = count('down') + count('unknown'), attention = count('attention'), up = count('up');
    const hero = document.querySelector('.svc-hero'), say = document.getElementById('svc-say'), now = document.getElementById('svc-now');
    const n = (c, one, many) => c + ' ' + (c === 1 ? one : many);
    say.textContent = attention ? n(attention, 'service needs', 'services need') + ' attention' : down ? n(down, 'service is', 'services are') + ' stopped' : 'Everything runs';
    say.insertAdjacentHTML('beforeend', '<span aria-hidden="true">.</span>');
    const bad = all.some(m => has(m, 'attention') && has(m, 'down'));
    hero.classList.add(bad ? 'is-bad' : attention ? 'is-warn' : 'is-ok');
    now.querySelectorAll('[data-count]').forEach(b => {
        const c = count(b.dataset.count);
        b.querySelector('b').textContent = c;
        b.hidden = !c && b.dataset.count !== 'up';
    });
    say.hidden = now.hidden = false;

    // a heading before every group, hidden with its last row
    const groups = new Map();
    rows.forEach(row => { const g = row.dataset.group; if (g) groups.set(g, [...(groups.get(g) || []), row]); });
    const heads = [];
    groups.forEach((list, name) => {
        // on a merged page a service only another server has comes last
        list.slice(1).reduce((prev, row) => (prev.after(row), row), list[0]);
        const tr = document.createElement('tr'), th = document.createElement('th'), run = list.flatMap(marks), on = run.filter(m => has(m, 'up')).length;
        tr.className = 'svc-group';
        th.colSpan = table.tHead.rows[0].cells.length;
        th.scope = 'rowgroup';
        th.innerHTML = '<span></span><small></small>';
        th.firstChild.textContent = name;
        th.lastChild.textContent = on + ' of ' + run.length + ' running';
        tr.append(th);
        list[0].before(tr);
        heads.push([tr, list]);
    });
    const tidy = () => heads.forEach(([tr, list]) => { tr.hidden = list.every(r => r.style.display === 'none'); });
    new MutationObserver(tidy).observe(table, { subtree: true, attributes: true, attributeFilter: ['style'] });

    // one unit for every group, one module in it for every service
    const W = 300, D = 150, H = 32, gap = 16, c = .866, layers = groups.size ? [...groups] : [['Services', rows]];
    const rect = (x, y, w, h, cl) => `<rect x="${x}" y="${y}" width="${w}" height="${h}" class="${cl}"/>`;
    let svg = '';
    layers.slice().reverse().forEach(([name, list], i) => {
        const z = i * (H + gap), step = Math.min(44, (W - 20) / list.length);
        const units = list.map((row, k) => {
            const m = marks(row), st = m.some(x => has(x, 'attention')) ? (m.some(x => has(x, 'down')) ? 'bad' : 'warn') : m.every(x => has(x, 'up')) ? 'on' : m.some(x => has(x, 'ondemand')) ? 'wait' : 'off';
            return `<g class="u ${st}" transform="translate(${12 + k * step} 6)"><rect width="${step - 5}" height="20" rx="2" class="well"/><rect x="4" y="11" width="${step - 13}" height="5" rx="1" class="lit"/><circle cx="6" cy="5.500" r="1.800" class="led"/></g>`;
        }).join('');
        svg += `<g class="layer" style="--i:${i}"><g transform="matrix(${c} -.5 0 1 ${(W - D) * c} ${(W + D) / 2 - z - H})">${rect(0, 0, D, H, 'sd')}</g>`
            + `<g transform="matrix(${c} .5 0 1 ${-D * c} ${D / 2 - z - H})">${rect(0, 0, W, H, 'fr')}<path d="M0 .5H${W}" class="ed"/>${units}</g>`
            + `<g transform="matrix(${c} .5 ${-c} .5 0 ${-z - H})">${rect(0, 0, W, D, 'tp')}${i === layers.length - 1 ? Array.from({ length: 20 }, (_, k) => `<path d="M${36 + k * 12} 40v70" class="sl"/>`).join('') : ''}</g>`
            + `<path d="M${W * c + 4} ${W / 2 - z - H / 2}h26" class="ld"/><text x="${W * c + 38}" y="${W / 2 - z - H / 2 + 4.5}">${name}</text></g>`;
    });
    const top = -(layers.length - 1) * (H + gap) - H - 8;
    document.getElementById('svc-art').innerHTML = `<svg viewBox="-134 ${top} 600 ${(W + D) / 2 - top + 12}" fill="none"><defs><linearGradient id="svtp" x2="1" y2="1"><stop stop-color="#3f3f3f"/><stop offset="1" stop-color="#212121"/></linearGradient><linearGradient id="svfr" x2="0" y2="1"><stop stop-color="#303030"/><stop offset="1" stop-color="#191919"/></linearGradient></defs>${svg}</svg>`;
})();
