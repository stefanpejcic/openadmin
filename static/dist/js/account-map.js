// the containers of the account drawn as one machine: domains, web server, PHP, database, a box is as tall as the memory it uses
(function () {
    const map = document.querySelector('.op-map'), svg = map?.querySelector('svg'), say = map?.querySelector('p');
    if (!svg) return;
    const C = .866, S = .5, W = 62, D = 62, GX = 46, GY = 44, MAX = 4;
    const names = { httpd: 'Apache', apache: 'Apache', nginx: 'Nginx', openresty: 'OpenResty', openlitespeed: 'OpenLiteSpeed', litespeed: 'LiteSpeed', mysql: 'MySQL', mariadb: 'MariaDB', percona: 'Percona', redis: 'Redis', valkey: 'Valkey', memcached: 'Memcached', varnish: 'Varnish', postgres: 'PostgreSQL', postgresql: 'PostgreSQL', mongodb: 'MongoDB', elasticsearch: 'Elastic', opensearch: 'OpenSearch', phpmyadmin: 'phpMyAdmin', cron: 'Cron', busybox: 'Files', backup: 'Backup', 'docker-proxy': 'Proxy', pgadmin: 'pgAdmin' };
    const label = n => names[n] || n.replace(/^php-fpm-/, 'PHP ');
    const webs = ['apache', 'httpd', 'nginx', 'openresty', 'openlitespeed', 'litespeed'];
    const tools = ['cron', 'busybox', 'backup', 'docker-proxy', 'phpmyadmin', 'pgadmin', 'mongo-express'];
    const stage = n => n === 'varnish' ? 1 : webs.includes(n) ? 2 : /^php-fpm-/.test(n) ? 3 : tools.includes(n) ? 5 : 4;
    const known = [...document.querySelectorAll('tr[data-svc]')].map(r => r.dataset.svc);
    const domains = +map.dataset.domains;
    const f = n => +n.toFixed(1);
    const esc = v => String(v).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    const top = z => `matrix(${C} ${S} ${-C} ${S} 0 ${-z})`;
    const front = (x, y, z) => `matrix(${C} ${S} 0 1 ${f((x - y) * C)} ${f((x + y) * S - z)})`;
    const side = (x, y, z) => `matrix(${C} ${-S} 0 1 ${f((x - y) * C)} ${f((x + y) * S - z)})`;
    const size = b => { const u = ['B', 'KB', 'MB', 'GB']; let i = 0; while (b >= 1000 && i < 3) { b /= 1024; i++; } return b.toFixed(i > 2 ? 1 : 0) + ' ' + u[i]; };

    function box(x, y, h, cls, text, inner) {
        const T = `<g transform="${top(h)}"><rect x="${x}" y="${y}" width="${W}" height="${D}" rx="4" class="a"/>${inner || `<rect x="${x + 11}" y="${y + 11}" width="${W - 22}" height="${D - 22}" rx="5" class="cell"/>`}</g>`;
        return `<g transform="${front(x, y + D, h)}"><rect width="${W}" height="${h}" class="b"/><path d="M0 .5H${W}" class="e"/><circle cx="9" cy="${h - 9}" r="3" class="led"/><path d="M18 ${h - 9}h${W - 27}" class="slot"/></g><g transform="${side(x + W, y + D, h)}"><rect width="${D}" height="${h}" class="c"/></g>${T}<text x="${f((x - y) * C)}" y="${f((x + y) * S - h - 9)}">${esc(text)}</text>`;
    }

    // at 90% of a limit, the same as the warning over the services
    function near(c) {
        const row = document.querySelector('tr[data-svc="' + CSS.escape(c.Name) + '"]'), cores = parseFloat(row?.dataset.cpuLimit), pids = parseInt(row?.dataset.pidsLimit, 10);
        if (!row) return '';
        return [cores > 0 && parseFloat(c.CPU) / cores >= 90 && 'CPU', parseFloat(c.MemPerc) >= 90 && 'memory', pids > 0 && (parseInt(c.PIDs ?? c.PIDS, 10) || 0) / pids >= .9 && 'process'].filter(Boolean).join(' and ');
    }

    function draw(stats) {
        const on = {};
        const states = stats?.states || {}, broken = { failed: 'stopped with an error', restarting: 'keeps restarting', unhealthy: 'fails its health check' };
        // podman lists the stopped ones too
        (stats || []).forEach(c => { if (!states[c.Name] || states[c.Name] === 'on' || states[c.Name] === 'unhealthy') on[c.Name] = { cpu: parseFloat(c.CPU) || 0, mem: parseFloat(c.MemUsage) || 0, near: near(c) }; });
        const bad = n => broken[states[n]];
        const list = new Set([map.dataset.web, map.dataset.php && 'php-fpm-' + map.dataset.php.replace(/^.*?(\d+\.\d+).*$/, '$1'), +map.dataset.dbs ? map.dataset.db : ''].filter(n => n && known.includes(n)));
        Object.keys(on).forEach(n => list.add(n));
        Object.keys(states).forEach(n => { if (bad(n) && known.includes(n)) list.add(n); });
        const cols = [[], [], [], [], []];
        const main = [map.dataset.web, map.dataset.db, 'php-fpm-' + map.dataset.php], weight = n => (bad(n) ? 4e15 : 0) + (n in on ? 2e15 : 0) + (main.includes(n) ? 1e15 : 0) + (on[n]?.mem || 0);
        [...list].sort((a, b) => weight(b) - weight(a)).forEach(n => cols[stage(n) - 1].push(n));
        // at most three in a row next to each other, the rest stands behind them
        cols.splice(0, cols.length, ...cols.flatMap(c => c.length > 3 ? [c.slice(0, Math.ceil(c.length / 2)), c.slice(Math.ceil(c.length / 2))] : [c]));
        const used = cols.filter(c => c.length);
        if (!used.length && !domains) return;
        let more = 0;
        used.forEach(c => { if (c.length > MAX) { more += c.length - MAX; c.length = MAX; } });
        const rows = Math.max(1, ...used.map(c => c.length)), wide = used.length + 1;
        const bw = wide * (W + GX) - GX, bd = rows * (D + GY) - GY, big = Math.max(1, ...Object.values(on).map(c => c.mem));
        const at = (i, k, n) => [i * (W + GX), (bd - (n * (D + GY) - GY)) / 2 + k * (D + GY)];
        const alive = n => stats && n in on;
        const web = map.dataset.web, lost = n => stats && !(n in on) && n === web && domains > 0 && !('suspended' in map.dataset);
        let lines = '', parts = [];
        let prev = [{ p: at(0, 0, 1), up: domains > 0 && (!stats || web in on) }];
        parts.push({ p: at(0, 0, 1), html: (x, y) => `<a href="${esc(map.dataset.domainsHref)}" class="is-dom${domains ? ' is-on' : ''}" data-say="${domains} ${domains === 1 ? 'domain' : 'domains'}">${box(x, y, 26, '', domains + (domains === 1 ? ' domain' : ' domains'), `<circle cx="${x + W / 2}" cy="${y + D / 2}" r="18" class="ring"/><path d="M${x + W / 2 - 18} ${y + D / 2}h36M${x + W / 2} ${y + D / 2 - 18}v36" class="ring"/><ellipse cx="${x + W / 2}" cy="${y + D / 2}" rx="8" ry="18" class="ring"/>`)}</a>` });
        used.forEach((c, i) => {
            const now = c.map((n, k) => ({ n, p: at(i + 1, k, c.length), up: alive(n) }));
            const mid = (i + 1) * (W + GX) - GX / 2;
            // cron, phpMyAdmin and the like work on their own, no visit goes through them
            if (stage(c[0]) < 5) prev.forEach(a => now.forEach(b => {
                const go = a.up && b.up && !bad(b.n), y1 = a.p[1] + D / 2, y2 = b.p[1] + D / 2;
                lines += `<path pathLength="60" class="wire${go ? ' is-on' : ''}${go && on[b.n].cpu >= .5 ? ' is-busy' : ''}" d="M${a.p[0] + W} ${y1}H${mid}V${y2}H${b.p[0]}"/>`;
            }));
            now.forEach(({ n, p }) => parts.push({ p, html: (x, y) => {
                const o = on[n], h = 26 + (o ? 34 * Math.sqrt(o.mem / big) : 0);
                const text = !stats ? label(n) : o ? `${label(n)}, ${o.cpu.toFixed(1)}% CPU, ${size(o.mem)}${bad(n) ? ', ' + bad(n) : o.near ? ', close to its ' + o.near + ' limit' : ''}` : bad(n) ? label(n) + ' ' + bad(n) : label(n) + (lost(n) ? ' is stopped' : ' is off');
                return `<a href="#services" data-svc-name="${esc(n)}" class="${bad(n) ? 'is-bad' : o ? 'is-on' + (o.near ? ' is-near' : '') : lost(n) ? 'is-lost' : ''}" style="--v:${o ? f(Math.min(1, .3 + o.cpu / 60)) : 0}" data-say="${esc(text)}">${box(x, y, h, '', label(n))}</a>`;
            } }));
            prev = now;
        });
        parts.sort((a, b) => a.p[0] + a.p[1] - b.p[0] - b.p[1]);
        const pad = 22, L = -(bd + pad * 2) * C, R = (bw + pad * 2) * C;
        svg.setAttribute('viewBox', [f(L), -74, f(R - L), f((bw + bd + pad * 2) * S + 86)].join(' '));
        svg.style.setProperty('--fs', f(14.5 * Math.min(1.35, Math.max(1, (R - L) / 700))) + 'px');
        svg.innerHTML = `<g transform="${front(-pad, bd + pad, 0)}"><rect width="${bw + pad * 2}" height="9" class="b"/></g><g transform="${side(bw + pad, bd + pad, 0)}"><rect width="${bd + pad * 2}" height="9" class="c"/></g><g transform="${top(0)}"><rect x="${-pad}" y="${-pad}" width="${bw + pad * 2}" height="${bd + pad * 2}" rx="8" class="base"/>${lines}</g>` + parts.map(o => o.html(...o.p)).join('');
        svg.querySelectorAll('a').forEach(a => a.setAttribute('aria-label', a.dataset.say));
        const count = Object.keys(on).length;
        const ill = Object.keys(states).filter(n => bad(n) && known.includes(n)), tight = Object.keys(on).filter(n => on[n].near);
        rest = !stats ? '' : ill.length ? (ill.length === 1 ? label(ill[0]) + ' ' + bad(ill[0]) : ill.length + ' containers have a problem') : lost(web) ? label(web) + ' is stopped' : tight.length ? (tight.length === 1 ? `${label(tight[0])} is close to its ${on[tight[0]].near} limit` : tight.length + ' containers are close to their limits') : count ? `${count} ${count === 1 ? 'container' : 'containers'} running${more ? ', ' + more + ' more in Services' : ''}` : 'No containers are running';
        map.classList.toggle('is-ready', !!stats);
        say.textContent = rest;
    }

    let rest = '';
    draw(null);
    addEventListener('op-containers', e => draw(e.detail));
    const point = e => { const a = e.target.closest('a'); say.textContent = a && map.contains(a) ? a.dataset.say : rest; };
    ['mouseover', 'focusin'].forEach(t => map.addEventListener(t, point));
    ['mouseleave', 'focusout'].forEach(t => map.addEventListener(t, () => { say.textContent = rest; }));
    // a container opens its row on the Services tab, where the switch, the limits and the terminal are
    map.addEventListener('click', e => {
        const a = e.target.closest('a[data-svc-name]');
        if (!a) return;
        e.preventDefault();
        dispatchEvent(new CustomEvent('op-open-service'));
        const row = document.querySelector('tr[data-svc="' + CSS.escape(a.dataset.svcName) + '"]');
        setTimeout(() => {
            row?.querySelector('button[aria-expanded=false]')?.click();
            row?.scrollIntoView({ block: 'center', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
        }, 60);
    });
})();
