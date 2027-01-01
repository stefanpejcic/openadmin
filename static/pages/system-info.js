// fills System information on the dashboard, also for another server of the cluster
(function () {
    const box = document.getElementById('tour-system-info'), id = n => document.getElementById(n);
    const date = d => d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
    const many = (n, word, more) => n.toLocaleString('en') + ' ' + (n === 1 ? word : more);
    let clock, security, shown = 0;

    // todo is {text, label, href}, without it the layer is fine and keeps only its note
    function layer(name, note, todo) {
        const li = box.querySelector('[data-layer=' + name + ']'), a = li.querySelector('.si-act');
        if (note !== null) li.querySelector('.si-note').textContent = note;
        li.classList.toggle('is-todo', !!todo);
        a.hidden = !todo;
        if (todo) { a.textContent = todo.label; a.href = todo.href; }
    }
    function uptime(s) {
        const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60), el = id('system-uptime'), small = document.createElement('small');
        if (!(s >= 0)) { el.textContent = 'Uptime not available'; return; }
        el.textContent = d || h || m;
        small.textContent = d ? ' ' + (d === 1 ? 'day' : 'days') + ' ' + h + ' h up' : h ? ' h ' + m + ' min up' : ' min up';
        el.append(small);
    }
    function time(start) {
        const at = new Date(start).getTime() - Date.now(), show = () => { const d = new Date(Date.now() + at); id('server-time').textContent = 'Server time ' + date(d) + ', ' + d.toLocaleTimeString('en-GB'); };
        clearInterval(clock); show(); clock = setInterval(show, 1000);
    }
    const json = url => fetch(url, { credentials: 'same-origin' }).then(r => r.ok ? r.json() : null).catch(() => null);

    function load(node) {
        const base = node ? '/_cluster/n/' + encodeURIComponent(node) : '', turn = ++shown;
        json(base + '/json/system').then(d => {
            if (turn !== shown) return;
            box.removeAttribute('data-sk');
            if (!d) { box.querySelectorAll('.sk-value:empty').forEach(e => { e.textContent = 'Not available'; }); return; }
            id('system-hostname').textContent = d.hostname;
            uptime(parseInt(d.uptime, 10)); time(d.time);
            // resellers don't get the hardware and versions
            if (!d.os) return;
            const v = String(d.openpanel_version || '').match(/(\d+)\.(\d+)\.(\d+)/), pk = parseInt(d.package_updates, 10), procs = parseInt(d.running_processes, 10);
            id('system-openpanel').textContent = 'OpenPanel ' + d.openpanel_version;
            id('system-os').textContent = d.os; id('system-kernel').textContent = d.kernel; id('system-cpu').textContent = d.cpu;
            id('system-processes').textContent = procs >= 0 ? many(procs, 'process', 'processes') + ' running' : 'Process manager';
            // 2.0.22 has the security fixes
            const old = v && (v[1] - 2 || v[2] - 0 || v[3] - 22) < 0;
            if (old) layer('panel', 'Out of date, 2.0.22 or newer has security fixes', node ? null : { label: 'Update', href: '/settings/updates' });
            else { layer('panel', null); box.querySelector('[data-layer=panel] .si-note').innerHTML = '<a href="/settings/updates">Update settings</a>'; }
            const packages = pk >= 0 ? (pk ? many(pk, 'package update', 'package updates') : 'No package updates') : '';
            layer('os', packages); layer('kernel', 'Kernel');
            // the security center only knows this server
            Promise.all([json(base + '/json/os-eol'), node ? null : security || json('/security/center/system')]).then(([eol, sec]) => {
                if (turn !== shown) return;
                if (!node) security = sec;
                const end = eol && eol.eol ? new Date(eol.eol + 'T00:00:00') : null, left = end ? Math.round((end - Date.now()) / 864e5) : null, soon = end && left < 183;
                const paid = eol && eol.extendedSupport && new Date(eol.extendedSupport) > new Date() ? 'Paid extended support runs until ' + date(new Date(eol.extendedSupport)) : '';
                const ups = sec && sec.os_updates, kernel = sec && sec.kernel;
                const support = !end ? '' : left < 0 ? 'No security updates since ' + date(end) : soon ? 'Security updates end in ' + many(left, 'day', 'days') : 'Supported until ' + date(end);
                const move = !node && box.dataset.osMove === '1';
                layer('os', [soon ? '' : packages, support, soon ? paid : ''].filter(Boolean).join('. '),
                    soon && move ? { label: 'Plan a move', href: '/server/migrate' } : !node && ups && ups.status === 'todo' ? { label: 'Review', href: '/security/center#os_updates' } : null);
                if (kernel && kernel.status === 'todo') layer('kernel', kernel.now, kernel.reboot ? { label: 'Reboot', href: '/server/reboot' } : { label: 'Review', href: '/security/center#kernel' });
            });
        });
    }
    load('');

    id('system-ipv4').addEventListener('click', function () {
        navigator.clipboard?.writeText(this.textContent).then(() => { this.classList.add('is-done'); setTimeout(() => this.classList.remove('is-done'), 1500); });
    });
    // a master picks whose details these are, numbers like uptime or the kernel don't add up
    const sel = id('system-info-server');
    if (sel) json('/server/cluster/health').then(d => {
        if (!d || d.role !== 'master' || !d.servers) { sel.remove(); return; }
        d.servers.forEach(s => {
            const o = new Option(s.name, s.master ? '' : s.id);
            o.dataset.address = s.address || ''; o.disabled = !s.online; sel.append(o);
        });
        sel.style.visibility = '';
        sel.addEventListener('change', () => { load(sel.value); id('system-ipv4').textContent = sel.selectedOptions[0].dataset.address; });
    });
})();
