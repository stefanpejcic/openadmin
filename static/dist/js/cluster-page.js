// the multi-server page, the page of one server and the cluster part of the updates page
(function () {
    // opened right in the click, later the browser takes it for a popup
    document.addEventListener('click', function (e) {
        var open = e.target.closest('[data-ms-open]');
        if (open) {
            var tab = window.open('about:blank', '_blank');
            // the other server must not reach this page
            if (tab) { tab.opener = null; }
            clusterSwitchTo(open.getAttribute('data-ms-open'), '/dashboard', tab);
        }
        document.querySelectorAll('.ms-menu[open]').forEach(function (d) { if (!d.contains(e.target) || open) { d.open = false; } });
    });
    document.addEventListener('keydown', function (e) {
        var d = e.key === 'Escape' && document.querySelector('.ms-menu[open]');
        if (d) { d.open = false; d.querySelector('summary').focus(); }
    });

    var box = document.getElementById('ms-term');
    if (box) {
        var pw = box.querySelector('input'), err = box.querySelector('.ms-err'), to = '', next = '/terminal';
        var ask = function (btn) {
            to = btn.getAttribute('data-ms-term');
            box.querySelector('b').textContent = btn.getAttribute('data-name');
            pw.value = ''; err.hidden = true;
            box.showModal(); pw.focus();
        };
        document.addEventListener('click', function (e) {
            var btn = e.target.closest('[data-ms-term]');
            if (btn) { next = '/terminal'; ask(btn); }
            if (e.target === box || e.target.closest('#ms-term [data-close]')) { box.close(); }
        });
        box.querySelector('form').addEventListener('submit', function (e) {
            e.preventDefault();
            var say = function (text) { err.textContent = text; err.hidden = false; pw.value = ''; pw.focus(); };
            fetch('/_cluster/terminal', {
                method: 'POST', credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json', 'X-Cluster-Switch': '1' },
                body: JSON.stringify({ to: to, next: next, password: pw.value })
            }).then(function (r) {
                if (!r.ok) { return r.text().then(function (t) { say(t.trim() || 'Could not open the terminal.'); }); }
                return r.json().then(function (res) {
                    pw.value = ''; box.close();
                    var tab = window.open('about:blank', '_blank');
                    if (tab) { tab.opener = null; }
                    (tab || window).location.href = res.url;
                });
            }).catch(function () { say('Could not reach the server, try again.'); });
        });
        // the terminal page of a server sends its admin here
        if (location.hash.indexOf('#terminal') === 0) {
            var first = document.querySelector('[data-ms-term]');
            try { next = decodeURIComponent(location.hash.slice(10)) || next; } catch (e) { /* a broken link opens the plain terminal */ }
            history.replaceState(null, '', location.pathname);
            if (first) { ask(first); }
        }
    }

    var add = document.getElementById('ms-add');
    if (add) {
        var forms = add.querySelectorAll('form'), cmd = add.querySelector('#install_cmd'), wait = add.querySelector('.ms-wait'), had = null, servers = document.getElementById('ms-list');
        var ids = function () { return Array.prototype.map.call(document.querySelectorAll('#ms-list [data-ms-row]'), function (r) { return r.getAttribute('data-ms-row'); }); };
        var openAdd = function () { add.showModal(); add.querySelector('[name=ms-how]:checked').focus(); };
        document.addEventListener('click', function (e) {
            if (e.target.closest('[data-ms-add]')) { openAdd(); }
            if (e.target === add || e.target.closest('#ms-add [data-close]')) { add.close(); }
        });
        add.addEventListener('change', function (e) {
            if (e.target.name === 'ms-how') { forms.forEach(function (f) { f.hidden = f.getAttribute('data-how') !== e.target.value; }); }
        });
        add.querySelector('#add_url').addEventListener('input', function () {
            var there = add.querySelector('[data-there]'), to = '';
            try { var u = new URL(this.value.trim()); to = u.protocol === 'https:' && u.hostname.indexOf('.') > 0 ? u.origin + '/server/cluster' : ''; } catch (err) { /* still typing */ }
            there.textContent = '';
            var a = document.createElement(to ? 'a' : 'span');
            a.textContent = 'Dashboard > Multi-server';
            if (to) { a.href = to; a.target = '_blank'; a.rel = 'noopener noreferrer'; a.className = 'ms-up'; }
            there.appendChild(a);
        });
        add.querySelector('[data-copy]').addEventListener('click', function () {
            var b = this;
            copyToastText(cmd.value).then(function () { b.textContent = 'Copied'; setTimeout(function () { b.textContent = 'Copy'; }, 1500); });
        });
        forms.forEach(function (f) {
            f.addEventListener('submit', function (e) {
                e.preventDefault();
                var btn = f.querySelector('.ms-p'), err = f.querySelector('.ms-err'), fresh = f.getAttribute('data-how') === 'new';
                var say = function (text) { err.textContent = text.charAt(0).toUpperCase() + text.slice(1); err.hidden = false; btn.disabled = false; };
                btn.disabled = true; err.hidden = true;
                fetch(f.action, { method: 'POST', credentials: 'same-origin', headers: { 'X-Cluster-Dialog': '1' }, body: new URLSearchParams(new FormData(f)) }).then(function (r) {
                    return r.json().catch(function () { return { error: 'Something went wrong (HTTP ' + r.status + '), reload the page and try again.' }; });
                }).then(function (d) {
                    if (d.error) { say(d.error); return; }
                    if (!fresh) { location.reload(); return; }
                    cmd.value = 'bash <(curl -sSL https://openpanel.org) --key=YOUR_ENTERPRISE_KEY --join-cluster=' + d.code;
                    f.querySelector('[data-before]').hidden = true; f.querySelector('[data-after]').hidden = false;
                    btn.disabled = false; btn.classList.remove('ms-p'); btn.textContent = 'Generate another';
                    had = ids(); wait.removeAttribute('data-tone');
                    wait.querySelector('span').textContent = servers ? 'Waiting for the server. You can close this, it shows up in the list when it joins.' : 'Reload this page when the installation ends, the server is in the list then.';
                }).catch(function () { say('Could not reach the server, try again.'); });
            });
        });
        if (servers) { new MutationObserver(function () {
            var id = had && ids().filter(function (i) { return had.indexOf(i) < 0; })[0];
            if (!id) { return; }
            had = null; wait.setAttribute('data-tone', 'ok');
            wait.querySelector('span').textContent = document.querySelector('#ms-list [data-ms-row="' + id + '"] .ms-nm a').textContent + ' joined the cluster.';
        }).observe(servers, { childList: true }); }
        // other pages link here with #add
        if (location.hash === '#add') { history.replaceState(null, '', location.pathname); openAdd(); }
    }

    // the table scrolls sideways and would cut its menu off
    document.addEventListener('toggle', function (e) {
        var d = e.target;
        if (!d.open || !d.matches || !d.matches('.ms-tab .ms-menu')) { return; }
        var r = d.querySelector('summary').getBoundingClientRect(), menu = d.querySelector('div');
        menu.style.left = Math.max(8, r.right - menu.offsetWidth) + 'px';
        menu.style.top = (r.bottom + menu.offsetHeight + 12 > innerHeight ? r.top - menu.offsetHeight - 4 : r.bottom + 4) + 'px';
    }, true);
    window.addEventListener('scroll', function () { document.querySelectorAll('.ms-tab .ms-menu[open]').forEach(function (d) { d.open = false; }); }, true);

    function poll(url, ms, busy, done) {
        setInterval(function () {
            if (document.hidden || busy()) { return; }
            fetch(url(), { credentials: 'same-origin' }).then(function (r) {
                if (!r.ok || r.redirected) { throw new Error(r.status); }
                return r.text();
            }).then(function (html) { if (!busy()) { done(html); } }).catch(function () {});
        }, ms);
    }
    // some pages keep a closed dialog in the document
    function asking() {
        return Array.prototype.some.call(document.querySelectorAll('.ms-menu[open], dialog[open], [role=alertdialog], [role=dialog][aria-modal=true]'), function (d) { return d.getClientRects().length > 0; });
    }

    var list = document.getElementById('ms-list');
    if (list) {
        var run = document.getElementById('ms-run'), find = document.getElementById('ms-find');
        var picked = {}, filter = 'all', asked = '';
        var view = document.querySelector('[data-ms-view="table"]').getAttribute('aria-pressed') === 'true' ? 'table' : '';
        var apply = function () {
            var q = find.value.trim().toLowerCase(), shown = 0, n = 0;
            list.querySelectorAll('[data-ms-row]').forEach(function (row) {
                var id = row.getAttribute('data-ms-row'), tone = row.getAttribute('data-tone');
                var text = (row.getAttribute('data-find') + ' ' + ((window.msAccounts || {})[id] || []).join(' ')).toLowerCase();
                var ok = (!q || text.indexOf(q) >= 0) && (filter === 'all' || (filter === 'busy' ? tone === 'busy' : tone === 'bad' || tone === 'warn'));
                row.hidden = !ok;
                shown += ok;
                var box = row.querySelector('input[type=checkbox]');
                box.checked = !!picked[id] && !box.disabled;
                row.classList.toggle('is-on', box.checked);
                n += box.checked;
            });
            list.querySelector('.ms-empty').hidden = shown > 0;
            run.hidden = !n;
            run.querySelector('b').textContent = n + (n === 1 ? ' server selected' : ' servers selected');
            var c = list.querySelector('[data-ms-counts]');
            document.querySelectorAll('[data-ms-filter]').forEach(function (b) {
                b.querySelector('span').textContent = c.getAttribute('data-' + b.getAttribute('data-ms-filter'));
            });
        };
        var swap = function (html) {
            var at = document.activeElement, key = at && list.contains(at) && at.closest('[data-ms-row]');
            var id = key && key.getAttribute('data-ms-row'), i = key ? Array.prototype.indexOf.call(key.querySelectorAll('a,button,input,summary'), at) : -1;
            list.innerHTML = html;
            apply();
            if (i >= 0) {
                var row = list.querySelector('[data-ms-row="' + id + '"]'), el = row && row.querySelectorAll('a,button,input,summary')[i];
                if (el) { el.focus({ preventScroll: true }); }
            }
        };
        var url = function () { asked = view; return '/server/cluster/servers?view=' + (view || 'grid'); };
        list.addEventListener('change', function (e) {
            if (e.target.name === 'nodes') { picked[e.target.value] = e.target.checked; apply(); }
        });
        find.addEventListener('input', apply);
        document.querySelectorAll('[data-ms-filter]').forEach(function (b) {
            b.addEventListener('click', function () {
                filter = b.getAttribute('data-ms-filter');
                document.querySelectorAll('[data-ms-filter]').forEach(function (x) { x.setAttribute('aria-pressed', String(x === b)); });
                apply();
            });
        });
        document.querySelectorAll('[data-ms-view]').forEach(function (b) {
            b.addEventListener('click', function () {
                view = b.getAttribute('data-ms-view');
                document.querySelectorAll('[data-ms-view]').forEach(function (x) { x.setAttribute('aria-pressed', String(x === b)); });
                var want = view;
                fetch(url(), { credentials: 'same-origin' }).then(function (r) { return r.text(); }).then(function (html) { if (want === view) { swap(html); } });
                fetch('/ui/pref', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-CSRFToken': run.elements.csrf_token.value }, body: JSON.stringify({ key: 'cluster_view', value: view }) });
            });
        });
        run.querySelector('[data-ms-update]').addEventListener('click', function () {
            location.href = '/settings/updates?servers=' + Object.keys(picked).filter(function (k) { return picked[k]; }).join(',') + '#fleet';
        });
        apply();
        poll(url, 5000, asking, function (html) { if (asked === view) { swap(html); } });
    }

    var roll = document.getElementById('ms-rollout');
    if (roll && roll.querySelector('[data-rollout=run]')) {
        poll(function () { return '/settings/updates/fleet'; }, 4000, asking, function (html) {
            roll.innerHTML = html;
            if (!roll.querySelector('[data-rollout=run]')) { location.reload(); }
        });
    }
    var fleet = document.getElementById('ms-fleet');
    if (fleet) {
        // the smallest server that isn't the master is a good first one
        var rows = Array.prototype.slice.call(fleet.querySelectorAll('li'));
        var settle = function () {
            var on = rows.filter(function (r) { var c = r.querySelector('[type=checkbox]').checked; r.querySelector('[type=radio]').disabled = !c; return c; });
            if (!on.some(function (r) { return r.querySelector('[type=radio]').checked; })) {
                rows.forEach(function (r) { r.querySelector('[type=radio]').checked = false; });
                var best = on.slice().sort(function (a, b) {
                    var m = function (r) { return r.querySelector('[type=radio]').value === 'local' ? 1e9 : +r.getAttribute('data-users'); };
                    return m(a) - m(b);
                })[0];
                if (best) { best.querySelector('[type=radio]').checked = true; }
            }
            fleet.querySelector('button').disabled = !on.length;
        };
        fleet.addEventListener('change', settle);
        settle();
    }
})();
