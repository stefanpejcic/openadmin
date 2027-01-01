// loaded in <head> so the websocket wrapper is in place before any page script runs
(function () {
    var script = document.currentScript;
    var node = new URL(script.src).searchParams.get('node') || 'local';

    // tells the master which server this tab was opened on, it refuses a mismatch
    var NativeWS = window.WebSocket;
    window.WebSocket = function (url, protocols) {
        var u = new URL(url, location.href);
        u.searchParams.set('cluster_node', node);
        return protocols === undefined ? new NativeWS(u.toString()) : new NativeWS(u.toString(), protocols);
    };
    window.WebSocket.prototype = NativeWS.prototype;
    ['CONNECTING', 'OPEN', 'CLOSING', 'CLOSED'].forEach(function (k) { window.WebSocket[k] = NativeWS[k]; });

    var CHEVRON = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" width="16" height="16" fill="currentColor" aria-hidden="true"><path d="M5.2 7.2a.75.75 0 0 1 1.06.04L10 11.1l3.74-3.86a.75.75 0 1 1 1.08 1.04l-4.28 4.42a.75.75 0 0 1-1.08 0L5.16 8.28a.75.75 0 0 1 .04-1.08z"/></svg>';

    function css(el, styles) {
        Object.keys(styles).forEach(function (k) { el.style[k] = styles[k]; });
        return el;
    }

    function switchTo(id, next) {
        return fetch('/_cluster/switch', {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', 'X-Cluster-Switch': '1' },
            body: JSON.stringify({ to: id })
        }).then(function (r) {
            if (!r.ok) { throw new Error('switch failed'); }
            return typeof next === 'function' ? next() : next;
        }).then(function (url) {
            var here = location.pathname + location.search;
            url = url || '/dashboard';
            location.href = url;
            // same address with a #tab only scrolls, the page has to load again from the other server
            if (url.indexOf('#') !== -1 && url.split('#')[0] === here) { location.reload(); }
        }).catch(function () { alert('Could not switch server.'); });
    }

    window.clusterSwitchTo = switchTo;

    // the page that is open now, on the server just switched to: without its filters if it refuses them, the dashboard if it doesn't have the page
    function samePage() {
        function has(url) {
            return fetch(url, { credentials: 'same-origin', headers: { Accept: 'text/html' } }).then(function (r) {
                return r.ok && new URL(r.url, location.href).pathname !== '/login';
            }).catch(function () { return false; });
        }
        var path = location.pathname, full = path + location.search;
        return has(full).then(function (ok) {
            if (ok) { return full + location.hash; }
            if (full === path) { return '/dashboard'; }
            return has(path).then(function (ok) { return ok ? path : '/dashboard'; });
        });
    }

    // the search box lists users of every server as "name (server)", this opens one on its own server
    window.clusterGo = function (serverName, path) {
        fetch('/_cluster/state', { credentials: 'same-origin' }).then(function (r) { return r.json(); }).then(function (st) {
            var s = (st.servers || []).filter(function (x) { return x.name === serverName; })[0];
            if (!s || s.id === st.active) { location.href = path; return; }
            switchTo(s.id, path);
        }).catch(function () { location.href = path; });
    };

    // a dot like in the servers table: green is fine, red is down, gray paused or unknown
    var DOTS = { ok: ['#34d399', 'Healthy'], bad: ['#f87171', 'Down'], off: ['#737373', 'Paused'] };
    function statusDot(level) {
        var dot = css(document.createElement('span'), { flex: 'none', width: '.5rem', height: '.5rem', borderRadius: '9999px', background: DOTS[level][0] });
        dot.setAttribute('role', 'img');
        dot.setAttribute('aria-label', DOTS[level][1]);
        dot.title = DOTS[level][1];
        return dot;
    }

    // what the server runs, one we have no picture for or an older version gets a plain server
    function osLogo(name, src) {
        var box = css(document.createElement('span'), { flex: 'none', display: 'flex', width: '18px', height: '18px', color: '#a3a3a3' });
        if (src) {
            var img = css(document.createElement('img'), { width: '18px', height: '18px' });
            img.src = src;
            // its dark red is hard to see on the dark menu
            if (/debian/.test(src)) { img.style.filter = 'brightness(1.9)'; }
            img.alt = name;
            img.title = name;
            box.appendChild(img);
        } else {
            box.innerHTML = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" aria-hidden="true"><path d="M4 4.5h16v6H4zM4 13.5h16v6H4zM7.5 7.5h.01M7.5 16.5h.01"/></svg>';
            if (name) { box.title = name; }
        }
        return box;
    }

    function statusLevel(s) {
        if (s.paused) { return 'off'; }
        // same as the servers table: offline or a core service down is red
        if (s.online === false || s.down) { return 'bad'; }
        return s.online === true || s.id === 'local' ? 'ok' : 'off';
    }

    function menuItem(label, onClick, opts) {
        opts = opts || {};
        var item = css(document.createElement('button'), {
            display: 'flex', alignItems: 'center', gap: '.75rem', width: '100%', padding: '.5rem .75rem', border: '0', borderRadius: '.625rem', background: 'transparent',
            textAlign: 'left', cursor: 'pointer', fontSize: '13px', lineHeight: '1.4', color: '#ededed', fontWeight: opts.active ? '600' : '500'
        });
        item.type = 'button';
        item.setAttribute('role', 'menuitem');
        if (opts.level) {
            item.appendChild(statusDot(opts.level));
        } else if (opts.color) {
            item.appendChild(css(document.createElement('span'), { flex: 'none', width: '.5rem', height: '.5rem', borderRadius: '9999px', background: opts.color }));
        }
        if (opts.level) { item.appendChild(osLogo(opts.os, opts.logo)); }
        if (opts.paused) {
            item.style.cursor = 'default';
            item.disabled = true;
            item.title = 'Paused, resume it under Manage servers';
        }
        var text = css(document.createElement('span'), { flex: '1', minWidth: '0' });
        var name = css(document.createElement('span'), { display: 'block', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' });
        name.textContent = label;
        text.appendChild(name);
        if (opts.sub) {
            var sub = css(document.createElement('span'), { display: 'block', fontSize: '12px', fontWeight: '400', color: '#a3a3a3', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' });
            sub.textContent = opts.sub;
            text.appendChild(sub);
        }
        item.appendChild(text);
        if (opts.active) {
            var check = css(document.createElement('span'), { flex: 'none', display: 'flex', color: '#a3a3a3' });
            check.innerHTML = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>';
            item.setAttribute('aria-current', 'true');
            item.appendChild(check);
        }
        item.addEventListener('mouseenter', function () { if (!item.disabled) { item.style.background = 'rgb(255 255 255/.06)'; } });
        item.addEventListener('mouseleave', function () { item.style.background = 'transparent'; });
        item.addEventListener('click', onClick);
        return item;
    }

    function buildMenu(state) {
        // fixed and on body because the sidebar header clips its overflow
        var menu = css(document.createElement('div'), {
            position: 'fixed', zIndex: '100', minWidth: '17rem', maxWidth: '22rem', maxHeight: '70vh', overflowY: 'auto', padding: '.375rem', borderRadius: '1rem',
            background: '#202020', border: '0', boxShadow: '0 0 0 1px rgb(255 255 255/.1),0 24px 60px -12px rgb(0 0 0/.75)', display: 'none'
        });
        menu.id = 'cluster-menu';
        menu.setAttribute('role', 'menu');
        state.servers.forEach(function (s) {
            var sub = s.address || '';
            if (s.id === 'local') { sub += ' · master'; }
            if (s.paused) { sub += ' · paused'; } else if (s.online === false) { sub += ' · offline'; } else if (s.down) { sub += ' · service down'; }
            if (s.unread) { sub += ' · ' + s.unread + ' unread'; }
            menu.appendChild(menuItem(s.name, function () {
                if (s.id === state.active) { closeMenu(menu); return; }
                switchTo(s.id, samePage);
            }, { active: s.id === state.active, level: statusLevel(s), os: s.os || '', logo: s.logo, sub: sub, paused: s.paused }));
        });
        menu.appendChild(css(document.createElement('div'), { height: '1px', margin: '.375rem .75rem', background: 'rgb(255 255 255/.1)' }));
        if (state.unsynced > 0) {
            menu.appendChild(menuItem(state.unsynced + ' unsynced setting(s)', function () { switchTo('local', '/server/cluster#sync'); }, { color: '#d97706' }));
        }
        menu.appendChild(menuItem('Manage servers', function () { switchTo('local', '/server/cluster'); }));
        document.body.appendChild(menu);
        return menu;
    }

    function closeMenu(menu) { menu.style.display = 'none'; }

    function openMenu(menu, anchor) {
        var box = anchor.getBoundingClientRect();
        menu.style.display = 'block';
        menu.style.top = (box.bottom + 6) + 'px';
        menu.style.left = Math.max(8, box.left) + 'px';
    }

    function bindToggle(trigger, menu) {
        trigger.setAttribute('aria-haspopup', 'menu');
        trigger.addEventListener('click', function (e) {
            e.preventDefault();
            e.stopPropagation();
            if (menu.style.display === 'none') { openMenu(menu, trigger); } else { closeMenu(menu); }
        });
        document.addEventListener('click', function (e) {
            if (!menu.contains(e.target)) { closeMenu(menu); }
        });
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape') { closeMenu(menu); }
        });
    }

    // the sidebar header becomes the switcher, so the server you're on is always named in the same spot
    function renderInSidebar(state, current, menu) {
        var host = document.getElementById('hostname');
        var row = host && host.closest('[data-sidebar="header"] > div');
        if (!row) { return false; }
        var remote = state.active !== 'local';
        host.textContent = current.name;
        css(row, { cursor: 'pointer', borderRadius: '.375rem', width: '100%' });
        row.setAttribute('title', 'Switch server');
        var label = host.closest('div');
        css(label, { flex: '1', minWidth: '0', overflow: 'hidden' });
        css(host, { display: 'block', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' });
        if (remote) {
            var sub = label.querySelector('span.block.text-xs');
            if (sub) {
                sub.textContent = 'Remote · ' + (current.address || '');
                css(sub, { color: '#d97706', fontWeight: '500' });
            }
        }
        var chevron = css(document.createElement('span'), { flex: 'none', display: 'flex', color: '#a3a3a3' });
        chevron.innerHTML = CHEVRON;
        chevron.id = 'cluster-chevron';
        row.appendChild(chevron);
        if (state.unsynced > 0) {
            chevron.appendChild(css(document.createElement('span'), { width: '.45rem', height: '.45rem', borderRadius: '9999px', background: '#d97706', alignSelf: 'center' }));
        }
        // the closed sidebar has room only for the logo, the arrow goes on its corner
        var style = document.createElement('style');
        style.textContent = '@media (min-width:768px){' +
            'html:not(.sidebar-open) #sidebar [data-sidebar="header"]>div{position:relative;width:2.25rem!important;padding:.25rem;margin-inline:auto;gap:0}' +
            'html:not(.sidebar-open) #cluster-chevron{position:absolute;right:-.25rem;bottom:-.125rem;padding:1px;border-radius:9999px;opacity:1!important;color:var(--color-gray-700);background:var(--color-gray-50);box-shadow:0 0 0 1px var(--color-gray-300)}' +
            'html:not(.sidebar-open) #sidebar.dark #cluster-chevron,html.dark:not(.sidebar-open) #cluster-chevron{color:var(--color-gray-300);background:var(--color-gray-950);box-shadow:0 0 0 1px var(--color-gray-700)}' +
            'html:not(.sidebar-open) #cluster-chevron svg{width:12px;height:12px}' +
            'html:not(.sidebar-open) #cluster-chevron>span{position:absolute;right:-.125rem;top:-1.5rem}}';
        document.head.appendChild(style);
        bindToggle(row, menu);
        return true;
    }

    // pages without the sidebar, like the "server is down" one, still need a way out
    function renderStandalone(current, menu) {
        var btn = css(document.createElement('button'), {
            display: 'inline-flex', alignItems: 'center', gap: '.4rem', margin: '1rem', padding: '.4rem .75rem', border: '1px solid #d1d5db',
            borderRadius: '.375rem', background: '#fff', color: '#111827', cursor: 'pointer', fontSize: '13px'
        });
        btn.type = 'button';
        btn.textContent = current.name;
        var chevron = css(document.createElement('span'), { display: 'flex' });
        chevron.innerHTML = CHEVRON;
        btn.appendChild(chevron);
        document.body.insertBefore(btn, document.body.firstChild);
        bindToggle(btn, menu);
    }

    // results from every server under the regular search box, opening one switches to its server
    function bindSearch() {
        var input = document.getElementById('searchInput');
        var list = document.getElementById('filteredDropdown');
        if (!input || !list) { return; }
        var timer, seq = 0;
        function clear() { list.querySelectorAll('.cluster-hit').forEach(function (el) { el.remove(); }); }
        input.addEventListener('input', function () {
            clearTimeout(timer);
            var q = input.value.trim();
            var mine = ++seq;
            clear();
            if (q.length < 2) { return; }
            timer = setTimeout(function () {
                fetch('/_cluster/search?q=' + encodeURIComponent(q), { credentials: 'same-origin' })
                    .then(function (r) { return r.ok ? r.json() : []; })
                    .then(function (hits) {
                        if (mine !== seq) { return; }
                        clear();
                        hits.forEach(function (h) {
                            if (h.kind === 'account') {
                                // this server's accounts are in the box's own list already, they just get the server name too
                                if (h.server !== 'local') { list.appendChild(accountHit(h)); return; }
                                var own = list.querySelector('a[href="' + h.link + '"] span.text-sm');
                                if (own && !own.querySelector('.cluster-server')) {
                                    var where = css(document.createElement('span'), { display: 'block', fontSize: '11px', color: '#6b7280' });
                                    where.className = 'cluster-server';
                                    where.textContent = h.name;
                                    own.appendChild(where);
                                }
                                return;
                            }
                            var li = document.createElement('li');
                            li.className = 'cluster-hit p-1 border-b border-gray-200 dark:border-gray-800';
                            var a = css(document.createElement('a'), { display: 'block', fontSize: '13px', cursor: 'pointer' });
                            a.href = h.link;
                            a.textContent = h.label;
                            var sub = css(document.createElement('span'), { display: 'block', fontSize: '11px', color: '#6b7280' });
                            sub.textContent = h.kind + ' on ' + h.name;
                            a.appendChild(sub);
                            a.addEventListener('click', function (e) {
                                e.preventDefault();
                                switchTo(h.server, h.link);
                            });
                            li.appendChild(a);
                            list.appendChild(li);
                        });
                        if (hits.length) { list.style.display = ''; }
                    }).catch(function () {});
            }, 450);
        });
    }

    // same icons as the search box's own user rows in the layout
    var PERSON_ICON = "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"22\" height=\"22\" fill=\"currentColor\" class=\"bi bi-person-fill\" viewBox=\"0 0 16 16\"><path d=\"M3 14s-1 0-1-1 1-4 6-4 6 3 6 4-1 1-1 1zm5-6a3 3 0 1 0 0-6 3 3 0 0 0 0 6\"/></svg>";
    var LOGIN_CLASS = "relative inline-flex items-center justify-center rounded border p-1 text-center text-sm font-medium shadow-sm transition-all duration-100 ease-in-out cursor-pointer outline outline-offset-2 outline-0 focus-visible:outline-2 outline-blue-500 dark:outline-blue-500 dark:border-gray-800 dark:text-gray-50 dark:bg-gray-950 dark:hover:bg-gray-900/60 disabled:text-gray-400 disabled:dark:text-gray-600 sm:w-fit border-black bg-black text-white hover:bg-gray-800 sm:mt-0";
    var LOGIN_ICON = "<svg version=\"1.0\" style=\"vertical-align:middle;\" xmlns=\"http://www.w3.org/2000/svg\" width=\"16\" height=\"18\" viewBox=\"0 0 213 215\" preserveAspectRatio=\"xMidYMid meet\"><g transform=\"translate(0,215) scale(0.1,-0.1)\" fill=\"currentColor\" stroke=\"none\"><path d=\"M990 2071 c-39 -13 -141 -66 -248 -129 -53 -32 -176 -103 -272 -158 -206 -117 -276 -177 -306 -264 -17 -50 -19 -88 -19 -460 0 -476 0 -474 94 -568 55 -56 124 -98 604 -369 169 -95 256 -104 384 -37 104 54 532 303 608 353 76 50 126 113 147 184 8 30 12 160 12 447 0 395 -1 406 -22 461 -34 85 -98 138 -317 264 -104 59 -237 136 -295 170 -153 90 -194 107 -275 111 -38 2 -81 0 -95 -5z m205 -561 c66 -38 166 -95 223 -127 l102 -58 0 -262 c0 -262 0 -263 -22 -276 -13 -8 -52 -31 -88 -51 -36 -21 -126 -72 -200 -115 l-135 -78 -3 261 -3 261 -166 95 c-91 52 -190 109 -219 125 -30 17 -52 34 -51 39 3 9 424 256 437 255 3 0 59 -31 125 -69z\"/></g></svg>";

    // an account of another server looks like the box's own user rows, with the server under the name
    function accountHit(h) {
        var user = h.link.replace(/^\/users\//, '');
        var li = document.createElement('li');
        li.className = 'cluster-hit dropdown-item';
        var row = css(document.createElement('div'), { display: 'flex', alignItems: 'center', justifyContent: 'space-between', width: '100%' });
        var a = css(document.createElement('a'), { display: 'flex', alignItems: 'center', gap: '.5rem', cursor: 'pointer' });
        a.href = h.link;
        a.insertAdjacentHTML('afterbegin', PERSON_ICON);
        var text = document.createElement('span');
        text.className = 'text-sm';
        text.textContent = user;
        var sub = css(document.createElement('span'), { display: 'block', fontSize: '11px', color: '#6b7280' });
        sub.textContent = h.name;
        text.appendChild(sub);
        a.appendChild(text);
        a.addEventListener('click', function (e) { e.preventDefault(); switchTo(h.server, h.link); });
        row.appendChild(a);
        var login = document.createElement('a');
        login.className = LOGIN_CLASS;
        login.innerHTML = LOGIN_ICON;
        login.href = '/login/token/' + user;
        login.title = 'Login as ' + user + ' into OpenPanel';
        login.addEventListener('click', function (e) { e.preventDefault(); switchTo(h.server, '/login/token/' + user); });
        row.appendChild(login);
        li.appendChild(row);
        return li;
    }

    // the page's own sort links and search don't know about ?server=, keep it across them
    function keepServerFilter() {
        var only = new URLSearchParams(location.search).get('server');
        var main = document.getElementById('no_margin_for_iframe');
        if (!only || !main) { return; }
        main.querySelectorAll('a[href]').forEach(function (a) {
            var u = new URL(a.href, location.href);
            if (u.origin === location.origin && u.pathname === location.pathname && !u.searchParams.has('server')) {
                u.searchParams.set('server', only);
                a.setAttribute('href', u.pathname + u.search);
            }
        });
        document.querySelectorAll('form').forEach(function (f) {
            if ((f.getAttribute('method') || 'get').toLowerCase() !== 'get' || f.closest('#sidebar')) { return; }
            var hidden = document.createElement('input');
            hidden.type = 'hidden';
            hidden.name = 'server';
            hidden.value = only;
            f.appendChild(hidden);
        });
    }

    // the add form's domain can live on another server, the form then posts there with that server's token
    function bindEmailForm() {
        var form = document.querySelector('form[action="/emails/new"]');
        if (!form) { return; }
        form.addEventListener('submit', function () {
            var sel = form.querySelector('select[name="domain"]');
            var opt = sel && sel.selectedOptions[0];
            if (opt && opt.dataset.action) {
                form.setAttribute('action', opt.dataset.action);
                form.querySelector('input[name="csrf_token"]').value = opt.dataset.token;
            }
        }, true);
    }

    function closeDropdownsOnClickAway() {
        document.addEventListener('click', function (e) {
            document.querySelectorAll('details.cluster-dd[open]').forEach(function (d) {
                if (!d.contains(e.target)) { d.removeAttribute('open'); }
            });
        });
    }

    // the box only counts for what's submitted from this page, the master replays those posts on the other servers
    function bindApplyAll() {
        function save(on) {
            document.cookie = 'cluster_apply_all=' + (on ? '1; max-age=600' : '; max-age=0') + '; path=/; SameSite=Strict; Secure';
        }
        var boxes = document.querySelectorAll('.cluster-apply-all');
        save(boxes.length > 0 && boxes[0].checked);
        boxes.forEach(function (box) {
            box.addEventListener('change', function () { save(box.checked); });
        });
        // a box inside a form only speaks for that form, the page's other forms stay on this server
        if (document.querySelector('form .cluster-apply-all')) {
            document.addEventListener('submit', function (e) {
                var own = e.target.querySelector('.cluster-apply-all');
                save(!!own && own.checked);
            }, true);
        }
    }

    // notices are the messages at the bottom right, the same one at most once a day
    function notice(key, type, text, more) {
        if (key) {
            try {
                if (Date.now() - localStorage.getItem('op-notice-' + key) < 864e5) { return; }
                localStorage.setItem('op-notice-' + key, Date.now());
            } catch (e) { /* no storage, show it */ }
        }
        if (typeof showToast === 'function') { showToast(text, type, type !== 'success', false, '', more); }
    }

    function showApplied(state) {
        if (state.applied && state.applied.length) {
            var bad = state.applied.filter(function (a) { return !a.ok; });
            var lines = state.applied.map(function (a) { return a.server + ': ' + (a.note || (a.ok ? 'applied' : 'failed, ' + a.error)); });
            notice('', bad.length ? 'error' : 'success', lines.join(' · '), { title: bad.length ? 'Not applied on every server' : 'Applied on the other servers' });
        }
        if (state.apply_pending) {
            setTimeout(function () {
                fetch('/_cluster/state', { credentials: 'same-origin' }).then(function (r) { return r.ok ? r.json() : null; }).then(function (next) { if (next) { showApplied(next); } }).catch(function () {});
            }, 2000);
        }
    }

    function postMove(path, body) {
        return fetch('/_cluster/move' + path, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', 'X-Cluster-Switch': '1' },
            body: JSON.stringify(body)
        });
    }

    // asks the servers if the account fits and works there, go gets the accepted warnings
    function checkMove(body, box, btn, go) {
        var run = box.moveRun = (box.moveRun || 0) + 1;
        function stale() { return box.moveRun !== run; }
        function done(text) { btn.disabled = false; box.textContent = text; }
        function list(items, color) {
            var ul = css(document.createElement('ul'), { listStyle: 'disc', paddingLeft: '1.25rem', color: color });
            items.forEach(function (i) {
                var li = document.createElement('li');
                li.textContent = i.text;
                ul.appendChild(li);
            });
            box.appendChild(ul);
        }
        function ask() {
            postMove('/check', body).then(function (r) {
                if (stale()) { return; }
                if (!r.ok) { return r.text().then(done); }
                return r.json().then(function (c) {
                    if (stale()) { return; }
                    if (c.pending) { setTimeout(function () { if (!stale()) { ask(); } }, 2000); return; }
                    done('');
                    if (c.blockers.length) {
                        box.textContent = "This account can't be moved there:";
                        list(c.blockers.concat(c.warnings), '#dc2626');
                        return;
                    }
                    if (!c.warnings.length) { go([]); return; }
                    box.textContent = 'Check this before moving:';
                    list(c.warnings, '#b45309');
                    var yes = document.createElement('button');
                    yes.type = 'button';
                    yes.className = 'cluster-move-anyway mt-3 inline-flex cursor-pointer items-center rounded-md border border-transparent bg-red-600 px-3 py-2 text-sm font-medium text-white hover:bg-red-700';
                    yes.textContent = 'Move anyway';
                    yes.addEventListener('click', function () { yes.disabled = true; go(c.warnings.map(function (w) { return w.code; })); });
                    box.appendChild(yes);
                });
            }).catch(function () { if (!stale()) { done('Could not check the servers.'); } });
        }
        btn.disabled = true;
        box.textContent = 'Checking disk space and services...';
        ask();
    }

    function resetMoveCheck(box, btn) {
        box.moveRun = (box.moveRun || 0) + 1;
        box.textContent = '';
        btn.disabled = false;
    }

    // without this the server still refuses a move with warnings, it only can't be accepted from the form
    function bindMoveForm() {
        var form = document.querySelector('form[action="/server/cluster/move"]');
        if (!form) { return; }
        var btn = form.querySelector('button[type="submit"]');
        var box = document.createElement('div');
        box.id = 'cluster-move-check';
        box.className = 'text-sm sm:col-span-3';
        box.setAttribute('role', 'status');
        form.appendChild(box);
        form.addEventListener('change', function () { resetMoveCheck(box, btn); });
        form.addEventListener('submit', function (e) {
            e.preventDefault();
            var d = new FormData(form);
            checkMove({ account: d.get('account'), from: d.get('from'), to: d.get('to'), reseller: d.get('reseller') }, box, btn, function (accept) {
                var hidden = document.createElement('input');
                hidden.type = 'hidden';
                hidden.name = 'accept';
                hidden.value = accept.join(',');
                form.appendChild(hidden);
                form.submit();
            });
        });
    }

    // a member as destination hides the ssh fields, the move itself runs from the master
    function bindTransferPicker() {
        var box = document.getElementById('cluster-transfer');
        if (!box) { return; }
        var select = document.getElementById('cluster-transfer-to');
        var member = document.getElementById('cluster-transfer-member');
        var result = document.getElementById('cluster-transfer-result');
        select.addEventListener('change', function () {
            member.style.display = select.value ? '' : 'none';
            Array.prototype.forEach.call(box.parentElement.children, function (el) {
                if (el !== box) { el.style.display = select.value ? 'none' : ''; }
            });
        });
        var start = document.getElementById('cluster-transfer-start');
        member.addEventListener('change', function () { resetMoveCheck(result, start); });
        select.addEventListener('change', function () { resetMoveCheck(result, start); });
        start.addEventListener('click', function () {
            var body = { account: box.dataset.account, from: box.dataset.from, to: select.value, live: document.getElementById('cluster-transfer-live').checked, reseller: document.getElementById('cluster-transfer-reseller').value };
            checkMove(body, result, start, function (accept) {
                body.accept = accept;
                start.disabled = true;
                result.textContent = 'Starting...';
                postMove('', body).then(function (r) {
                    if (r.ok) {
                        result.textContent = 'Move started, follow it under Manage servers.';
                        return;
                    }
                    return r.text().then(function (t) { result.textContent = t; });
                }).catch(function () { result.textContent = 'Could not start the move.'; }).then(function () { start.disabled = false; });
            });
        });
    }

    // a page's "..." menu is one element filled in from the row that opened it, for another server's row its actions must go there
    function bindRowMenus() {
        var lastBtn = null;
        ['mouseover', 'click'].forEach(function (type) {
            document.addEventListener(type, function (e) {
                var btn = e.target.closest && e.target.closest('[class*="-menu-btn"]');
                if (btn) { lastBtn = btn; }
            }, true);
        });
        function remoteNode(target) {
            var menu = target.closest && target.closest('[id$="-menu"][role="menu"]');
            return menu && lastBtn && lastBtn.dataset.clusterNode ? lastBtn.dataset.clusterNode : '';
        }
        document.addEventListener('click', function (e) {
            var node = remoteNode(e.target);
            if (!node) { return; }
            var link = e.target.closest('a[href]');
            var action = e.target.closest('[data-action]');
            if (link && link.getAttribute('href').charAt(0) === '/') {
                e.preventDefault();
                e.stopImmediatePropagation();
                switchTo(node, link.getAttribute('href'));
            } else if (action) {
                // these open a confirm dialog of the page, that dialog lives on the row's server
                e.preventDefault();
                e.stopImmediatePropagation();
                switchTo(node, location.pathname + location.search);
            }
        }, true);
        document.addEventListener('submit', function (e) {
            var node = remoteNode(e.target);
            if (!node) { return; }
            e.preventDefault();
            e.stopImmediatePropagation();
            var meta = document.querySelector('meta[name="csrf-token"]');
            fetch('/_cluster/n/' + encodeURIComponent(node) + e.target.getAttribute('action'), {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-CSRFToken': meta ? meta.content : '' },
                body: new URLSearchParams(new FormData(e.target))
            }).then(function () { location.reload(); }).catch(function () { alert('Could not reach that server.'); });
        }, true);
    }

    function render(state) {
        bindSearch();
        bindRowMenus();
        bindTransferPicker();
        bindMoveForm();
        bindApplyAll();
        showApplied(state);
        bindEmailForm();
        closeDropdownsOnClickAway();
        keepServerFilter();
        var current = state.servers.find(function (s) { return s.id === state.active; }) || state.servers[0];
        var menu = buildMenu(state);
        if (!renderInSidebar(state, current, menu)) { renderStandalone(current, menu); }

        if (state.active === 'local' && state.unsynced > 0 && location.pathname.indexOf('/settings/') === 0) {
            notice('unsynced-' + state.unsynced, 'warning', state.unsynced + (state.unsynced === 1 ? ' setting' : ' settings') + ' changed on the master since the last sync.', { title: 'Other servers are not up to date', link: { href: '/server/cluster#sync', text: 'Review and sync' } });
        }
    }

    document.addEventListener('DOMContentLoaded', function () {
        // CSF, reports and other pages inside a page, the one around them has all this
        if (window.self !== window.top) { return; }
        document.querySelectorAll('[data-cluster-notice]').forEach(function (el) {
            notice(el.dataset.clusterNotice, 'warning', el.textContent, { title: el.dataset.title, link: { href: el.dataset.href, text: el.dataset.link } });
        });
        fetch('/_cluster/state', { credentials: 'same-origin' })
            .then(function (r) { return r.ok ? r.json() : null; })
            .then(function (state) { if (state && state.servers && state.servers.length) { render(state); } })
            .catch(function () {});
    });
})();
