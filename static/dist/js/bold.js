// the dark shell with its page transitions, in the head so it runs before the first paint
(function () {
    const root = document.documentElement;
    root.classList.add('op-bold');

    // the object drawn on the header of a page, one for every section
    const path = location.pathname;
    const art = [[/^\/(backups|user\/import)/, 'backups'], [/^\/(plans|features|reseller\/plans|reseller_plans)/, 'hosting-plans'], [/^\/domains/, 'domains'], [/^\/websites/, 'websites'], [/^\/databases/, 'databases'], [/^\/emails/, 'emails'], [/^\/services/, 'services'], [/^\/security/, 'security'], [/^\/settings/, 'settings'], [/^\/notifications/, 'notifications'], [/^\/license/, 'license'], [/^\/(server|terminal|tasks|dashboard|summary)/, 'server']].find(a => a[0].test(path))?.[1] || 'accounts';
    // the drawing is kept for the tab, so the header is complete in its first frame and doesn't blink from page to page
    const version = document.currentScript?.src.split('?')[1] || '', keep = 'op-art:' + version + ':', toneOf = 'op-tone:' + path;
    const store = { get: k => { try { return sessionStorage.getItem(k); } catch { return null; } }, set: (k, v) => { try { sessionStorage.setItem(k, v); } catch { /* full or off */ } } };
    async function drawArt(tone) {
        const name = art + tone, file = `/static/dist/img/art/${name}.svg`, saved = store.get(keep + name);
        if (saved) return root.style.setProperty('--art', saved);
        // the first time it's put on the page when it's loaded, the one that is there stays until then
        if (!root.style.getPropertyValue('--art')) root.style.setProperty('--art', `url(${file})`);
        try {
            // after the page, asked at the same time as the picture itself it never answered
            if (document.readyState !== 'complete') await new Promise(done => addEventListener('load', done, { once: true }));
            const res = await fetch(file, { cache: 'no-store' });
            if (!res.ok) return;
            const image = `url("data:image/svg+xml,${encodeURIComponent(await res.text()).replace(/'/g, '%27')}")`;
            store.set(keep + name, image);
            if (drawn === tone) root.style.setProperty('--art', image);
        } catch { /* the address above is enough */ }
    }
    let drawn = store.get(toneOf) || '';
    drawArt(drawn);
    const calm = matchMedia('(prefers-reduced-motion: reduce)');

    // empty tables and links that leave the panel get a class from here: as :has() rules in the styles every change
    // on a page with a long table made the browser work out the whole page again, 440 ms instead of 2
    const classes = () => {
        for (const t of document.querySelectorAll('main table')) {
            const rows = [...t.tBodies].flatMap(b => [...b.rows]);
            t.classList.toggle('op-none', rows.some(r => r.cells.length === 1 && r.cells[0].hasAttribute('colspan')) && !rows.some(r => r.cells.length > 1));
        }
        for (const b of document.querySelectorAll('main section > .gap-x-14')) { const p = b.parentElement.parentElement; if (/space-y-/.test(p.className)) p.classList.add('op-secs'); }
        for (const b of document.querySelectorAll('.bulk-select-box')) b.closest('tr')?.classList.toggle('is-sel', b.checked);
        for (const a of document.querySelectorAll('main a[target=_blank]')) a.classList.toggle('op-ext', !a.querySelector('svg, img, .absolute') && !/after:/.test(a.className) && a.getAttribute('role') !== 'menuitem' && !a.closest('.op-news-list') && !a.closest('tr')?.querySelector('.pg-open'));
    };
    let soon = 0;
    const later = () => { if (!soon) soon = requestAnimationFrame(() => { soon = 0; classes(); }); };
    new MutationObserver(all => { if (all.some(m => m.addedNodes.length || m.removedNodes.length)) later(); }).observe(root, { childList: true, subtree: true });
    // a box can also be ticked by Select all or cleared from the bar
    ['change', 'click', 'keyup'].forEach(t => document.addEventListener(t, later));
    document.addEventListener('DOMContentLoaded', classes);

    // where the last click was, dialogs grow out of it, the keyboard opens them in the middle
    addEventListener('pointerdown', e => { root.style.setProperty('--cx', e.clientX + 'px'); root.style.setProperty('--cy', e.clientY + 'px'); }, true);
    addEventListener('keydown', () => { root.style.removeProperty('--cx'); root.style.removeProperty('--cy'); }, true);

    // names are only set while the page changes, a name makes a layer of its own
    const account = url => { try { return decodeURIComponent((new URL(url).pathname.match(/^\/users\/([^/]+)$/) || [])[1] || ''); } catch { return ''; } };
    const isList = url => { try { return new URL(url).pathname === '/users'; } catch { return false; } };
    const seen = el => { if (!el) return false; const r = el.getBoundingClientRect(); return r.width > 0 && r.bottom > 64 && r.top < innerHeight; };
    let named = [];
    function tag(el, name) { if (seen(el)) { el.style.viewTransitionName = name; named.push(el); } }
    function tagAll(user, list) {
        const row = list && [...document.querySelectorAll('#exiting_users a[data-open]')].find(a => account(a.href) === user)?.closest('tr');
        if (list && !row) return;
        const page = document.querySelector('main');
        if (!page) return;
        tag(list ? row.querySelector('a[data-open]') : page.querySelector('[data-account-name]'), 'op-name');
        for (const k of ['disk', 'inodes', 'cpu', 'ram']) tag(list ? row.querySelector('[data-use="' + k + '"] .op-bar') : page.querySelector('[data-ring="' + k + '"] svg'), 'op-' + k);
        root.classList.add('op-vt-ring');
    }
    const clear = () => { named.forEach(el => { el.style.viewTransitionName = ''; }); named = []; root.classList.remove('op-vt'); };
    const isLogin = url => /^\/(login|logout|reset_password)(\/|$)/.test(new URL(url).pathname);
    function name(here, there) {
        if (isLogin(here) || isLogin(there)) return; // login-move.js has a transition of its own
        root.classList.add('op-vt');
        if (isList(here) && account(there)) tagAll(account(there), true);
        else if (account(here) && isList(there)) tagAll(account(here), false);
    }
    // between the list and an account the first frame waits for the part that moves, any other page paints as before
    const came = window.navigation?.activation?.from?.url;
    if (came && !calm.matches && (isList(came) && account(location.href) || account(came) && isList(location.href))) {
        const wait = document.createElement('link');
        wait.rel = 'expect'; wait.href = '#op-moves'; wait.setAttribute('blocking', 'render');
        document.head.append(wait);
    }
    addEventListener('pageswap', e => { if (e.viewTransition && e.activation?.entry?.url) name(location.href, e.activation.entry.url); });
    addEventListener('pagereveal', e => {
        clear();
        if (!e.viewTransition) return;
        const from = window.navigation?.activation?.from?.url;
        if (calm.matches || !from) return e.viewTransition.skipTransition();
        name(location.href, from);
        root.classList.add('op-came');
        e.viewTransition.finished.then(clear, clear);
    });

    // a click anywhere in a row opens it, a domain opens its menu
    document.addEventListener('click', e => {
        const row = e.target.closest('table.op-rows tbody tr');
        if (!row || e.defaultPrevented || e.target.closest('a, button, input, select, textarea, label, form, .bulk-select-box, [role=switch]') || e.target.closest('td:has(.bulk-select-box)') || String(getSelection())) return;
        const link = row.querySelector('a[data-open]');
        if (link) return e.ctrlKey || e.metaKey ? open(link.href) : link.click();
        const menu = row.querySelector('.domain-menu-btn');
        if (menu) { e.stopPropagation(); menu.click(); }
    }, true);

    document.addEventListener('click', e => {
        const b = e.target.closest('#op-dock [data-dock]');
        if (!b) return;
        e.stopPropagation();
        if (b.dataset.dock === 'menu') toggleSidebar(); else dispatchEvent(new CustomEvent('op-search'));
    });

    document.addEventListener('DOMContentLoaded', () => {
        // the light of these two follows what the page says
        if (/^\/(services|security\/center)\/?$/.test(path)) {
            const main = document.querySelector('main'), bad = [...main.querySelectorAll('td .ring-inset[class*="bg-red-50"], .side-nav .side-count, .side-nav span')].some(e => /bg-red-50/.test(e.className) || e.textContent.trim() === 'At risk');
            const tone = bad ? '-bad' : main.querySelector('td .ring-inset[class*="bg-yellow-50"]') || [...main.querySelectorAll('.side-nav span')].some(e => e.textContent.trim() === 'Review') ? '-warn' : '';
            store.set(toneOf, tone);
            if (tone !== drawn) { drawn = tone; drawArt(tone); }
        }

        // a list that is wider than its place keeps the column with the actions in view
        const acts = t => { const h = t.tHead?.rows[0]?.lastElementChild; return h && (h.matches('.op-act') || /^\s*Actions?\s*$/.test(h.textContent) && !!t.tBodies[0]?.querySelector('tr>:last-child :is(a,button,form)')); };
        // a wide column would hide the rest of the list, on a phone most of all
        const fits = (t, el) => t.tHead.rows[0].lastElementChild.offsetWidth <= el.clientWidth * (el.clientWidth < 640 ? .2 : .3);
        const wide = t => { let el = t.parentElement; while (el && el.tagName !== 'MAIN' && !/auto|scroll/.test(getComputedStyle(el).overflowX)) el = el.parentElement; t.classList.toggle('op-pinned', !!el && el.tagName !== 'MAIN' && t.offsetWidth > el.clientWidth + 1 && fits(t, el)); };
        const sized = new ResizeObserver(list => list.forEach(e => (e.target._lists || [e.target]).forEach(wide)));
        const known = new WeakSet();
        const scan = () => document.querySelectorAll('main table').forEach(t => {
            if (known.has(t) || !acts(t)) return;
            known.add(t);
            t.classList.add('op-acted');
            sized.observe(t);
            const p = t.parentElement;
            (p._lists = p._lists || []).push(t);
            sized.observe(p);
        });
        scan();
        const main = document.querySelector('main');
        let later = 0;
        if (main) new MutationObserver(() => { later = later || requestAnimationFrame(() => { later = 0; scan(); }); }).observe(main, { childList: true, subtree: true });
    });
})();

// toasts are a stack: the newest in front, pointing at it lays all of them out
document.addEventListener('DOMContentLoaded', () => {
    const box = document.getElementById('toast-container');
    if (!box) return;
    const place = () => {
        let y = 0;
        [...box.children].reverse().forEach((el, i) => {
            el.style.setProperty('--i', Math.min(i, 3));
            el.style.setProperty('--y', y + 'px');
            el.style.zIndex = 99 - i;
            y += el.offsetHeight + 8;
            el.toggleAttribute('data-far', i > 2);
            el.toggleAttribute('data-over', i > 0 && y > innerHeight - 90);
        });
    };
    const sized = new ResizeObserver(place);
    new MutationObserver(list => { list.forEach(m => m.addedNodes.forEach(n => n.nodeType === 1 && sized.observe(n))); place(); }).observe(box, { childList: true });
    [...box.children].forEach(n => sized.observe(n));
});

// each pinned cell is a layer of its own, so the cells below would lie over an open menu
(() => {
    let over = null;
    const isOpen = cell => [...cell.querySelectorAll('[class*="z-50"],[role=menu],[data-popper-placement]')].some(m => m.offsetWidth);
    const check = cell => {
        if (over && (over !== cell || !isOpen(over))) { over.classList.remove('op-over'); over = null; }
        if (cell && cell.isConnected && getComputedStyle(cell).position === 'sticky' && isOpen(cell)) { cell.classList.add('op-over'); over = cell; }
    };
    ['click', 'keyup'].forEach(type => document.addEventListener(type, e => {
        const cell = e.target.closest?.('main td') || null;
        // the second look is for menus that fade out or open late
        setTimeout(check, 0, cell);
        setTimeout(check, 250, cell);
    }, true));
    // a scroll closes the menus too
    document.addEventListener('scroll', () => { if (over) [0, 250].forEach(ms => setTimeout(() => check(over), ms)); }, { capture: true, passive: true });
})();
