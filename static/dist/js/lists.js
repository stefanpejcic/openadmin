// lists: table heads that stay in view, search and filters kept in the address

// the head of a long table stays under the top bar while the page scrolls
(function () {
    const seen = new WeakMap();
    const style = document.createElement('style');
    style.textContent = `
thead.op-head { position: sticky; top: var(--op-head-top, 0px); z-index: 5; }
thead.op-head th { background-color: var(--color-white); }
.dark thead.op-head th { background-color: var(--color-gray-950); }
thead.op-head.is-stuck th { box-shadow: inset 0 -1px var(--color-gray-200); }
.dark thead.op-head.is-stuck th { box-shadow: inset 0 -1px var(--color-gray-800); }
main:has([x-url]) [data-list-pager] form, main:has([data-list-pager]) [data-list-count] { display: none; }`;
    document.head.appendChild(style);

    // the boxes around the table that can scroll sideways, null when one of them scrolls by itself
    function boxes(table) {
        const list = [];
        for (let el = table.parentElement; el && el !== document.body; el = el.parentElement) {
            const css = getComputedStyle(el);
            if (/auto|scroll/.test(css.overflowX + css.overflowY)) {
                if (css.maxHeight !== 'none') return null;
                list.push(el);
            } else if (/hidden/.test(css.overflowX + css.overflowY)) {
                // clip cuts the same but doesn't hold the head back, a flex item needs its min-width said then
                el.style.overflow = 'clip';
                el.style.minWidth = '0';
            }
        }
        return list;
    }

    function fit(table) {
        const state = seen.get(table);
        if (!table.offsetWidth) return;
        if (state.boxes === undefined) {
            state.boxes = boxes(table);
            if (state.boxes) state.boxes.forEach(b => resized.observe(b));
        }
        if (!state.boxes) return;
        const fits = state.boxes.every(b => table.offsetWidth <= b.clientWidth + 1);
        state.boxes.forEach(b => { b.style.overflow = fits ? 'visible' : ''; });
        const had = table.tHead.classList.contains('op-head');
        table.tHead.classList.toggle('op-head', fits);
        // the observer reports a head only when it crosses the bar, a head that starts sticking there is asked for again
        if (fits !== had && stuck) { stuck.unobserve(table.tHead); stuck.observe(table.tHead); }
        if (!fits) table.tHead.classList.remove('is-stuck');
    }

    let all = [], stuck = null, top = -1;
    const resized = new ResizeObserver(() => all.forEach(fit));
    const measured = new ResizeObserver(() => place());

    const height = el => el && getComputedStyle(el).position === 'sticky' ? el.offsetHeight : 0;

    // heads stick below the header and below a bar of the page that stays in view too
    function place() {
        const bar = document.querySelector('[data-page-bar]');
        const now = height(document.getElementById('header')) + height(bar);
        if (now === top) return;
        top = now;
        const root = document.documentElement.style;
        root.setProperty('--page-bar', top + 'px');
        // rows show through the pixel a collapsed border leaves above the head, so it goes a bit under the bar
        root.setProperty('--op-head-top', top - 2 + 'px');
        if (stuck) stuck.disconnect();
        stuck = new IntersectionObserver(list => list.forEach(e => {
            const at = e.boundingClientRect.top;
            e.target.classList.toggle('is-stuck', e.target.classList.contains('op-head') && e.intersectionRatio < 1 && at <= top + 1);
        }), { rootMargin: `-${top + 1}px 0px 0px 0px`, threshold: [0, 1] });
        all.forEach(t => stuck.observe(t.tHead));
    }

    function scan() {
        place();
        all = all.filter(t => t.isConnected);
        document.querySelectorAll('main table').forEach(table => {
            if (seen.has(table) || !table.tHead || table.tHead.classList.contains('sticky') || table.closest('[role="dialog"], [role="alertdialog"], table table')) return;
            seen.set(table, {});
            all.push(table);
            resized.observe(table);
            stuck.observe(table.tHead);
            fit(table);
        });
    }

    document.addEventListener('DOMContentLoaded', () => {
        scan();
        document.querySelectorAll('#header, [data-page-bar]').forEach(el => measured.observe(el));
        addEventListener('resize', place);
        const main = document.querySelector('main');
        let later = null;
        // rows and tabs can bring a table in later
        if (main) new MutationObserver(list => {
            if (later || !list.some(m => [...m.addedNodes].some(n => n.nodeType === 1 && (n.matches('table') || n.querySelector('table'))))) return;
            later = requestAnimationFrame(() => { later = null; scan(); });
        }).observe(main, { childList: true, subtree: true });
    });
})();

// x-url="{ q: 'searchQuery' }" on an x-data element keeps those values in the address: 'path', { get, set }, null for a param another one replaces, false when sort links shouldn't take it
(function () {
    const keys = new Set();
    let pending = null;

    function flush() {
        if (!pending) return;
        const url = new URL(location.href);
        pending.forEach((value, key) => { if (value === null) url.searchParams.delete(key); else url.searchParams.set(key, value); });
        pending = null;
        if (url.href === location.href) return;
        history.replaceState(history.state, '', url);
        document.dispatchEvent(new Event('op-filter'));
    }

    function text(value) { return typeof value === 'boolean' ? (value ? '1' : '0') : Array.isArray(value) ? value.join(',') : String(value ?? ''); }

    function parse(raw, was) {
        if (typeof was === 'boolean') return raw === '1' ? true : raw === '0' ? false : undefined;
        if (Array.isArray(was)) return raw ? raw.split(',') : [];
        return raw;
    }

    // false when the select or the radios and checkboxes of this value don't have it
    function known(el, path, raw) {
        const inputs = [...el.querySelectorAll('select, input[type=radio], input[type=checkbox]')].filter(i => i.getAttribute('x-model') === path);
        if (!inputs.length || inputs.some(i => i.querySelector('template'))) return true;
        const values = inputs.flatMap(i => i.matches('select') ? [...i.options].map(o => o.value) : [i.value]);
        return raw.split(',').every(v => values.includes(v));
    }

    document.addEventListener('alpine:init', () => {
        Alpine.directive('url', (el, { expression }, { evaluate, effect }) => {
            const map = evaluate('(' + expression + ')'), data = Alpine.$data(el), params = new URLSearchParams(location.search);
            const replaced = Object.keys(map).filter(k => !map[k]), list = [];
            const usedOld = replaced.some(k => params.has(k));
            for (const [key, to] of Object.entries(map)) {
                if (to !== false) keys.add(key);
                if (!to) continue;
                const parts = typeof to === 'string' ? to.split('.') : null, last = parts?.at(-1);
                const owner = () => parts.slice(0, -1).reduce((o, p) => o[p], data);
                const get = parts ? () => owner()[last] : to.get, set = parts ? v => { owner()[last] = v; } : to.set;
                const was = get();
                // the page itself may have read the address already, then this isn't the default
                const item = { key, get, start: typeof was === 'string' && (usedOld || params.has(key)) && text(was) !== 'asc' ? '' : text(was) };
                list.push(item);
                if (!params.has(key)) continue;
                const raw = params.get(key), value = parse(raw, was);
                if (value === undefined) continue;
                if (!parts) item.later = () => set(value);
                else if (typeof was === 'boolean' || raw === '' || known(el, to, raw)) set(value);
            }
            // rows have to be there before a setter sorts them
            Alpine.nextTick(() => {
                list.forEach(i => i.later?.());
                let loaded = null;
                effect(() => {
                    const now = list.map(i => text(i.get()));
                    if (loaded === null) { loaded = now.join('\n'); return; }
                    if (loaded === now.join('\n') && !pending && !list.touched) return;
                    list.touched = true;
                    if (!pending) { pending = new Map(); setTimeout(flush, 150); }
                    list.forEach((i, n) => pending.set(i.key, now[n] === i.start ? null : now[n]));
                    replaced.forEach(k => pending.set(k, null));
                    // the page number belongs to the old search
                    if (new URLSearchParams(location.search).has('page')) pending.set('page', null);
                });
            });
        });
    });

    // sort links are written by the server, they take the filters of the moment along
    function carry(e) {
        flush();
        const a = e.target.closest?.('main thead a[href]');
        if (!a) return;
        const url = new URL(a.href), now = new URLSearchParams(location.search);
        if (url.origin !== location.origin || url.pathname !== location.pathname) return;
        keys.forEach(k => { if (now.has(k)) url.searchParams.set(k, now.get(k)); else url.searchParams.delete(k); });
        a.href = url;
    }
    ['pointerdown', 'click'].forEach(name => document.addEventListener(name, carry, true));
    window.addEventListener('pagehide', flush);
})();

// a list with more rows than the page has: its search and filters are in the address, so the page loads again and the server looks at every row
(function () {
    const box = () => [...document.querySelectorAll('main [x-url] input[type=search]')].find(i => /^(q|searchQuery)$/.test(i.getAttribute('x-model') || '')) || [...document.querySelectorAll('main input[type=search][name=q]')].find(asks);
    // a search the server does, in a form without a button of its own
    const asks = i => i.form && i.form.method === 'get' && !i.hasAttribute('x-model') && !i.closest('[data-list-pager]');
    let later = null, going = false;
    document.addEventListener('op-filter', () => {
        if (!document.querySelector('[data-list-pager]')) return;
        clearTimeout(later);
        later = setTimeout(() => {
            going = true;
            const url = new URL(location.href);
            url.searchParams.delete('page');
            history.replaceState(history.state, '', url);
            location.reload();
        }, 450);
    });
    document.addEventListener('input', e => {
        const input = e.target;
        if (e.isComposing || !input.matches('main input[type=search][name=q]') || !asks(input)) return;
        clearTimeout(later);
        later = setTimeout(() => {
            const url = new URL(input.form.action), was = new URLSearchParams(location.search);
            url.search = new URLSearchParams([...new FormData(input.form)].filter(([, v]) => v !== ''));
            if ((was.get('q') || '') === input.value.trim()) return;
            going = true;
            window.opSearching?.(input, new Promise(() => { }));
            location.replace(url);
        }, 450);
    });
    // what was typed while the page was loading isn't lost
    addEventListener('pagehide', () => {
        const input = box();
        if (going && input && document.activeElement === input) sessionStorage.setItem('op-typing', location.pathname + '\n' + input.value);
    });
    addEventListener('load', () => {
        const [path, ...rest] = (sessionStorage.getItem('op-typing') || '').split('\n'), input = box();
        sessionStorage.removeItem('op-typing');
        if (!input || path !== location.pathname) return;
        const value = rest.join('\n');
        input.focus({ preventScroll: true });
        if (input.value !== value) { input.value = value; input.dispatchEvent(new Event('input', { bubbles: true })); }
        input.setSelectionRange(value.length, value.length);
    });
})();

// a search or filter that leaves no row says so under the table, <table data-none="users"> turns it on
document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('main table[data-none]').forEach(table => {
        let note = null, last = -1, later = 0;
        const input = () => { for (let el = table.parentElement; el; el = el.parentElement) { const i = el.querySelector('input[type=search]:not([data-list-pager] *)'); if (i || el.tagName === 'MAIN') return i; } };
        const all = () => {
            const i = input();
            if (i && i.value) { i.value = ''; i.dispatchEvent(new Event('input', { bubbles: true })); i.focus({ preventScroll: true }); return; }
            const tab = new URLSearchParams(location.search).get('tab');
            location.href = location.pathname + (tab ? '?tab=' + encodeURIComponent(tab) : '');
        };
        const look = () => {
            later = 0;
            const rows = [...table.querySelectorAll(':scope>tbody>tr')].filter(r => !(r.cells[0] && r.cells[0].hasAttribute('colspan')));
            const shown = rows.filter(r => r.style.display !== 'none').length;
            if (shown !== last) dispatchEvent(new CustomEvent('op-rows', { detail: { table, shown } }));
            last = shown;
            // the server searches a list with pages and says it itself
            if (!rows.length || shown || document.querySelector('[data-list-pager]')) { if (note) note.hidden = true; return; }
            if (!note) {
                note = document.createElement('p');
                note.className = 'op-nomatch px-4 py-8 text-center text-sm text-gray-500 dark:text-gray-500';
                note.setAttribute('role', 'status');
                note.append(document.createElement('span'), ' ', Object.assign(document.createElement('button'), { type: 'button', textContent: 'Show all', className: 'text-blue-500 hover:underline hover:underline-offset-4', onclick: all }));
                table.after(note);
            }
            const i = input(), q = i ? i.value.trim() : '', text = 'No ' + table.dataset.none + (q ? ' match "' + q + '".' : ' match these filters.');
            if (note.firstChild.textContent !== text) note.firstChild.textContent = text;
            note.hidden = false;
        };
        const soon = () => { later = later || requestAnimationFrame(look); };
        new MutationObserver(soon).observe(table, { subtree: true, childList: true, attributes: true, attributeFilter: ['style'] });
        document.addEventListener('input', e => { if (e.target === input()) soon(); });
        soon();
    });
});
