// the search of the sidebar opens in the middle of the screen, with the usual actions before anything is typed
(function () {
    const root = document.documentElement;
    const actions = [['/user/new', 'Create an account'], ['/domains#add', 'Add a domain'], ['/plans/new', 'Create a hosting plan'], ['/services', 'Restart a service'], ['/server/resource-usage', 'See what the server is doing'], ['/terminal', 'Open the terminal'], ['/backups/system', 'Back up the server'], ['/settings/updates', 'Update OpenPanel'], ['/user/import', 'Import an account']];
    try { localStorage.removeItem('recent_pages'); localStorage.removeItem('show_recent_links'); } catch { /* storage is off */ }
    let box, input, home, back, pages;
    const open = () => root.classList.contains('op-pal');
    const links = () => [...box.querySelectorAll('#filteredDropdown li[role=option], #op-pal-home li')].filter(li => li.getClientRects().length);
    const link = li => li?.querySelector('a[href]');

    function mark(li) {
        box.querySelectorAll('.is-at').forEach(x => x.classList.remove('is-at'));
        if (!li) return input.removeAttribute('aria-activedescendant');
        li.classList.add('is-at');
        li.id = li.id || 'op-pal-' + Math.random().toString(36).slice(2, 8);
        input.setAttribute('aria-activedescendant', li.id);
        li.scrollIntoView({ block: 'nearest' });
    }

    function fill() {
        const row = ([url, name]) => { const li = document.createElement('li'), a = document.createElement('a'); a.href = url; a.textContent = name; li.append(a); return li; };
        const part = (title, list) => { if (!list.length) return; const h = document.createElement('p'), ul = document.createElement('ul'); h.textContent = title; ul.append(...list.map(row)); home.append(h, ul); };
        home.replaceChildren();
        part('Actions', actions.filter(a => pages.has(a[0])));
        if (!input.value) mark(links()[0]);
    }

    async function show() {
        if (open()) return;
        back = document.activeElement === input ? null : document.activeElement;
        root.classList.add('op-pal');
        input.focus();
        input.select();
        if (!pages) {
            pages = new Set();
            fill();
            // the list the search reads anyway, it has only what this admin may open
            try { (await (await fetch('/search/pages')).json()).forEach(p => pages.add(String(p.link || '').replace(/\/$/, ''))); } catch { /* no actions then, the search still works */ }
        }
        fill();
    }
    function hide() {
        if (!open()) return;
        root.classList.remove('op-pal');
        mark(null);
        input.blur();
        // the next search starts empty
        if (input.value) { input.value = ''; input.dispatchEvent(new Event('input', { bubbles: true })); }
        back?.focus?.({ preventScroll: true });
    }

    document.addEventListener('DOMContentLoaded', () => {
        box = document.querySelector('#sidebar-search-box [data-rail-panel]');
        input = document.getElementById('searchInput');
        const form = input?.closest('form');
        if (!form || !box) return;
        home = document.createElement('div');
        home.id = 'op-pal-home';
        const keys = document.createElement('p');
        keys.id = 'op-pal-keys';
        keys.setAttribute('aria-hidden', 'true');
        keys.innerHTML = '<span><kbd>↑</kbd><kbd>↓</kbd> move</span><span><kbd>Enter</kbd> open</span><span><kbd>Esc</kbd> close</span>';
        form.append(home, keys);
        input.addEventListener('focus', show);
        const find = document.getElementById('op-find');
        find?.addEventListener('click', show);
        if (find && /Mac|iPhone|iPad/.test(navigator.platform)) find.querySelector('kbd').textContent = '⌘ K';
        document.getElementById('rail-search')?.addEventListener('click', e => { e.stopPropagation(); show(); }, true);
        box.addEventListener('mousedown', e => { if (e.target === box) { e.preventDefault(); hide(); } });
        form.addEventListener('focusout', e => { if (e.relatedTarget && !form.contains(e.relatedTarget)) hide(); });
        // a result that opens in a new tab leaves this page as it was
        form.addEventListener('click', e => { if (e.target.closest('a[href]')) setTimeout(hide); });
        form.addEventListener('mousemove', e => { const li = e.target.closest('li'); if (open() && li && !li.classList.contains('is-at') && link(li)) mark(li); });
        // results come in later, the first one is ready for Enter
        new MutationObserver(() => { if (open() && !box.querySelector('.is-at')?.getClientRects().length) mark(links()[0]); }).observe(form, { childList: true, subtree: true, attributes: true, attributeFilter: ['style'] });
        form.addEventListener('keydown', e => {
            if (!open()) return;
            if (e.key === 'Escape') return setTimeout(hide);
            if (e.target !== input) return;
            const list = links(), at = list.findIndex(li => li.classList.contains('is-at'));
            if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
                e.preventDefault();
                mark(list[(at + (e.key === 'ArrowDown' ? 1 : -1) + list.length) % list.length]);
            } else if (e.key === 'Enter' && list.length && !e.isComposing) {
                e.preventDefault();
                e.stopPropagation();
                const a = link(list[Math.max(0, at)]);
                if (e.ctrlKey || e.metaKey) window.open(a.href, '_blank', 'noopener'); else { a.click(); hide(); }
            }
        }, true);
    });
    addEventListener('op-search', e => { if (!input) return; e.stopImmediatePropagation(); show(); });
    addEventListener('keydown', e => {
        if (!(e.ctrlKey || e.metaKey) || e.shiftKey || e.altKey || e.key.toLowerCase() !== 'k' || !input) return;
        if (e.target.closest?.('.CodeMirror, .xterm') || [...document.querySelectorAll('[aria-modal="true"], [role="alertdialog"]')].some(d => d.getClientRects().length)) return;
        e.preventDefault();
        e.stopImmediatePropagation();
        if (open()) hide(); else show();
    }, true);
    addEventListener('pageshow', () => root.classList.remove('op-pal'));
})();
