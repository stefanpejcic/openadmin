// the views of a page are links in the menu, here they switch without a reload so a form someone is filling in stays as it is
(function () {
    const box = document.getElementById('views');
    if (!box) return;
    const names = [...box.querySelectorAll('[data-panel]')].map(p => p.dataset.panel);
    const links = () => document.querySelectorAll('a[data-view]');
    // the first view has no name in its link
    const first = names.find(n => ![...links()].some(a => a.dataset.view === n));
    const named = () => { const n = new URLSearchParams(location.search).get('tab'); return names.includes(n) ? n : first; };

    function show(view) {
        links().forEach(a => {
            if (!a.closest('.op-views, nav[aria-label="Views"]')) return;
            if ((a.dataset.view || first) === view) {
                a.setAttribute('aria-current', 'page');
                const now = document.querySelector('[data-view-now]');
                if (now) now.textContent = a.textContent.trim();
            } else a.removeAttribute('aria-current');
        });
        box.dataset.tab = view;
        dispatchEvent(new CustomEvent('op-view', { detail: view }));
    }

    function address(view) {
        const url = new URL(location.href);
        url.hash = '';
        if (view === first) url.searchParams.delete('tab'); else url.searchParams.set('tab', view);
        return url;
    }

    // old links have the view after #
    function fromHash() {
        const view = location.hash.slice(1);
        if (!names.includes(view)) return;
        history.replaceState(history.state, '', address(view));
        show(view);
    }

    document.addEventListener('click', e => {
        const a = e.target.closest('a[data-view]');
        if (!a || e.defaultPrevented || e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
        e.preventDefault();
        const view = a.dataset.view || first;
        if (view !== named()) history.pushState(null, '', address(view));
        show(view);
        document.documentElement.classList.toggle('sidebar-open', innerWidth >= 768 && document.documentElement.classList.contains('sidebar-open'));
        const menu = a.closest('#op-crumb-pages');
        if (menu) { Alpine.$data(menu).open = false; document.querySelector('[aria-controls=op-crumb-pages]').focus(); }
        scrollTo(0, 0);
    });
    addEventListener('popstate', () => { if (!location.hash) show(named()); });
    addEventListener('hashchange', fromHash);
    fromHash();
})();
