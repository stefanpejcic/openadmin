// opRefresh: puts the fresh rows of a list in place without reloading the page
(function () {
    let latest = 0;

    function regions(root, name) {
        const map = new Map();
        root.querySelectorAll('[data-refresh]').forEach(function (el) {
            const key = el.dataset.refresh;
            if (name && key !== name) return;
            if (map.has(key)) throw new Error('two regions named ' + key);
            map.set(key, el);
        });
        return map;
    }

    // the server gives a flash only once, so it's shown here
    function flashes(page) {
        const all = page.querySelectorAll('#op-flashes [data-category]');
        all.forEach(function (el) {
            const tone = el.dataset.category === 'danger' ? 'error' : el.dataset.category;
            window.showToast?.(el.textContent.trim(), ['error', 'warning', 'success'].includes(tone) ? tone : 'info');
        });
        return all.length;
    }

    // rows that are gone can't stay selected
    function tidySelection(el) {
        const root = el.parentElement?.closest('[x-data^="bulkActions"]');
        if (!root || !window.Alpine) return;
        const bulk = Alpine.$data(root), left = {};
        el.querySelectorAll('input.bulk-select-box').forEach(function (cb) {
            if (bulk.bulkSelected[cb.value]) left[cb.value] = (cb.dataset.bulkSkip || '').split(',').filter(Boolean);
        });
        bulk.bulkSelected = left;
        if (!Object.keys(left).length) bulk.bulkConfirming = null;
    }

    // swaps every [data-refresh] region of the page, or only the named one, anything unexpected reloads the page
    window.opRefresh = async function (name) {
        const turn = ++latest;
        let shown = 0;
        try {
            const res = await fetch(location.href, { cache: 'no-store' });
            if (!res.ok || res.redirected) throw new Error('unexpected answer');
            const page = new DOMParser().parseFromString(await res.text(), 'text/html');
            shown = flashes(page);
            // a newer refresh is on its way
            if (turn !== latest && !name) return true;
            const now = regions(document, name), fresh = regions(page, name);
            if (!now.size || now.size !== fresh.size) throw new Error('other regions');
            fresh.forEach(function (el, key) {
                if (!now.has(key) || el.querySelector('script')) throw new Error('region ' + key);
            });
            now.forEach(function (old, key) {
                const el = document.adoptNode(fresh.get(key));
                old.replaceWith(el);
                tidySelection(el);
            });
            window.dispatchEvent(new CustomEvent('op-refreshed'));
            return true;
        } catch (e) {
            // time to read the flash, the reload won't have it
            setTimeout(function () { location.reload(); }, shown ? 1500 : 0);
            return false;
        }
    };
})();
