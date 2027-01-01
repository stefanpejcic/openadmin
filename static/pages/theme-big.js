// a theme's picture in a large window, arrows go through all of them
(() => {
    const cards = [...document.querySelectorAll('[data-theme-card]')], big = document.getElementById('theme-big');
    if (!cards.length || !big) return;
    const img = big.querySelector('img'), use = big.querySelector('[data-use]');
    let at = 0;
    function show(k) {
        at = (k + cards.length) % cards.length;
        const c = cards[at], own = c.querySelector('img'), radio = c.querySelector('input[type=radio]');
        // only our themes have a large picture, the rest show the one they came with
        img.onerror = () => { img.onerror = null; img.src = own ? own.src : ''; };
        if (c.dataset.big) img.src = c.dataset.big; else img.onerror();
        img.alt = c.dataset.themeCard + ' theme';
        big.querySelector('strong').textContent = c.dataset.themeCard;
        use.hidden = !radio;
        use.disabled = !!radio && radio.checked;
        use.textContent = radio && radio.checked ? 'Selected' : 'Use this theme';
    }
    cards.forEach((c, k) => { const b = c.querySelector('[data-zoom]'); if (b) b.onclick = e => { e.preventDefault(); show(k); big.showModal(); }; });
    big.querySelectorAll('[data-mv]').forEach(b => { b.onclick = () => show(at + +b.dataset.mv); });
    big.querySelector('[data-x]').onclick = () => big.close();
    use.onclick = () => { const r = cards[at].querySelector('input[type=radio]'); r.checked = true; r.dispatchEvent(new Event('change', { bubbles: true })); big.close(); };
    big.onclick = e => { if (e.target === big) big.close(); };
    big.onkeydown = e => { if (e.key === 'ArrowLeft') show(at - 1); if (e.key === 'ArrowRight') show(at + 1); };
})();
