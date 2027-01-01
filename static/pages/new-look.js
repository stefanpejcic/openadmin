// loads the page again when a switch in the background is done
(() => {
    const box = document.querySelector('.nl');
    box.querySelectorAll('form').forEach(f => f.addEventListener('submit', () => setTimeout(() => { f.querySelector('button').disabled = true; })));
    // the browser keeps a disabled button when somebody goes back to the page
    addEventListener('pageshow', e => { if (e.persisted) location.reload(); });
    if (box.dataset.running !== 'true') return;
    const ask = () => fetch('/settings/new-look/status', { credentials: 'same-origin', headers: { Accept: 'application/json' } })
        .then(r => r.json()).then(d => { if (d.running) throw 0; location.reload(); }).catch(() => setTimeout(ask, 2000));
    setTimeout(ask, 2000);
})();
