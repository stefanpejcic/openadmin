// saves a small choice of the signed-in admin, see uiPrefValues in ui_prefs.go for what's allowed
window.savePref = function (key, value) {
    return fetch('/ui/pref', {
        method: 'POST',
        keepalive: true,
        headers: { 'Content-Type': 'application/json', 'X-CSRFToken': document.querySelector('meta[name="csrf-token"]').content },
        body: JSON.stringify({ key: key, value: value })
    }).then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); });
};

// icon button with a small menu of styles, box has the button first and the menu second
window.styleMenu = function (box, onPick) {
    var button = box.children[0], menu = box.children[1], items = menu.querySelectorAll('[data-style]');
    function open(on) {
        menu.classList.toggle('hidden', !on);
        menu.classList.toggle('flex', on);
        button.setAttribute('aria-expanded', String(on));
    }
    button.addEventListener('click', function () { open(menu.classList.contains('hidden')); });
    document.addEventListener('pointerdown', function (e) { if (!box.contains(e.target)) open(false); });
    box.addEventListener('keydown', function (e) { if (e.key === 'Escape') { open(false); button.focus(); } });
    items.forEach(function (item) {
        item.addEventListener('click', function () { onPick(item.dataset.style); open(false); button.focus(); });
    });
    return function (style) {
        items.forEach(function (item) {
            var on = item.dataset.style === style;
            item.setAttribute('aria-pressed', String(on));
            if (on) button.innerHTML = item.querySelector('svg').outerHTML;
        });
    };
};
