(function () {
    var box = document.querySelector('[data-intro]');
    if (!box) return;
    var key = box.dataset.pref.split(':')[0];
    function save() {
        return savePref(key, '1').catch(function (e) { console.error('Could not save that the section was closed', e); });
    }
    function close() {
        box.dataset.pref = key + ':1';
        // charts and the section menu were hidden until now
        window.dispatchEvent(new Event('resize'));
    }
    box.addEventListener('click', async function (e) {
        var button = e.target.closest('button');
        if (!button) return;
        if (button.hasAttribute('data-x')) { close(); save(); return; }
        // the page reloads, so it has to be saved before that
        if (button.hasAttribute('data-leaves')) {
            box.querySelectorAll('button').forEach(function (b) { b.disabled = true; });
            await save();
            document.querySelector(button.dataset.click).click();
            return;
        }
        close();
        save();
        if (button.dataset.click) document.querySelector(button.dataset.click).click();
        if (button.dataset.focus) document.querySelector(button.dataset.focus).focus();
    });
})();
