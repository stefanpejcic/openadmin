// shared by every page of _layout.html, loaded deferred right before Alpine so the alpine:init listeners are in place
// resource bar polling in the header, only on pages that show it
(function () {
if (!document.getElementById("sse_cpu")) return;
// a stale or broken cache from an older version must not take the rest of this file down with it
let cachedData = {};
try { cachedData = JSON.parse(localStorage.getItem("sseData") || "{}") || {}; } catch (e) { cachedData = {}; }

function formatBytes(bytes) {
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    if (bytes === 0) return '0 B';
    const i = Math.floor(Math.log(bytes) / Math.log(1024));
    return (bytes / Math.pow(1024, i)).toFixed(2) + ' ' + sizes[i];
}

// label on the left, value on the right
function tipRow(label, value) {
    return `<div class="flex justify-between gap-6 py-0.5 whitespace-nowrap"><span class="text-gray-500">${label}</span><span class="font-medium tabular-nums text-gray-900 dark:text-gray-50">${value}</span></div>`;
}

// heading line for data tooltips with several rows
function tipTitle(text) {
    return `<p class="mb-1 font-medium text-gray-900 dark:text-gray-50">${text}</p>`;
}

const tipArrow = "";

// a number and its icon turn yellow from 70% and red from 100%
const TONES = ["text-yellow-600", "dark:text-yellow-500", "text-red-600", "dark:text-red-500"];
function toneByPercent(el, pct) {
    if (!el) return;
    const icon = el.parentElement.querySelector("[data-usage-icon]");
    for (const e of [el, icon]) {
        if (!e) continue;
        e.classList.remove(...TONES);
        if (pct >= 100) e.classList.add("text-red-600", "dark:text-red-500");
        else if (pct >= 70) e.classList.add("text-yellow-600", "dark:text-yellow-500");
    }
    if (icon) ["text-gray-500", "dark:text-gray-400"].forEach(c => icon.classList.toggle(c, pct < 70));
}

// an exclamation in place of the icon, yellow from 90% and red from 100%, the reason goes first in its tooltip
const ALERT_ICON = 'M12 22C6.47715 22 2 17.5228 2 12C2 6.47715 6.47715 2 12 2C17.5228 2 22 6.47715 22 12C22 17.5228 17.5228 22 12 22ZM11 15V17H13V15H11ZM11 7V13H13V7H11Z';
function flagUsage(key, level, message) {
    const value = document.getElementById('sse_' + key);
    const tip = document.getElementById('tooltip-sse_' + key);
    if (!value || !tip) return;
    const path = value.parentElement.querySelector('[data-usage-icon] path');
    if (path) {
        path.dataset.icon = path.dataset.icon || path.getAttribute('d');
        path.setAttribute('d', level ? ALERT_ICON : path.dataset.icon);
    }
    // load has no percent of its own, its colour comes from the level
    if (key === 'load') toneByPercent(value, level === 'error' ? 100 : level ? 70 : 0);
    const old = tip.querySelector('[data-usage-alert]');
    if (old) old.remove();
    if (level) {
        const p = document.createElement('p');
        p.dataset.usageAlert = '';
        p.className = 'mb-1.5 w-0 min-w-full whitespace-normal border-b border-gray-200 pb-1.5 font-medium dark:border-gray-800 ' + (level === 'error' ? 'text-red-600 dark:text-red-500' : 'text-yellow-700 dark:text-yellow-500');
        p.textContent = message;
        tip.prepend(p);
    }
}
function usageLevel(pct) { return pct >= 100 ? 'error' : pct >= 90 ? 'warning' : ''; }

// load is compared to the cpu cores, as many as the cores means busy and twice as many means things are queueing
let usageCores = {};
// the load the header shows, checked again when new core counts arrive
let shownLoad = null;
function flagLoad(data) {
    const rows = data.servers ? data.servers : [{ name: '', load1min: data.load1min }];
    let worst = null;
    for (const s of rows) {
        const cores = usageCores[s.name] || usageCores[''] || 0;
        if (!cores) continue;
        const ratio = s.load1min / cores;
        if (!worst || ratio > worst.ratio) worst = { ratio, cores, load: s.load1min, name: s.name };
    }
    if (!worst || worst.ratio < 1) return flagUsage('load', '', '');
    const on = worst.name ? ' on ' + worst.name : '';
    const level = worst.ratio >= 2 ? 'error' : 'warning';
    flagUsage('load', level, level === 'error'
        ? `Load ${worst.load.toFixed(2)}${on} is over twice the ${worst.cores} CPU cores`
        : `Load ${worst.load.toFixed(2)}${on} is above the ${worst.cores} CPU cores`);
}

function updateSSEUI(data) {
    if (data.cpu !== undefined) {
        const cpuTooltip = document.getElementById("tooltip-sse_cpu");
        // a master gets every member's average and shows the busiest one
        if (Array.isArray(data.cpu.servers)) {
            const servers = [...data.cpu.servers].sort((a, b) => b.avg - a.avg);
            const top = servers.length ? servers[0].avg : 0;
            document.getElementById("sse_cpu").textContent = top.toFixed(0) + "%";
            toneByPercent(document.getElementById("sse_cpu"), top);
            cpuTooltip.innerHTML = tipTitle("CPU usage") + servers.map(s => tipRow(s.name, `${s.avg.toFixed(1)}% (${s.cores} ${s.cores === 1 ? 'core' : 'cores'})`)).join("") + tipArrow;
            usageCores = {};
            servers.forEach(s => { usageCores[s.name] = s.cores; });
            const busy = servers[0];
            flagUsage('cpu', busy ? usageLevel(busy.avg) : '', busy ? `CPU on ${busy.name} is at ${busy.avg.toFixed(0)}%` : '');
            if (shownLoad) flagLoad(shownLoad);
        } else {
            const cpuValues = Object.values(data.cpu);
            const avg = cpuValues.reduce((a,b)=>a+b,0)/cpuValues.length;
            document.getElementById("sse_cpu").textContent = avg.toFixed(0) + "%";
            toneByPercent(document.getElementById("sse_cpu"), avg);
            cpuTooltip.innerHTML = tipTitle("CPU usage per core") +
                Object.entries(data.cpu)
                      .sort(([, a], [, b]) => b - a)
                      .map(([core, val]) => tipRow(core.replace(/_/g, ' ').replace(/^c/, 'C'), `${val.toFixed(1)}%`))
                      .join("") + tipArrow;
            usageCores = { '': cpuValues.length };
            flagUsage('cpu', usageLevel(avg), `CPU is at ${avg.toFixed(0)}%`);
            if (shownLoad) flagLoad(shownLoad);
        }
    }

    if (data.memory !== undefined) {
        const mem = data.memory.human_readable;
        document.getElementById("sse_memory").textContent = parseFloat(mem.ram.percent).toFixed(0) + "%";
        toneByPercent(document.getElementById("sse_memory"), parseFloat(mem.ram.percent));
        const memTooltip = document.getElementById("tooltip-sse_memory");
        if (data.memory.servers) {
            const servers = [...data.memory.servers].sort((a, b) => parseFloat(b.ram.percent) - parseFloat(a.ram.percent));
            memTooltip.innerHTML = tipTitle("RAM usage") + servers.map(s => tipRow(s.name, `${s.ram.used} / ${s.ram.total} (${s.ram.percent})`)).join("") + tipArrow;
        } else {
            memTooltip.innerHTML = tipTitle("RAM usage") + tipRow("RAM", `${mem.ram.used} / ${mem.ram.total} (${mem.ram.percent})`) + tipRow("Swap", `${mem.swap.used} / ${mem.swap.total} (${mem.swap.percent})`) + tipArrow;
        }
        const ramPct = parseFloat(mem.ram.percent);
        flagUsage('memory', usageLevel(ramPct), `RAM is ${ramPct.toFixed(0)}% used`);
    }

    if (data.load !== undefined) {
        document.getElementById("sse_load").textContent = data.load.load1min.toFixed(2);
        const loadTooltip = document.getElementById("tooltip-sse_load");
        if (data.load.servers) {
            const servers = [...data.load.servers].sort((a, b) => b.load1min - a.load1min);
            loadTooltip.innerHTML = tipTitle("Load (1, 5, 15 min)") + servers.map(s => tipRow(s.name, `${s.load1min.toFixed(2)} / ${s.load5min.toFixed(2)} / ${s.load15min.toFixed(2)}`)).join("") + tipArrow;
        } else {
            loadTooltip.innerHTML = tipTitle("Load average") + tipRow("1 minute", data.load.load1min.toFixed(2)) + tipRow("5 minutes", data.load.load5min.toFixed(2)) + tipRow("15 minutes", data.load.load15min.toFixed(2)) + tipArrow;
        }
        shownLoad = data.load;
        flagLoad(shownLoad);
    }

    if (data.disk !== undefined) {
        const rootDisk = data.disk.find(d => d.mountpoint === "/");

        if (rootDisk) {
            document.getElementById("sse_disk").textContent = rootDisk.percent.toFixed(0) + "%";
            toneByPercent(document.getElementById("sse_disk"), rootDisk.percent);
        }

        const diskTooltip = document.getElementById("tooltip-sse_disk");
        // a master's first entry is only the number shown in the header
        if (data.disk[0] && data.disk[0].device === "Fullest server") {
            const servers = data.disk.slice(1).sort((a, b) => b.percent - a.percent);
            diskTooltip.innerHTML = tipTitle("Disk usage") + servers.map(d => tipRow(d.device, `${formatBytes(d.used)} / ${formatBytes(d.total)} (${d.percent}%)`)).join("") + tipArrow;
        } else {
            const filteredDisks = data.disk.filter(d => !d.mountpoint.startsWith("/mnt")).sort((a, b) => b.percent - a.percent);
            diskTooltip.innerHTML = tipTitle("Disk usage") + filteredDisks.map(d => tipRow(`${d.device} on ${d.mountpoint}`, `${formatBytes(d.used)} / ${formatBytes(d.total)} (${d.percent}%)`)).join("") + tipArrow;
        }
        if (rootDisk) flagUsage('disk', usageLevel(rootDisk.percent), `Disk ${rootDisk.mountpoint === '/' && rootDisk.device !== 'Fullest server' ? '/' : 'on the fullest server'} is ${rootDisk.percent.toFixed(0)}% full`);
    }

}

if (Object.keys(cachedData).length) {
    try { updateSSEUI(cachedData); } catch (e) { cachedData = {}; localStorage.removeItem("sseData"); }
}

const resourceIntervals = { cpu: 15 * 1000, memory: 30 * 1000, load: 15 * 60 * 1000, disk: 5 * 60 * 1000 };
const resourceFetchedAt = {};

function fetchResource(resource) {
    if (document.hidden) return;
    resourceFetchedAt[resource] = Date.now();
    fetch(`/json/${resource}?cluster=all`)
        .then(res => res.json())
        .then(data => {
            updateSSEUI({[resource]: data});
            cachedData[resource] = data;
            localStorage.setItem("sseData", JSON.stringify(cachedData));
        })
        .catch(err => console.error(`Error fetching ${resource}:`, err));
}

window.addEventListener("load", () => {
    for (const [resource, ms] of Object.entries(resourceIntervals)) {
        setInterval(() => fetchResource(resource), ms);
        fetchResource(resource);
    }
});

// background tabs skip the polls, so catch up on whatever went stale once the tab is active again
document.addEventListener("visibilitychange", () => {
    if (document.hidden) return;
    for (const [resource, ms] of Object.entries(resourceIntervals)) {
        if (Date.now() - (resourceFetchedAt[resource] || 0) >= ms) fetchResource(resource);
    }
});
})();

// server flashes become toasts with their own category, errors stay until closed
document.addEventListener('DOMContentLoaded', () => {
    const box = document.getElementById('op-flashes');
    if (!box) return;
    if (typeof window.showToast !== 'function' || !document.getElementById('toast-container')) { box.hidden = false; return; }
    const tone = { danger: 'error', error: 'error', warning: 'warning', success: 'success' };
    box.querySelectorAll('[data-category]').forEach(el => {
        // showToast puts the message in as text, so the flash is never parsed as HTML
        window.showToast(el.textContent.trim(), tone[el.dataset.category] || 'info');
    });
    box.remove();
});

// keyboard shortcuts
document.addEventListener('alpine:init', () => {
  Alpine.data('openadminShortcuts', () => ({
    shortcuts: {},
    names: {},
    showHelp: false,
    mac: /Mac|iPhone|iPad/.test(navigator.platform),

    async init() {
      // Ctrl+K and the menu item work even without a shortcuts.json
      window.addEventListener('keydown', this.handleKeydown.bind(this));
      window.addEventListener('op-shortcuts', () => this.open());
      try {
        const res = await fetch('/shortcuts.json', { cache: 'no-store' });
        if (!res.ok) return;
        const data = await res.json();
        if (data && typeof data === 'object') this.shortcuts = data;
      } catch {}
    },

    // page names come from the search index, resellers can't read it so they keep the url
    async open() {
      this.showHelp = true;
      if (Object.keys(this.names).length) return;
      try {
        const res = await fetch('/search/pages');
        if (!res.ok) return;
        const names = {};
        for (const p of await res.json()) if (p && p.link) names[p.link.replace(/\/$/, '')] = p.name;
        this.names = names;
      } catch {}
    },

    get hasShortcuts() { return Object.keys(this.shortcuts).length > 0; },

    get groups() {
      const go = [], other = [];
      for (const [combo, url] of Object.entries(this.shortcuts)) {
        if (url === '/logout') { other.push({ combo, label: 'Log out' }); continue; }
        go.push({ combo, label: this.names[String(url).replace(/\/$/, '')] || url });
      }
      other.unshift({ combo: 'ctrl+k', label: 'Show keyboard shortcuts' });
      other.push({ combo: 'escape', label: 'Close this dialog' });
      return go.length ? [{ title: 'Go to', rows: go }, { title: 'Other', rows: other }] : [{ title: 'Other', rows: other }];
    },

    keys(combo) {
      const map = this.mac
        ? { ctrl: '⌘', shift: '⇧', alt: '⌥', escape: 'Esc' }
        : { ctrl: 'Ctrl', shift: 'Shift', alt: 'Alt', escape: 'Esc' };
      return combo.split('+').map(k => map[k] || (k.length === 1 ? k.toUpperCase() : k.charAt(0).toUpperCase() + k.slice(1)));
    },

    handleKeydown(event) {
      if (
        ['INPUT', 'TEXTAREA', 'SELECT'].includes(event.target.tagName) ||
        event.target.isContentEditable
      ) return;

      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        event.stopPropagation();
        this.open();
        return;
      }

      const combo = this.normalize(event);
      const target = this.shortcuts[combo];

      if (!target) return;

      event.preventDefault();
      window.location.href = target;
    },

    normalize(event) {
      const keys = [];
      if (event.ctrlKey || event.metaKey) keys.push('ctrl');
      if (event.shiftKey) keys.push('shift');
      if (event.altKey) keys.push('alt');
      keys.push(event.key.toLowerCase());
      return keys.join('+');
    }
  }));
});

// sidebar toggle
function toggleSidebar(){const root=document.documentElement;const isOpen=root.classList.toggle('sidebar-open');if(window.innerWidth>=768){sessionStorage.setItem('sidebarOpen',isOpen);}}
// on phones the sidebar is an overlay, a tap outside it or Escape closes it
document.addEventListener('click',e=>{if(window.innerWidth<768&&document.documentElement.classList.contains('sidebar-open')&&!e.target.closest('#sidebar,#sidebar_toggle_button')){document.documentElement.classList.remove('sidebar-open');}});document.addEventListener('keydown',e=>{if(e.key==='Escape'&&window.innerWidth<768){document.documentElement.classList.remove('sidebar-open');}});window.addEventListener('resize',()=>{if(window.innerWidth<768){document.documentElement.classList.remove('sidebar-open');}});

// forms with data-warn-unsaved get the "unsaved changes" bar and a prompt before leaving
(function(){
    const UNSAVED_BTN='relative inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-md border px-3 py-2 text-center text-sm font-medium transition-all duration-100 ease-in-out outline outline-0 outline-offset-2 outline-blue-500 focus-visible:outline-2 border-transparent ';
    let form=null,bar=null;
    const ignored=t=>t.closest('[data-filter]')||(t.getAttribute('x-model')||'').includes('searchQuery');
    const show=f=>{
        form=f;
        if(!bar){
            bar=document.createElement('div');
            bar.setAttribute('role','status');
            bar.className='fixed right-4 bottom-4 z-40 flex items-center gap-3 rounded-md border border-gray-200 bg-white py-2 pr-2 pl-4 shadow-lg sm:right-6 sm:bottom-6 dark:border-gray-800 dark:bg-gray-950';
            bar.innerHTML='<span class="text-sm text-gray-500 dark:text-gray-500">You have unsaved changes.</span>'+
                '<button type="button" data-act="discard" class="'+UNSAVED_BTN+'bg-transparent text-gray-900 hover:bg-gray-100 dark:text-gray-50 dark:hover:bg-gray-800/80">Discard</button>'+
                '<button type="button" data-act="save" class="'+UNSAVED_BTN+'bg-black text-white shadow-xs hover:bg-gray-800 dark:border-gray-800 dark:bg-gray-950 dark:text-gray-50 dark:hover:bg-gray-900/60">Save changes</button>';
            bar.querySelector('[data-act=discard]').onclick=()=>{form=null;location.reload();};
            bar.querySelector('[data-act=save]').onclick=()=>{if(form)form.requestSubmit();};
            document.body.appendChild(bar);
        }
        bar.style.display='';
    };
    const clear=()=>{form=null;if(bar)bar.style.display='none';};
    window.opClearUnsaved=clear;
    const mark=e=>{const t=e.target;if(!t.closest)return;const f=t.form||t.closest('form');if(f&&f.matches('[data-warn-unsaved]')&&!ignored(t))show(f);};
    document.addEventListener('input',mark);
    document.addEventListener('change',mark);
    // for toggles that change state without an input event
    document.addEventListener('op-unsaved',mark);
    document.addEventListener('submit',e=>{if(!e.defaultPrevented)clear();});
    window.addEventListener('beforeunload',e=>{if(form){e.preventDefault();e.returnValue='';}});
})();

// theme picker in the user menu: light, dark, or split (dark sidebar, light content)
(function () {
    const group = document.getElementById('theme-modes');
    if (!group) return;
    const root = document.documentElement;
    const sidebar = document.getElementById('sidebar');
    const btns = Array.from(group.querySelectorAll('[data-theme]'));
    const current = () => root.classList.contains('dark') ? 'dark' : root.classList.contains('theme-split') ? 'split' : 'light';
    const sync = () => {
        const mode = current();
        btns.forEach(b => {
            const on = b.dataset.theme === mode;
            b.setAttribute('aria-checked', String(on));
            b.tabIndex = on ? 0 : -1;
        });
    };
    // transitions pause for a frame so colors don't animate on the flip
    const set = mode => {
        const pause = document.createElement('style');
        pause.textContent = '*,*::before,*::after{transition:none!important}';
        document.head.appendChild(pause);
        root.classList.toggle('dark', mode === 'dark');
        root.classList.toggle('theme-split', mode === 'split');
        if (sidebar) sidebar.classList.toggle('dark', mode === 'split');
        localStorage.setItem('color-theme', mode);
        sync();
        window.getComputedStyle(pause).opacity;
        requestAnimationFrame(() => pause.remove());
    };
    btns.forEach(b => b.addEventListener('click', () => set(b.dataset.theme)));
    // arrow keys move between the three like any radio group
    group.addEventListener('keydown', e => {
        const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
        if (!step) return;
        e.preventDefault();
        const next = btns[(btns.findIndex(b => b.dataset.theme === current()) + step + btns.length) % btns.length];
        set(next.dataset.theme);
        next.focus();
    });
    sync();
})();

// tooltips and dismiss buttons for pages that don't load flowbite
document.addEventListener('DOMContentLoaded',function(){if(typeof window.initTooltips==='function')return;function place(t,tip,p){var r=t.getBoundingClientRect(),w=tip.offsetWidth,h=tip.offsetHeight,x,y;if(p==='left'){x=r.left-w-8;y=r.top+(r.height-h)/2}else if(p==='right'){x=r.right+8;y=r.top+(r.height-h)/2}else if(p==='bottom'){x=r.left+(r.width-w)/2;y=r.bottom+8}else{x=r.left+(r.width-w)/2;y=r.top-h-8}x=Math.max(8,Math.min(x,innerWidth-w-8));y=Math.max(8,y);tip.style.position='fixed';tip.style.left=x+'px';tip.style.top=y+'px'}document.querySelectorAll('[data-tooltip-target]').forEach(function(t){var tip=document.getElementById(t.getAttribute('data-tooltip-target'));if(!tip)return;tip.style.position='fixed';tip.style.left='0';tip.style.top='0';var timer;function show(){clearTimeout(timer);tip.style.visibility='visible';tip.style.opacity='1';tip.style.pointerEvents='none';place(t,tip,t.getAttribute('data-tooltip-placement')||'top')}function later(){clearTimeout(timer);timer=setTimeout(show,200)}function hide(){clearTimeout(timer);tip.style.visibility='hidden';tip.style.opacity='0'}t.addEventListener('mouseenter',later);t.addEventListener('focus',show);t.addEventListener('mouseleave',hide);t.addEventListener('blur',hide);t.addEventListener('keydown',function(e){if(e.key==='Escape')hide()})});document.addEventListener('click',function(e){var b=e.target.closest&&e.target.closest('[data-dismiss-target]');if(!b)return;var sel=b.getAttribute('data-dismiss-target'),el=b.closest(sel)||document.querySelector(sel);if(el){el.style.transition='opacity .15s';el.style.opacity='0';setTimeout(function(){el.style.display='none'},300)}})});

// product tour, driver.js only loads when the tour starts
(function(){var loading=null;function css(h){var l=document.createElement('link');l.rel='stylesheet';l.href=h;document.head.appendChild(l);}function js(src){return new Promise(function(ok,fail){var s=document.createElement('script');s.src=src;s.onload=ok;s.onerror=fail;document.head.appendChild(s);});}function load(){if(!loading){css('/static/dist/css/driverjs131.min.css');loading=js('/static/dist/js/driverjs131.min.js').then(function(){return js('/static/dist/js/tour-steps.js');}).then(function(){return js('/static/dist/js/tour.js');});}return loading;}window.OPTour={start:function(f){load().then(function(){window.OPTour.start(f);});},markComplete:function(){var t=document.querySelector('meta[name="csrf-token"]');fetch('/api/tour/complete',{method:'POST',headers:t?{'X-CSRFToken':t.content}:{}}).catch(function(){});}};if(localStorage.getItem('op_tour_active')==='1')load();})();

// branded stand-in for window.confirm, resolves true or false
window.opConfirm = function (message, opts) {
    opts = opts || {};
    const text = String(message || '').trim();
    const verb = (text.match(/^(delete|remove|kill|disable|clear|leave|detach|stop|reset|drop|terminate|restart|cancel)\b/i) || [])[1];
    const danger = opts.danger !== undefined ? opts.danger : !!verb;
    const okLabel = opts.ok || (verb ? verb.charAt(0).toUpperCase() + verb.slice(1).toLowerCase() : 'Continue');
    const btn = 'relative inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-md border px-3 py-2 text-center text-sm font-medium shadow-xs transition-all duration-100 ease-in-out outline outline-0 outline-offset-2 outline-blue-500 focus-visible:outline-2';
    const okClass = danger
        ? 'border-transparent bg-red-600 text-white hover:bg-red-700 dark:bg-red-700 dark:hover:bg-red-600'
        : 'border-transparent bg-black text-white hover:bg-gray-800 dark:border-gray-800 dark:bg-gray-950 dark:text-gray-50 dark:hover:bg-gray-900/60';
    const icon = danger
        ? '<span class="flex size-10 shrink-0 items-center justify-center rounded-full bg-red-50 text-red-600 dark:bg-red-500/10 dark:text-red-500"><svg xmlns="http://www.w3.org/2000/svg" class="remixicon size-5" aria-hidden="true" viewBox="0 0 24 24" fill="currentColor"><path d="M12.8659 3.00017L22.3922 19.5002C22.6684 19.9785 22.5045 20.5901 22.0262 20.8662C21.8742 20.954 21.7017 21.0002 21.5262 21.0002H2.47363C1.92135 21.0002 1.47363 20.5525 1.47363 20.0002C1.47363 19.8246 1.51984 19.6522 1.60761 19.5002L11.1339 3.00017C11.41 2.52187 12.0216 2.358 12.4999 2.63414C12.6519 2.72191 12.7782 2.84815 12.8659 3.00017ZM4.20568 19.0002H19.7941L11.9999 5.50017L4.20568 19.0002ZM10.9999 16.0002H12.9999V18.0002H10.9999V16.0002ZM10.9999 9.00017H12.9999V14.0002H10.9999V9.00017Z"/></svg></span>'
        : '';
    return new Promise(function (resolve) {
        const prev = document.activeElement;
        const wrap = document.createElement('div');
        wrap.className = 'fixed inset-0 z-[60] flex items-center justify-center bg-black/30 p-4';
        wrap.setAttribute('role', danger ? 'alertdialog' : 'dialog');
        wrap.setAttribute('aria-modal', 'true');
        wrap.setAttribute('aria-labelledby', 'op-confirm-title');
        wrap.setAttribute('aria-describedby', 'op-confirm-text');
        wrap.innerHTML =
            '<div class="w-full max-w-lg rounded-md border border-gray-200 bg-white shadow-lg dark:border-gray-900 dark:bg-raised">' +
            '<div class="flex gap-4 px-6 pt-6">' + icon + '<div class="min-w-0">' +
            '<h2 id="op-confirm-title" class="text-base font-semibold text-gray-900 dark:text-gray-50"></h2>' +
            '<p id="op-confirm-text" class="mt-1 text-sm break-words text-gray-500 dark:text-gray-500"></p>' +
            (opts.confirmText ? '<label for="op-confirm-input" class="mt-4 block text-sm text-gray-900 dark:text-gray-50">Type <b class="font-semibold" data-name></b> to confirm</label>' +
                '<input id="op-confirm-input" type="text" autocomplete="off" spellcheck="false" class="mt-2 block rounded-md border border-gray-300 bg-white text-gray-900 shadow-xs outline-hidden transition placeholder:text-gray-400 focus:border-blue-500 focus:ring-2 focus:ring-blue-200 disabled:border-gray-300 disabled:bg-gray-100 disabled:text-gray-400 aria-[invalid=true]:border-red-500 aria-[invalid=true]:ring-2 aria-[invalid=true]:ring-red-200 dark:border-gray-800 dark:bg-gray-950 dark:text-gray-50 dark:placeholder:text-gray-500 dark:focus:border-blue-700 dark:focus:ring-blue-700/30 dark:disabled:border-gray-700 dark:disabled:bg-gray-800 dark:disabled:text-gray-500 dark:aria-[invalid=true]:border-red-700 dark:aria-[invalid=true]:ring-red-700/30 w-full appearance-none px-2.5 py-2 text-sm">' : '') +
            '</div></div>' +
            '<div class="mt-6 flex flex-col-reverse gap-2 border-t border-gray-200 px-6 py-4 sm:flex-row sm:justify-end dark:border-gray-900">' +
            '<button type="button" data-act="cancel" class="' + btn + ' border-gray-300 bg-white text-gray-900 hover:bg-gray-50 dark:border-gray-800 dark:bg-gray-950 dark:text-gray-50 dark:hover:bg-gray-900/60">Cancel</button>' +
            '<button type="button" data-act="ok" class="' + btn + ' ' + okClass + '"></button></div></div>';
        wrap.querySelector('#op-confirm-title').textContent = opts.title || (danger ? 'Are you sure?' : 'Please confirm');
        wrap.querySelector('#op-confirm-text').textContent = text;
        const ok = wrap.querySelector('[data-act=ok]');
        const cancel = wrap.querySelector('[data-act=cancel]');
        ok.textContent = okLabel;
        // type-to-confirm keeps the button disabled until the name matches
        const typed = wrap.querySelector('#op-confirm-input');
        if (typed) {
            wrap.querySelector('[data-name]').textContent = opts.confirmText;
            ok.disabled = true;
            ok.classList.add('disabled:opacity-50', 'disabled:pointer-events-none');
            typed.addEventListener('input', function () { ok.disabled = typed.value.trim() !== String(opts.confirmText); });
        }
        function close(result) {
            document.removeEventListener('keydown', onKey, true);
            wrap.remove();
            if (prev && prev.focus) prev.focus();
            resolve(result);
        }
        function onKey(e) {
            if (e.key === 'Escape') { e.preventDefault(); close(false); }
            if (e.key === 'Tab') {
                e.preventDefault();
                const stops = [typed, cancel, ok].filter(function (el) { return el && !el.disabled; });
                const at = stops.indexOf(document.activeElement);
                stops[(at + (e.shiftKey ? stops.length - 1 : 1)) % stops.length].focus();
            }
        }
        ok.addEventListener('click', function () { if (!ok.disabled) close(true); });
        cancel.addEventListener('click', function () { close(false); });
        wrap.addEventListener('mousedown', function (e) { if (e.target === wrap) close(false); });
        document.addEventListener('keydown', onKey, true);
        document.body.appendChild(wrap);
        (typed || (danger ? cancel : ok)).focus();
    });
};

// data-confirm on a form or its submit button asks before the form goes out
document.addEventListener('submit', function (e) {
    const form = e.target;
    const sub = e.submitter;
    const msg = (sub && sub.getAttribute('data-confirm')) || form.getAttribute('data-confirm');
    if (!msg) return;
    if (form.__opConfirmed) { form.__opConfirmed = false; return; }
    e.preventDefault();
    e.stopImmediatePropagation();
    // data-confirm-text="name" adds a type-the-name step for deletes that can't be undone
    const name = (sub && sub.getAttribute('data-confirm-text')) || form.getAttribute('data-confirm-text');
    window.opConfirm(msg, name ? { confirmText: name } : undefined).then(function (yes) {
        if (!yes) return;
        form.__opConfirmed = true;
        if (form.requestSubmit) form.requestSubmit(sub || undefined); else form.submit();
    });
}, true);

// data-dropdown-toggle menus without flowbite: click opens the target under its button, outside click or Esc closes it
(function () {
    let open = null;
    function close() {
        if (!open) return;
        open.menu.classList.add('hidden');
        open.btn.setAttribute('aria-expanded', 'false');
        open = null;
    }
    function place(btn, menu) {
        const r = btn.getBoundingClientRect();
        menu.style.position = 'fixed';
        menu.style.zIndex = '50';
        menu.style.margin = '0';
        // full height when it fits, otherwise capped to the bigger side of the button and scrolled
        menu.style.maxHeight = '';
        const below = innerHeight - r.bottom - 12, above = r.top - 12;
        let h = menu.offsetHeight;
        if (h > below && h > above) {
            h = Math.max(below, above);
            menu.style.maxHeight = h + 'px';
            menu.style.overflowY = 'auto';
        }
        const w = menu.offsetWidth;
        let left = r.left;
        if (left + w > innerWidth - 8) left = Math.max(8, r.right - w);
        let top = r.bottom + 4;
        if (h > below && above > below) top = r.top - h - 4;
        menu.style.left = left + 'px';
        menu.style.top = top + 'px';
    }
    document.querySelectorAll('[data-dropdown-toggle]').forEach(function (btn) {
        btn.setAttribute('aria-haspopup', 'true');
        btn.setAttribute('aria-expanded', 'false');
    });
    document.addEventListener('click', function (e) {
        const btn = e.target.closest('[data-dropdown-toggle]');
        if (btn) {
            const menu = document.getElementById(btn.getAttribute('data-dropdown-toggle'));
            if (!menu) return;
            e.preventDefault();
            const same = open && open.menu === menu;
            close();
            if (same) return;
            menu.classList.remove('hidden');
            place(btn, menu);
            btn.setAttribute('aria-expanded', 'true');
            open = { btn: btn, menu: menu };
            return;
        }
        if (open && !open.menu.contains(e.target)) close();
    });
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && open) { const b = open.btn; close(); b.focus(); } });
    window.addEventListener('resize', close);
    window.addEventListener('scroll', function (e) { if (open && !open.menu.contains(e.target)) close(); }, true);
})();

// the magnifier of a search field is a spinner while typing and until its results or page load
(function () {
    function on(input) { input._searches = (input._searches || 0) + 1; input.toggleAttribute('data-searching', true); }
    function off(input) { if (--input._searches < 1) { input._searches = 0; input.removeAttribute('data-searching'); } }
    window.opSearching = function (input, result) { on(input); Promise.resolve(result).catch(function () {}).then(function () { off(input); }); };
    document.addEventListener('input', function (e) {
        const input = e.target;
        if (input.type !== 'search') return;
        if (input._typing) { clearTimeout(input._typing); } else { on(input); }
        input._typing = setTimeout(function () { input._typing = null; off(input); }, 450);
    }, true);
    document.addEventListener('submit', function (e) { if (!e.defaultPrevented) e.target.querySelectorAll('input[type="search"]').forEach(on); });
    // coming back with the back button would still show it
    window.addEventListener('pageshow', function (e) { if (e.persisted) document.querySelectorAll('input[data-searching]').forEach(function (i) { i._searches = 0; i.removeAttribute('data-searching'); }); });
})();
