document.addEventListener("DOMContentLoaded", function () {
    // the info box is only there once a key is saved
    if (document.querySelector('#license_data')) verifyLicense();

    // same coupon as on openpanel.com/pricing, cut once
    const coupon = document.querySelector('#lic-coupon');
    if (coupon) setTimeout(function () {
        coupon.classList.replace('lic-off', 'lic-on');
        [[54, -34, 140, 5, "#3ecf72"], [82, -12, -90, 4, "#ededed"], [70, 26, 200, 6, "#2fa35b"], [30, -46, 60, 4, "#8be0aa"], [104, 8, 160, 5, "#3ecf72"], [22, 38, -120, 4, "#ededed"], [120, -26, 90, 6, "#2fa35b"], [48, 52, 240, 5, "#3ecf72"]].forEach(function (b) {
            const bit = document.createElement('span');
            bit.className = 'lic-bit';
            bit.style.cssText = `width:${b[3]}px;height:${b[3]}px;background:${b[4]};--tx:${b[0]}px;--ty:${b[1]}px;--r:${b[2]}deg`;
            coupon.append(bit);
        });
    }, 900);

    // "I have a key" goes straight to typing it
    document.addEventListener('click', function (event) {
        if (!event.target.closest('a[href="#key"]')) return;
        event.preventDefault();
        const field = document.querySelector('#license-key');
        field.focus({ preventScroll: true });
        field.scrollIntoView({ block: 'center', behavior: 'smooth' });
    });

    document.querySelector('#license-form').addEventListener('submit', function (event) {
        event.preventDefault();
        var key = document.querySelector('#license-key').value;
        var alertContainer = document.querySelector('#license-alerts');
        const saveButton = document.querySelector('#save_license_btn');

        saveButton.disabled = true;
        saveButton.innerHTML = "<svg class='size-4 animate-spin' aria-hidden='true' xmlns='http://www.w3.org/2000/svg' fill='none' viewBox='0 0 24 24'><circle cx='12' cy='12' r='9' stroke='currentColor' stroke-opacity='.25' stroke-width='3'></circle><path d='M21 12a9 9 0 0 0-9-9' stroke='currentColor' stroke-width='3' stroke-linecap='round'></path></svg>Validating…";
        alertContainer.innerHTML = '';

        fetch('/license/key', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRFToken': document.querySelector('meta[name="csrf-token"]').getAttribute('content')
            },
            body: JSON.stringify({ key: key })
        })
        .then(response => response.json())
        .then(response => {
            saveButton.disabled = false;
            saveButton.innerHTML = 'Save key';
            let alertHtml = '';

            if (response.response === "License is invalid" || response.error === "License key validation failed") {
                alertHtml = `<div class="px-4 pt-6 sm:px-6 lg:px-8">
                                <div class='flex gap-3 rounded-md bg-red-50 p-4 text-sm text-red-900 dark:bg-red-950/70 dark:text-red-500' role='alert'>
                                    <svg class='remixicon size-5 shrink-0 text-red-500' aria-hidden='true' xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='currentColor'><path d='M12 22C6.47715 22 2 17.5228 2 12C2 6.47715 6.47715 2 12 2C17.5228 2 22 6.47715 22 12C22 17.5228 17.5228 22 12 22ZM12 10.5858L9.17157 7.75736L7.75736 9.17157L10.5858 12L7.75736 14.8284L9.17157 16.2426L12 13.4142L14.8284 16.2426L16.2426 14.8284L13.4142 12L16.2426 9.17157L14.8284 7.75736L12 10.5858Z'/></svg>
                                    <p><strong class='font-medium'>License key is invalid.</strong> Verify it in your <a href='https://my.openpanel.com/clientarea.php?action=products' class='text-red-900 underline underline-offset-4 dark:text-red-500' target='_blank' rel='noopener'>my.openpanel.com</a> account.</p>
                                </div>
                             </div>`;
            } else {
                alertHtml = `<div class="px-4 pt-6 sm:px-6 lg:px-8">
                                <div class='flex gap-3 rounded-md bg-emerald-50 p-4 text-sm text-emerald-900 dark:bg-emerald-950/70 dark:text-emerald-500' role='status'>
                                    <svg class='remixicon size-5 shrink-0 text-emerald-500' aria-hidden='true' xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='currentColor'><path d='M12 22C6.47715 22 2 17.5228 2 12C2 6.47715 6.47715 2 12 2C17.5228 2 22 6.47715 22 12C22 17.5228 17.5228 22 12 22ZM11.0026 16L18.0737 8.92893L16.6595 7.51472L11.0026 13.1716L8.17421 10.3431L6.75999 11.7574L11.0026 16Z'/></svg>
                                    <p>License key saved. <a href='#' id='restartOpenAdmin' class='text-emerald-900 underline underline-offset-4 dark:text-emerald-500'>Restart OpenAdmin</a> to apply Enterprise features, it can take up to 10 seconds.</p>
                                </div>
                             </div>`;

                setTimeout(verifyLicense, 0);
            }

            alertContainer.innerHTML = alertHtml;

            const restartLink = document.getElementById("restartOpenAdmin");
            if (restartLink) {
                restartLink.replaceWith(restartLink.cloneNode(true));
                document.getElementById("restartOpenAdmin").addEventListener("click", function (event) {
                    event.preventDefault();
                    fetch('/service/restart/admin', {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json',
                            'X-CSRFToken': document.querySelector('meta[name="csrf-token"]').getAttribute('content')
                        }
                    })
                    .then(() => {
                        setTimeout(() => {
                            window.location.href = "/license";
                        }, 10000);
                    })
                    .catch(error => console.error("Error restarting OpenAdmin:", error));
                });
            }
        })
        .catch(error => {
            console.error('Error saving license key:', error);
            saveButton.disabled = false;
            saveButton.innerHTML = 'Save key';
            alertContainer.innerHTML = `<div class="px-4 pt-6 sm:px-6 lg:px-8">
                                <div class='flex gap-3 rounded-md bg-yellow-50 p-4 text-sm text-yellow-900 dark:bg-yellow-950/70 dark:text-yellow-500' role='status'>
                                    <svg class='remixicon size-5 shrink-0 text-yellow-500' aria-hidden='true' xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='currentColor'><path d='M12 22C6.47715 22 2 17.5228 2 12C2 6.47715 6.47715 2 12 2C17.5228 2 22 6.47715 22 12C22 17.5228 17.5228 22 12 22ZM11 15V17H13V15H11ZM11 7V13H13V7H11Z'/></svg>
                                    <p>License key validation failed. Check your key and try again.</p>
                                </div>
                             </div>`;
        });
    });

    // both are there only with a key saved
    if (!document.querySelector('.btn-verify')) return;
    document.querySelector('.btn-verify').addEventListener('click', function (event) {
        event.preventDefault();
        this.disabled = true;
        this.innerHTML = "<svg class='size-4 animate-spin' aria-hidden='true' xmlns='http://www.w3.org/2000/svg' fill='none' viewBox='0 0 24 24'><circle cx='12' cy='12' r='9' stroke='currentColor' stroke-opacity='.25' stroke-width='3'></circle><path d='M21 12a9 9 0 0 0-9-9' stroke='currentColor' stroke-width='3' stroke-linecap='round'></path></svg>Checking…";
        verifyLicense();
    });

    document.querySelector('.btn-downgrade').addEventListener('click', async function (event) {
        event.preventDefault();
        const downgradeButton = this;
        const sure = await window.opConfirm('This removes the license key and turns off all Enterprise features. You can add the key again later.', { title: 'Downgrade to Community?', ok: 'Downgrade', danger: true });
        if (!sure) return;
        downgradeButton.disabled = true;
        downgradeButton.innerHTML = "<svg class='size-4 animate-spin' aria-hidden='true' xmlns='http://www.w3.org/2000/svg' fill='none' viewBox='0 0 24 24'><circle cx='12' cy='12' r='9' stroke='currentColor' stroke-opacity='.25' stroke-width='3'></circle><path d='M21 12a9 9 0 0 0-9-9' stroke='currentColor' stroke-width='3' stroke-linecap='round'></path></svg>Downgrading…";

        fetch('/license/delete', {
            method: 'DELETE',
            headers: {
                'X-CSRFToken': document.querySelector('meta[name="csrf-token"]').getAttribute('content')
            }
        })
        .then(() => {
            downgradeButton.disabled = false;
            downgradeButton.innerHTML = 'Downgrade';
            setTimeout(() => location.reload(), 5000);
        })
        .catch(error => {
            console.error('Error downgrading license:', error);
            downgradeButton.disabled = false;
            downgradeButton.innerHTML = 'Downgrade';
        });
    });
});

function licenseStatus(color, text) {
    document.getElementById('license-dot').className = 'size-2 shrink-0 rounded-full ' + color;
    document.getElementById('license-status').textContent = text;
}

function verifyLicense() {
    const box = document.querySelector('#license_data'), verifyButton = document.querySelector('.btn-verify');
    // no license details on the page until it's opened again with the key saved
    if (!box) return;
    // opencli answers the same for an invalid key and when my.openpanel.com can't be reached
    const text = 'my.openpanel.com did not confirm this license. Check there that it is active and allows the IP of this server, then verify it again.';
    const problem = () => {
        licenseStatus('bg-yellow-500', 'Not confirmed');
        document.getElementById('license-servers').classList.add('hidden');
        box.innerHTML = `<p class="text-sm text-gray-600 dark:text-gray-400">${escapeHtml(text)}</p>`;
    };
    fetch('/license/info')
    .then(response => response.json())
    .then(response => {
        if (!response.info) return problem();
        let info;
        try { info = JSON.parse(response.info); } catch (e) { return problem(); }
        const due = licenseDueWarning(info['Next Due Date'], new Date());
        document.getElementById('license-type').textContent = 'OpenPanel ' + (info['License Type'] || 'Enterprise').replace(/ License$/i, '');
        licenseStatus(due ? 'bg-yellow-500' : 'bg-emerald-500', due ? 'Active, due soon' : 'Active');
        const owner = [info['Owner'], info['Company Name']].filter(Boolean).join(', ');
        const facts = [['Owner', owner], ['Email', info['Email']], ['Billing', info['Billing Cycle']],
            ['Since', licenseDate(info['Registration Date'])], ['Next due date', licenseDate(info['Next Due Date']) || 'Never']];
        box.innerHTML = '<dl class="flex flex-wrap gap-x-8 gap-y-4">' + facts.filter(f => f[1]).map(f =>
            `<div class="min-w-0"><dt class="text-sm text-gray-500 dark:text-gray-500">${escapeHtml(f[0])}</dt><dd class="mt-1 break-words text-sm font-semibold tabular-nums text-gray-900 dark:text-gray-50">${escapeHtml(f[1])}</dd></div>`
        ).join('') + '</dl>';
        const here = document.getElementById('license_info').dataset.serverIp;
        const ips = String(info['Valid IP'] || '').split(',').map(ip => ip.trim()).filter(Boolean).sort((a, b) => (b === here) - (a === here));
        document.getElementById('license-ips').innerHTML = '<ul class="divide-y divide-gray-200 overflow-hidden rounded-md border border-gray-200 dark:divide-gray-800 dark:border-gray-800">' + ips.map(ip =>
            `<li class="flex items-center justify-between gap-4 px-4 py-2.5 tabular-nums text-gray-900 dark:text-gray-50">${escapeHtml(ip)}${ip === here ? '<span class="text-xs font-medium text-gray-500 dark:text-gray-500">This server</span>' : ''}</li>`
        ).join('') + '</ul>';
        document.getElementById('license-servers').classList.toggle('hidden', !ips.length);
        // free accounts don't get ticket support, they go to github discussions like the community edition
        const supportLink = document.getElementById('license-support-link');
        if (supportLink && /free/i.test(info['Billing Cycle'] || '')) {
            supportLink.href = 'https://github.com/stefanpejcic/OpenPanel/discussions';
            supportLink.firstElementChild.textContent = 'Ask on GitHub Discussions';
        }
        document.getElementById('license-due-warning').classList.toggle('hidden', !due);
        document.getElementById('license-due-warning-title').textContent = due;
    })
    .catch(error => {
        console.error('Error verifying license:', error);
        problem();
    })
    .finally(() => {
        verifyButton.innerHTML = 'Re-verify';
        verifyButton.disabled = false;
    });
}

function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
}

// lifetime licenses come back with a 0000-00-00 due date
function licenseDate(value) {
    const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(value || '');
    if (!m || +m[1] === 0) return '';
    return new Date(+m[1], +m[2] - 1, +m[3]).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric' });
}

// warns from 7 days before the next due date, the license gets suspended on that date
function licenseDueWarning(dueDate, now) {
    const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(dueDate || '');
    // free and lifetime licenses have no due date, the api sends 0000-00-00 for those
    if (!m || +m[1] === 0) return '';
    const due = new Date(+m[1], +m[2] - 1, +m[3]);
    const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    const days = Math.round((due - today) / 86400000);
    if (days > 7) return '';
    if (days < 0) return `The license was due on ${m[0]} and gets suspended`;
    if (days === 0) return `The license is due today (${m[0]}) and gets suspended once that date passes`;
    return `The license expires in ${days} day${days === 1 ? '' : 's'} (${m[0]}) and gets suspended on that date`;
}
