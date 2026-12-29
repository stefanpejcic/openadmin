// shared checkbox selection + bulk-actions bar, markup lives in templates/partials/_bulk.html

// posts a selection and waits for all of it, a long one gives a job to ask about so no proxy cuts it off
async function bulkPost(endpoint, body, onProgress) {
    const read = async response => ({ status: response.status, ok: response.ok, data: await response.json().catch(() => ({})) });
    let answer = await read(await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Bulk-Async': '1', 'X-CSRFToken': document.querySelector('meta[name="csrf-token"]').content },
        body: JSON.stringify(body)
    }));
    const job = answer.data.job;
    let misses = 0;
    while (answer.status === 202 && job) {
        if (onProgress) onProgress(answer.data.done, answer.data.total);
        await new Promise(resolve => setTimeout(resolve, 500));
        try {
            const next = await read(await fetch('/bulk-jobs/' + encodeURIComponent(job), { headers: { 'Accept': 'application/json' } }));
            if (next.status >= 500) throw new Error('HTTP ' + next.status);
            answer = next;
            misses = 0;
        } catch (error) {
            // the run goes on without the page, a short network drop is no reason to give up
            if (++misses > 20) throw error;
        }
    }
    // the server's own (translated) reason, like a CPU limit above the plan
    if (!answer.ok) throw new Error(answer.data.error || '');
    return answer.data;
}

function bulkActions(cfg) {
    return {
        bulkSelected: {},
        bulkRunning: false,
        bulkProgress: '',
        bulkConfirming: null,
        bulkPending: [],
        bulkSkipped: 0,
        bulkValue: '',
        // for inputs that first pick what to change, like one limit of a plan
        bulkField: '',
        // an object, a string :style would overwrite x-show's display:none
        bulkBarStyle: {},

        // fixed to the bottom of the screen but only as wide as main, so it doesn't cover the sidebar, or as the [data-bulk-box] around the table
        bulkPlaceBar() {
            const main = this.$root.closest('main') || document.querySelector('main');
            if (!main) return;
            const box = this.$el.closest('[data-bulk-box]');
            const place = () => {
                const rect = (box && box.offsetWidth ? box : main).getBoundingClientRect();
                this.bulkBarStyle = { left: rect.left + 'px', right: Math.max(0, window.innerWidth - rect.right) + 'px' };
            };
            place();
            // follows window resizes and the sidebar collapsing
            if (!this._bulkObserver && window.ResizeObserver) {
                this._bulkObserver = new ResizeObserver(place);
                this._bulkObserver.observe(main);
            }
        },

        // only rows the search hasn't hidden
        bulkBoxes() {
            return Array.from(document.querySelectorAll(cfg.table + ' tbody input.bulk-select-box')).filter(cb => cb.offsetParent !== null);
        },
        get bulkCount() { return Object.keys(this.bulkSelected).length; },
        get bulkAllChecked() {
            const boxes = this.bulkBoxes();
            return boxes.length > 0 && boxes.every(cb => this.bulkSelected[cb.value]);
        },
        get bulkSomeChecked() {
            return this.bulkBoxes().some(cb => this.bulkSelected[cb.value]) && !this.bulkAllChecked;
        },
        bulkToggle(cb) {
            if (cb.checked) {
                this.bulkSelected[cb.value] = (cb.dataset.bulkSkip || '').split(',').filter(Boolean);
            } else {
                delete this.bulkSelected[cb.value];
            }
        },
        bulkToggleAll(checked) {
            this.bulkBoxes().forEach(cb => {
                cb.checked = checked;
                this.bulkToggle(cb);
            });
        },
        bulkClear() {
            this.bulkSelected = {};
            this.bulkConfirming = null;
            document.querySelectorAll(cfg.table + ' tbody input.bulk-select-box').forEach(cb => { cb.checked = false; });
        },
        bulkStart(action, initial, field) {
            if (this.bulkRunning) return;
            const keys = Object.keys(this.bulkSelected);
            this.bulkPending = keys.filter(k => !this.bulkSelected[k].includes(action) && !this.bulkSelected[k].includes('*'));
            this.bulkSkipped = keys.length - this.bulkPending.length;
            if (this.bulkPending.length === 0) {
                showToast(cfg.messages.none, 'warning');
                return;
            }
            this.bulkValue = initial || '';
            this.bulkField = field || '';
            this.bulkConfirming = action;
            this.$nextTick(() => {
                const input = this.$root.querySelector('[data-bulk-input="' + action + '"]');
                if (input) input.focus();
            });
        },
        // for actions with their own dialog, the page listens for the event and gets the rows that can run it
        bulkOpenModal(action, eventName) {
            const items = Object.keys(this.bulkSelected).filter(k => !this.bulkSelected[k].includes(action) && !this.bulkSelected[k].includes('*'));
            if (items.length === 0) {
                showToast(cfg.messages.none, 'warning');
                return;
            }
            window.dispatchEvent(new CustomEvent(eventName, { detail: { items: items } }));
        },
        bulkCancel() {
            if (!this.bulkRunning) this.bulkConfirming = null;
        },
        bulkConfirm() {
            const action = this.bulkConfirming;
            if (!action || this.bulkRunning || this.bulkPending.length === 0) return;
            const input = this.$root.querySelector('[data-bulk-input="' + action + '"]');
            if (input && !input.reportValidity()) return;

            this.bulkRunning = true;
            this.bulkProgress = '';
            bulkPost(cfg.endpoint, { action: action, field: this.bulkField, value: String(this.bulkValue), items: this.bulkPending },
                (done, total) => { this.bulkProgress = done > 0 ? done + ' / ' + total : ''; })
                // the server flashes a summary banner, so just reload to show it
                .then(() => window.location.reload())
                .catch(error => {
                    console.error('Bulk action error:', error);
                    showToast(error.message || cfg.messages.error, 'error');
                    this.bulkRunning = false;
                    this.bulkConfirming = null;
                });
        }
    };
}
