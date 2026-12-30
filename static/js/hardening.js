/* Hardening: Auswahl per Checkbox, Bestätigungsdialog mit Befehlsvorschau, Umsetzung per POST /hardening/apply */
(function () {
    var I = JSON.parse(document.getElementById('hd-i18n').textContent);
    var bar = document.getElementById('hd-bar');
    var runBtn = document.getElementById('hd-run');
    var countEl = document.getElementById('hd-count');
    var modal = document.getElementById('hd-modal');
    var body = document.getElementById('hd-modal-body');
    var okBtn = document.getElementById('hd-modal-ok');
    var cancelBtn = document.getElementById('hd-modal-cancel');

    function rows() { return Array.prototype.slice.call(document.querySelectorAll('.hd-row[data-id]')); }
    function rowCheck(r) { return r.querySelector('.hd-check'); }
    function selected() { return rows().filter(function (r) { var c = rowCheck(r); return c && c.checked; }); }

    function params(row) {
        var out = {};
        row.querySelectorAll('[data-param]').forEach(function (el) { out[el.dataset.param] = el.value.trim(); });
        return out;
    }
    function missing(row) {
        var bad = [];
        row.querySelectorAll('[data-param][data-required="1"]').forEach(function (el) { if (!el.value.trim()) bad.push(el); });
        return bad;
    }
    function fill(cmd, p) { return cmd.replace(/\{(\w+)\}/g, function (m, k) { return (p[k] !== undefined && p[k] !== '') ? p[k] : m; }); }
    function commands(row) {
        var pre = row.querySelector('.hd-cli');
        if (!pre) return [];
        var list = JSON.parse(pre.dataset.cli);
        var p = params(row);
        return list.map(function (c) { return fill(c, p); });
    }
    function refreshCli(row) {
        var pre = row.querySelector('.hd-cli');
        if (pre) pre.textContent = commands(row).join('\n');
    }
    function title(row) { return row.querySelector('.profile-name').textContent; }

    function refresh() {
        rows().forEach(function (r) {
            var c = rowCheck(r);
            if (!c) return;
            r.classList.toggle('hd-selected', c.checked);
        });
        var n = selected().length;
        countEl.textContent = n ? I.selected.replace('{n}', n) : I.none_selected;
        runBtn.disabled = n === 0;
    }

    document.querySelectorAll('.hd-check').forEach(function (c) { c.addEventListener('change', refresh); });
    document.querySelectorAll('.hd-row .hd-input').forEach(function (el) {
        el.addEventListener('input', function () { refreshCli(el.closest('.hd-row')); });
        el.addEventListener('click', function (e) { e.stopPropagation(); });
    });
    rows().forEach(refreshCli);

    function visible(r) { return !r.classList.contains('hd-hidden'); }
    function setAll(fn) { rows().forEach(function (r) { var c = rowCheck(r); if (c && visible(r)) c.checked = fn(r); }); refresh(); }

    /* Filter über die Kennzahl-Kacheln: Klick filtert, erneuter Klick (oder "Befunde") hebt auf */
    var currentFilter = 'all';
    function matches(r, f) {
        if (f === 'all') return true;
        if (f === 'fixable') return r.dataset.fixable === '1';
        if (f === 'info') return r.dataset.fixable === '0';
        return r.classList.contains('hd-' + f);
    }
    function applyFilter(f) {
        currentFilter = f;
        document.querySelectorAll('.hd-kpi').forEach(function (k) { k.classList.toggle('hd-kpi-active', k.dataset.filter === f && f !== 'all'); });
        rows().forEach(function (r) { r.classList.toggle('hd-hidden', !matches(r, f)); });
        document.querySelectorAll('section[id^="section-hd-"]').forEach(function (sec) {
            if (sec.id === 'section-hd-manual') return;
            var shown = sec.querySelectorAll('.hd-row[data-id]:not(.hd-hidden)').length;
            sec.classList.toggle('hd-hidden', shown === 0);
            var cnt = sec.querySelector('.section-title .count'); if (cnt) cnt.textContent = shown;
        });
        refresh();
    }
    document.querySelectorAll('.hd-kpi').forEach(function (k) {
        function go() { applyFilter(currentFilter === k.dataset.filter ? 'all' : k.dataset.filter); }
        k.addEventListener('click', go);
        k.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
    });
    document.getElementById('hd-sel-safe').addEventListener('click', function () { setAll(function (r) { return r.dataset.safe === '1'; }); });
    document.getElementById('hd-sel-none').addEventListener('click', function () { setAll(function () { return false; }); });
    var expandBtn = document.getElementById('hd-expand');
    expandBtn.addEventListener('click', function () {
        var details = document.querySelectorAll('.hd-row .profile-details');
        var anyClosed = Array.prototype.some.call(details, function (d) { return !d.classList.contains('open'); });
        details.forEach(function (d) { d.classList.toggle('open', anyClosed); });
        expandBtn.textContent = anyClosed ? I.collapse_all : I.expand_all;
    });

    function download(name, text) {
        var url = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }));
        var a = document.createElement('a'); a.href = url; a.download = name; document.body.appendChild(a); a.click();
        document.body.removeChild(a); setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    }
    function esc(s) { var d = document.createElement('div'); d.textContent = s == null ? '' : String(s); return d.innerHTML; }
    function close() { modal.hidden = true; body.innerHTML = ''; }
    cancelBtn.addEventListener('click', close);
    modal.addEventListener('click', function (e) { if (e.target === modal) close(); });
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && !modal.hidden) close(); });

    runBtn.addEventListener('click', function () {
        var sel = selected();
        if (!sel.length) return;
        var firstBad = null;
        sel.forEach(function (r) {
            var bad = missing(r);
            r.classList.toggle('hd-invalid', bad.length > 0);
            if (bad.length && !firstBad) firstBad = { row: r, el: bad[0] };
        });
        if (firstBad) {
            firstBad.row.querySelector('.profile-details').classList.add('open');
            firstBad.el.focus();
            alertInline(I.missing + ': ' + title(firstBad.row));
            return;
        }
        var html = '<div class="hd-confirm-list">';
        var dangers = [];
        sel.forEach(function (r) {
            html += '<div class="hd-confirm-item"><strong>' + esc(title(r)) + '</strong>';
            if (r.dataset.danger) {
                dangers.push(r);
                html += ' <span class="hd-tag hd-tag-danger">⚠</span>';
            }
            html += '<pre>' + esc(commands(r).join('\n')) + '</pre></div>';
        });
        html += '</div>';
        if (dangers.length) {
            html += '<div class="hd-ackbox"><p>' + esc(I.danger_ack) + '</p>';
            dangers.forEach(function (r) {
                html += '<label><input type="checkbox" class="hd-ack" data-id="' + esc(r.dataset.id) + '"> ' + esc(title(r)) + '</label>';
            });
            html += '</div>';
        }
        html += '<div class="hd-rollback"><button type="button" class="btn btn-sm" id="hd-pre-undo">' + esc(I.rollback_pre) + '</button> <span class="hd-note">' + esc(I.rollback_hint) + '</span></div>';
        body.innerHTML = html;
        var pre = document.getElementById('hd-pre-undo');
        pre.addEventListener('click', function () {
            var items = sel.map(function (r) { return { id: r.dataset.id, params: params(r) }; });
            pre.disabled = true;
            fetch(bar.dataset.url.replace(/apply$/, 'undo'), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ items: items }) })
                .then(function (r) { return r.json(); })
                .then(function (j) { if (j.success) { download(j.filename, j.text); } else { alertInline(j.message || I.net_error); } })
                .catch(function () { alertInline(I.net_error); })
                .then(function () { pre.disabled = false; });
        });
        okBtn.disabled = dangers.length > 0;
        okBtn.textContent = okBtn.dataset.label || (okBtn.dataset.label = okBtn.textContent);
        body.querySelectorAll('.hd-ack').forEach(function (a) {
            a.addEventListener('change', function () {
                okBtn.disabled = !Array.prototype.every.call(body.querySelectorAll('.hd-ack'), function (x) { return x.checked; });
            });
        });
        modal.hidden = false;
        okBtn.hidden = false;
        cancelBtn.textContent = cancelBtn.dataset.label || (cancelBtn.dataset.label = cancelBtn.textContent);
    });

    function alertInline(msg) {
        var t = document.getElementById('hd-toast');
        if (!t) { t = document.createElement('div'); t.id = 'hd-toast'; t.className = 'hd-toast'; document.body.appendChild(t); }
        t.textContent = msg; t.classList.add('show');
        setTimeout(function () { t.classList.remove('show'); }, 4000);
    }

    okBtn.addEventListener('click', function () {
        var sel = selected();
        var items = sel.map(function (r) { return { id: r.dataset.id, params: params(r) }; });
        var ack = Array.prototype.filter.call(body.querySelectorAll('.hd-ack'), function (a) { return a.checked; }).map(function (a) { return a.dataset.id; });
        okBtn.disabled = true; cancelBtn.disabled = true;
        body.innerHTML = '<p class="hd-running">' + esc(I.running) + '</p>';
        fetch(bar.dataset.url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ items: items, ack: ack }) })
            .then(function (r) { return r.json().then(function (j) { return { status: r.status, json: j }; }); })
            .then(function (res) { showResult(res.json); })
            .catch(function () { body.innerHTML = '<p class="hd-warn">' + esc(I.net_error) + '</p>'; finish(false); });
    });

    function finish(reload) {
        cancelBtn.disabled = false;
        cancelBtn.textContent = reload ? I.reload : I.close;
        okBtn.hidden = true;
        cancelBtn.onclick = function () { if (reload) { window.location.href = window.location.pathname; } else { close(); } };
    }

    function showResult(j) {
        if (!j.results) { body.innerHTML = '<p class="hd-warn">' + esc(j.message || I.net_error) + '</p>'; finish(false); return; }
        var html = '<h4>' + esc(I.done) + '</h4><ul class="hd-results">';
        j.results.forEach(function (r) {
            var cls = r.skipped ? 'skip' : (r.ok ? 'ok' : 'fail');
            var label = r.skipped ? I.skipped : (r.ok ? I.ok : I.failed);
            html += '<li class="hd-res-' + cls + '"><strong>' + esc(r.title ? (r.title.de || r.title.en) : r.id) + '</strong> – ' + esc(label);
            if (r.message) html += '<div class="hd-res-msg">' + esc(r.message) + '</div>';
            (r.steps || []).forEach(function (s) {
                html += '<div class="hd-res-step ' + (s.ok ? 'ok' : 'fail') + '">' + (s.ok ? '✓ ' : '✗ ') + esc(s.name) + (s.error ? ': ' + esc(s.error) : '') + '</div>';
            });
            html += '</li>';
        });
        html += '</ul>';
        if (j.rollback) {
            html += '<div class="hd-rollback"><button type="button" class="btn btn-enable" id="hd-dl-undo">' + esc(I.rollback_dl) + '</button> <span class="hd-note">' + esc(I.rollback_hint_after) + '</span></div>';
        }
        body.innerHTML = html;
        if (j.rollback) {
            document.getElementById('hd-dl-undo').addEventListener('click', function () { download(j.rollback_filename, j.rollback); });
        }
        finish(true);
    }

    /* Browser stellt Formularzustand beim Neuladen/Zurück wieder her: Haken bewusst immer entfernt */
    function resetChecks() { document.querySelectorAll('.hd-check').forEach(function (c) { c.checked = false; }); applyFilter('all'); }
    window.addEventListener('pageshow', resetChecks);
    resetChecks();
})();
