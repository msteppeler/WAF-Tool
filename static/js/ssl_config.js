/* SSL-Konfiguration: Default-Profil aktivieren, Katalog-Profile anlegen, Profil per Drag & Drop an einen vServer binden. */

var SSL_T = (function () {
    var el = document.getElementById('ssl-i18n');
    try { return el ? JSON.parse(el.textContent) : {}; } catch (e) { return {}; }
})();

function sslEl(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
}

function sslToast(message, isError) {
    var toast = sslEl('div', 'sql-toast' + (isError ? ' sql-toast-error' : ''), message);
    document.body.appendChild(toast);
    setTimeout(function () { toast.remove(); }, 15000);
}

function sslCatalog() {
    var el = document.getElementById('ssl-catalog-data');
    try { return el ? JSON.parse(el.textContent) : []; } catch (e) { return []; }
}

function sslDialog(title) {
    var overlay = sslEl('div', 'sql-dialog-overlay');
    var dialog = sslEl('div', 'sql-dialog');
    dialog.setAttribute('role', 'dialog');
    dialog.setAttribute('aria-modal', 'true');
    overlay.appendChild(dialog);
    dialog.appendChild(sslEl('h3', 'sql-dialog-title', title));
    return { overlay: overlay, dialog: dialog };
}

/* Buttons + Absenden. buildRequest() liefert {url, body} oder einen Fehlertext; null = nur Schliessen. */
function sslFinish(parts, submitLabel, buildRequest, options) {
    options = options || {};
    var dialog = parts.dialog;
    var errorLine = sslEl('div', 'sql-dialog-error');
    dialog.appendChild(errorLine);
    var actions = sslEl('div', 'sql-dialog-actions');
    var cancel = sslEl('button', 'sql-dialog-cancel', options.closeOnly ? SSL_T.close : SSL_T.cancel);
    cancel.type = 'button';
    actions.appendChild(cancel);
    var submit = null;
    if (submitLabel) {
        submit = sslEl('button', 'sql-dialog-submit', submitLabel);
        submit.type = 'button';
        actions.appendChild(submit);
    }
    dialog.appendChild(actions);
    function close() { document.removeEventListener('keydown', onKey); parts.overlay.remove(); }
    function onKey(event) { if (event.key === 'Escape') close(); }
    document.addEventListener('keydown', onKey);
    cancel.addEventListener('click', close);
    if (submit) {
        submit.addEventListener('click', function () {
            var request = buildRequest();
            if (typeof request === 'string') { errorLine.textContent = request; return; }
            submit.disabled = true; cancel.disabled = true; errorLine.textContent = '';
            fetch(request.url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(request.body) })
                .then(function (r) { return r.json().then(function (data) { return { status: r.status, data: data }; }); })
                .then(function (result) {
                    if (result.status === 401) { close(); sslToast(SSL_T.session_expired, true); return; }
                    if (result.data.success) {
                        close();
                        sslToast(result.data.message, false);
                        setTimeout(function () { window.location.reload(); }, 2500);
                    } else {
                        submit.disabled = false; cancel.disabled = false;
                        errorLine.textContent = result.data.message || '';
                    }
                })
                .catch(function () {
                    submit.disabled = false; cancel.disabled = false;
                    errorLine.textContent = SSL_T.network_error;
                });
        });
    }
    document.body.appendChild(parts.overlay);
    return close;
}

function openSslDefaultDialog() {
    var parts = sslDialog(SSL_T.default_title);
    parts.dialog.appendChild(sslEl('p', 'sql-dialog-note', SSL_T.default_text));
    var row = sslEl('label', 'ssl-check-row');
    var box = document.createElement('input');
    box.type = 'checkbox';
    row.appendChild(box);
    row.appendChild(sslEl('span', null, SSL_T.default_backup));
    parts.dialog.appendChild(row);
    sslFinish(parts, SSL_T.default_submit, function () {
        if (!box.checked) return SSL_T.default_backup;
        return { url: '/ssl/default-profile/enable', body: { backup_confirmed: true } };
    });
}

function sslFindCatalog(name) {
    return sslCatalog().filter(function (c) { return c.name === name; })[0];
}

function sslSuiteList(entry) {
    var list = sslEl('ul', 'ssl-list');
    entry.suites.forEach(function (s) {
        var li = sslEl('li', s.available ? '' : 'ssl-unavailable', s.suite);
        if (!s.available) li.title = SSL_T.unavailable;
        list.appendChild(li);
    });
    return list;
}

function openSslCatalogDialog(name) {
    var entry = sslFindCatalog(name);
    if (!entry) return;
    var parts = sslDialog(name);
    parts.dialog.appendChild(sslEl('p', 'sql-dialog-note', entry.reference + ' – ' + entry.notes));
    parts.dialog.appendChild(sslEl('p', 'sql-dialog-help', SSL_T.verify_note));
    parts.dialog.appendChild(sslEl('p', 'sql-dialog-note', SSL_T.ciphers + ':'));
    parts.dialog.appendChild(sslSuiteList(entry));
    parts.dialog.appendChild(sslEl('p', 'sql-dialog-note', SSL_T.curves + ': ' + entry.curves.join(', ')));
    sslFinish(parts, null, null, { closeOnly: true });
}

function openSslCreateDialog(name) {
    var entry = sslFindCatalog(name);
    var parts = sslDialog(SSL_T.create_title + ': ' + name);
    parts.dialog.appendChild(sslEl('p', 'sql-dialog-note', SSL_T.create_text));
    if (entry) {
        parts.dialog.appendChild(sslSuiteList(entry));
        (entry.profiles || []).forEach(function (p) {
            parts.dialog.appendChild(sslEl('p', 'sql-dialog-note', SSL_T.bundle_profile + ' ' + p.name + ' (' + (p.kind === 'backend' ? SSL_T.type_backend : SSL_T.type_frontend) + '):'));
            var dl = sslEl('dl', 'ssl-settings');
            p.settings.forEach(function (st) { dl.appendChild(sslEl('dt', '', st[0])); dl.appendChild(sslEl('dd', '', st[1])); });
            if (p.curves && p.curves.length) { dl.appendChild(sslEl('dt', '', SSL_T.curves)); dl.appendChild(sslEl('dd', '', p.curves.join(', '))); }
            parts.dialog.appendChild(dl);
        });
    }
    parts.dialog.appendChild(sslEl('p', 'sql-dialog-help', SSL_T.verify_note));
    sslFinish(parts, SSL_T.create_submit, function () {
        return { url: '/ssl/create-cipher-group', body: { name: name } };
    });
}

/* Details eines vorhandenen Profils (Ciphers/Kurven); bei eigenen Profilen: einzelne Eintraege loesen, Profil loeschen. */
function openSslProfileDialog(name) {
    var parts = sslDialog(name);
    var holder = sslEl('div', null, SSL_T.loading);
    parts.dialog.appendChild(holder);
    var card = document.querySelector('.profile-card[data-profile-name="' + name.replace(/"/g, '\\"') + '"]');
    var editable = card && card.dataset.editable === '1';
    if (editable) {
        var del = sslEl('button', 'sql-dialog-cancel', SSL_T.delete_profile);
        del.type = 'button';
        del.addEventListener('click', function () { parts.overlay.remove(); openSslDeleteDialog(name); });
        parts.dialog.appendChild(del);
    } else {
        parts.dialog.appendChild(sslEl('p', 'sql-dialog-help', SSL_T.builtin_readonly));
    }
    sslFinish(parts, null, null, { closeOnly: true });
    fetch('/ssl/profile/' + encodeURIComponent(name))
        .then(function (r) { return r.json(); })
        .then(function (data) {
            holder.textContent = '';
            if (data.settings && data.settings.length) {
                holder.appendChild(sslEl('p', 'sql-dialog-note', SSL_T.settings + ':'));
                var dl = sslEl('dl', 'ssl-settings');
                data.settings.forEach(function (st) {
                    dl.appendChild(sslEl('dt', '', st.key));
                    dl.appendChild(sslEl('dd', '', st.value));
                });
                holder.appendChild(dl);
            }
            [[SSL_T.ciphers, data.ciphers], [SSL_T.curves, data.curves]].forEach(function (pair) {
                holder.appendChild(sslEl('p', 'sql-dialog-note', pair[0] + ':'));
                var list = sslEl('ul', 'ssl-list');
                (pair[1] || []).forEach(function (item) {
                    var li = sslEl('li', '', item.name + (item.type === 'group' ? ' [' + SSL_T.item_group + ']' : ''));
                    if (editable && data.editable) {
                        var x = sslEl('button', 'ssl-item-x', '✕');
                        x.type = 'button';
                        x.title = SSL_T.item_remove;
                        x.addEventListener('click', function () { parts.overlay.remove(); openSslItemDialog('unbind', name, item.type, item.name); });
                        li.appendChild(x);
                    }
                    list.appendChild(li);
                });
                if (!(pair[1] || []).length) list.appendChild(sslEl('li', '', SSL_T.none));
                holder.appendChild(list);
            });
        })
        .catch(function () { holder.textContent = SSL_T.network_error; });
}

function sslItemLabel(type) { return type === 'curve' ? SSL_T.item_curve : type === 'group' ? SSL_T.item_group : SSL_T.item_cipher; }

function openSslItemDialog(action, profileName, itemType, itemName) {
    var bind = action === 'bind';
    var parts = sslDialog(bind ? SSL_T.item_bind_title : SSL_T.item_unbind_title);
    parts.dialog.appendChild(sslContext([[SSL_T.profile, profileName], [sslItemLabel(itemType), itemName]]));
    parts.dialog.appendChild(sslEl('p', 'sql-dialog-note', bind ? SSL_T.item_bind_text : SSL_T.item_unbind_text));
    var modeBox = sslEl('div', 'ssl-mode-box');
    modeBox.hidden = true;
    parts.dialog.appendChild(modeBox);
    var mode = 'append';
    /* Gruppe auf ein Profil mit vorhandenen Eintraegen: unten anhaengen oder ersetzen */
    if (bind && itemType === 'group') {
        fetch('/ssl/profile/' + encodeURIComponent(profileName))
            .then(function (r) { return r.json(); })
            .then(function (data) {
                var count = (data.ciphers || []).length;
                if (!count) return;
                modeBox.hidden = false;
                modeBox.appendChild(sslEl('p', 'sql-dialog-note', SSL_T.mode_title + ':'));
                [['append', SSL_T.mode_append], ['replace', SSL_T.mode_replace]].forEach(function (o) {
                    var label = sslEl('label', 'ssl-mode-row');
                    var radio = document.createElement('input');
                    radio.type = 'radio'; radio.name = 'ssl-item-mode'; radio.value = o[0]; radio.checked = o[0] === 'append';
                    radio.addEventListener('change', function () { if (radio.checked) { mode = o[0]; warn.hidden = o[0] !== 'replace'; } });
                    label.appendChild(radio);
                    label.appendChild(document.createTextNode(' ' + o[1].replace('{count}', count)));
                    modeBox.appendChild(label);
                });
                var warn = sslEl('p', 'sql-dialog-help', SSL_T.mode_replace_warn);
                warn.hidden = true;
                modeBox.appendChild(warn);
            })
            .catch(function () { /* ohne Auswahl: Standard = anhaengen */ });
    }
    sslFinish(parts, bind ? SSL_T.bind_submit : SSL_T.item_remove, function () {
        var body = { profile_name: profileName, item_type: itemType, item_name: itemName };
        if (bind && itemType === 'group') body.mode = mode;
        return { url: '/ssl/profile-item/' + action, body: body };
    });
}

function openSslGroupDetailsDialog(name) {
    var parts = sslDialog(name);
    var holder = sslEl('div', null, SSL_T.loading);
    parts.dialog.appendChild(holder);
    sslFinish(parts, null, null, { closeOnly: true });
    fetch('/ssl/cipher-group/' + encodeURIComponent(name))
        .then(function (r) { return r.json(); })
        .then(function (data) {
            holder.textContent = '';
            holder.appendChild(sslEl('p', 'sql-dialog-note', SSL_T.group_members + ':'));
            var list = sslEl('ul', 'ssl-list');
            (data.ciphers || []).forEach(function (c) { list.appendChild(sslEl('li', '', c)); });
            if (!(data.ciphers || []).length) list.appendChild(sslEl('li', '', SSL_T.none));
            holder.appendChild(list);
            if (!(data.ciphers || []).length) {
                holder.appendChild(sslEl('p', 'sql-dialog-help', SSL_T.group_members_empty + ' ' + (data.tried || []).join(', ')));
            }
        })
        .catch(function () { holder.textContent = SSL_T.network_error; });
}

/* Eigene CipherGroup: Cipher auswaehlen (Reihenfolge der Auswahl = Prioritaet) */
function openSslGroupDialog() {
    var parts = sslDialog(SSL_T.group_add);
    var name = document.createElement('input'); name.type = 'text'; name.maxLength = 127; name.className = 'ssl-input'; name.id = 'ssl-group-name';
    name.placeholder = SSL_T.group_name;
    parts.dialog.appendChild(name);
    parts.dialog.appendChild(sslEl('p', 'sql-dialog-note', SSL_T.group_pick));
    var search = document.createElement('input'); search.type = 'search'; search.className = 'ssl-search'; search.placeholder = SSL_T.palette_search || '';
    parts.dialog.appendChild(search);
    var selectedLine = sslEl('p', 'sql-dialog-help', '');
    var box = sslEl('div', 'ssl-group-pick');
    var chosen = [];
    var rows = [];
    document.querySelectorAll('.ssl-chip[data-item-type="cipher"]').forEach(function (chip) {
        var label = sslEl('label', 'ssl-pick-row');
        var cb = document.createElement('input'); cb.type = 'checkbox'; cb.value = chip.dataset.itemName;
        cb.addEventListener('change', function () {
            var i = chosen.indexOf(cb.value);
            if (cb.checked && i < 0) chosen.push(cb.value);
            if (!cb.checked && i >= 0) chosen.splice(i, 1);
            selectedLine.textContent = SSL_T.group_selected + ': ' + chosen.length + (chosen.length ? ' – ' + chosen.join(', ') : '');
        });
        label.appendChild(cb); label.appendChild(document.createTextNode(' ' + chip.dataset.itemName));
        if (chip.classList.contains('ssl-chip-weak')) label.classList.add('ssl-pick-weak');
        box.appendChild(label); rows.push(label);
    });
    search.addEventListener('input', function () {
        var q = search.value.trim().toLowerCase();
        rows.forEach(function (r) { r.hidden = q !== '' && r.textContent.toLowerCase().indexOf(q) === -1; });
    });
    parts.dialog.appendChild(box);
    selectedLine.textContent = SSL_T.group_selected + ': 0';
    parts.dialog.appendChild(selectedLine);
    sslFinish(parts, SSL_T.group_submit, function () {
        return { url: '/ssl/create-custom-group', body: { name: name.value.trim(), ciphers: chosen.slice() } };
    });
}

function openSslGroupAddDialog(group, cipher) {
    var parts = sslDialog(SSL_T.group_add_title);
    parts.dialog.appendChild(sslContext([[SSL_T.group, group], [SSL_T.item_cipher, cipher]]));
    parts.dialog.appendChild(sslEl('p', 'sql-dialog-note', SSL_T.group_add_text));
    sslFinish(parts, SSL_T.group_add_submit, function () { return { url: '/ssl/group-item/bind', body: { group: group, cipher: cipher } }; });
}

function openSslCipherGroupDeleteDialog(name) {
    var parts = sslDialog(SSL_T.group_delete_title);
    parts.dialog.appendChild(sslContext([[SSL_T.item_group, name]]));
    parts.dialog.appendChild(sslEl('p', 'sql-dialog-note', SSL_T.group_delete_text));
    sslFinish(parts, SSL_T.delete_submit, function () { return { url: '/ssl/delete-cipher-group', body: { name: name } }; });
}

/* Update-Pruefung: schaut bei BSI/NIST nach neueren Ausgaben (aendert den Katalog nicht). */
function checkSslUpdates(button) {
    var parts = sslDialog(SSL_T.upd_title);
    var body = sslEl('div', 'ssl-upd-body', SSL_T.upd_checking);
    parts.dialog.appendChild(body);
    sslFinish(parts, null, null, { closeOnly: true });
    button.disabled = true;
    fetch('/ssl/check-updates', { method: 'POST' })
        .then(function (r) { return r.json(); })
        .then(function (data) {
            body.textContent = '';
            (data.results || []).forEach(function (res) {
                var row = sslEl('div', 'ssl-upd-row');
                row.dataset.source = res.source;
                row.dataset.status = res.status;
                row.appendChild(sslEl('strong', '', res.label));
                row.appendChild(sslEl('div', 'ssl-facts', SSL_T.upd_catalog + ': ' + res.catalog + (res.found ? ' · ' + SSL_T.upd_found + ': ' + res.found : '')));
                var key = { current: 'upd_current', 'new': 'upd_new', review: 'upd_review', unknown: 'upd_unknown', unreachable: 'upd_unreachable' }[res.status] || 'upd_unknown';
                row.appendChild(sslEl('div', res.status === 'new' ? 'ssl-upd-new' : 'ssl-facts', SSL_T[key]));
                if (res.suggestion) {
                    var sug = sslEl('div', 'ssl-upd-suggest', (res.suggestion_exists ? SSL_T.upd_suggest_exists : SSL_T.upd_suggest).replace('{name}', res.suggestion));
                    sug.dataset.suggestion = res.suggestion;
                    row.appendChild(sug);
                }
                var link = sslEl('a', 'category-details-link', SSL_T.upd_open);
                link.href = res.url; link.target = '_blank'; link.rel = 'noopener noreferrer';
                row.appendChild(link);
                body.appendChild(row);
            });
            body.appendChild(sslEl('p', 'sql-dialog-help', SSL_T.upd_hint));
        })
        .catch(function () { body.textContent = SSL_T.network_error; })
        .then(function () { button.disabled = false; });
}

function openSslDeleteDialog(name) {
    var parts = sslDialog(SSL_T.delete_title);
    parts.dialog.appendChild(sslContext([[SSL_T.profile, name]]));
    parts.dialog.appendChild(sslEl('p', 'sql-dialog-note', SSL_T.delete_text));
    sslFinish(parts, SSL_T.delete_submit, function () { return { url: '/ssl/delete-profile', body: { profile_name: name } }; });
}

/* Eigenes Profil anlegen */
function openSslCustomDialog(presetKind) {
    var parts = sslDialog(SSL_T.custom_title);
    var form = sslEl('div', 'ssl-form');
    function field(label, control, extraClass) {
        var row = sslEl('label', 'ssl-field' + (extraClass ? ' ' + extraClass : ''));
        row.appendChild(sslEl('span', 'ssl-field-label', label));
        row.appendChild(control);
        form.appendChild(row);
        return row;
    }
    function checkbox(checked) { var c = document.createElement('input'); c.type = 'checkbox'; c.checked = !!checked; return c; }
    var name = document.createElement('input'); name.type = 'text'; name.maxLength = 127; name.placeholder = 'z.B. Intern_2026';
    field(SSL_T.f_name, name);
    form.appendChild(sslEl('div', 'sql-dialog-help', SSL_T.f_name_hint));
    var kind = document.createElement('select');
    [['frontend', SSL_T.type_frontend], ['backend', SSL_T.type_backend]].forEach(function (o) {
        var opt = document.createElement('option'); opt.value = o[0]; opt.textContent = o[1]; kind.appendChild(opt);
    });
    if (presetKind === 'backend') kind.value = 'backend';
    field(SSL_T.f_kind, kind);
    var protos = {};
    var pbox = sslEl('div', 'ssl-protos');
    [['ssl3', 'SSL 3.0', false], ['tls1', 'TLS 1.0', false], ['tls11', 'TLS 1.1', false], ['tls12', 'TLS 1.2', true], ['tls13', 'TLS 1.3', true]].forEach(function (p) {
        var l = sslEl('label', 'ssl-proto');
        protos[p[0]] = checkbox(p[2]);
        l.appendChild(protos[p[0]]); l.appendChild(sslEl('span', null, ' ' + p[1]));
        pbox.appendChild(l);
    });
    field(SSL_T.f_protocols, pbox);
    var warn = sslEl('div', 'sql-dialog-warn', SSL_T.f_legacy_warn);
    warn.hidden = true;
    form.appendChild(warn);
    function updateWarn() { warn.hidden = !(protos.ssl3.checked || protos.tls1.checked || protos.tls11.checked); }
    Object.keys(protos).forEach(function (k) { protos[k].addEventListener('change', updateWarn); });
    var deny = document.createElement('select');
    ['ALL', 'FRONTEND_CLIENT', 'FRONTEND_CLIENTSERVER', 'NONSECURE', 'NO'].forEach(function (v) {
        var opt = document.createElement('option'); opt.value = v; opt.textContent = v; deny.appendChild(opt);
    });
    field(SSL_T.f_denyreneg, deny);
    var reuse = checkbox(true); field(SSL_T.f_sessreuse, reuse);
    var timeout = document.createElement('input'); timeout.type = 'number'; timeout.min = 1; timeout.max = 86400; timeout.value = 120;
    field(SSL_T.f_sesstimeout, timeout);
    var sni = checkbox(false); var sniRow = field(SSL_T.f_sni, sni, 'ssl-fe-only');
    var hsts = checkbox(false); var hstsRow = field(SSL_T.f_hsts, hsts, 'ssl-fe-only');
    var maxage = document.createElement('input'); maxage.type = 'number'; maxage.min = 0; maxage.max = 63072000; maxage.value = 31536000;
    var maxRow = field(SSL_T.f_hsts_maxage, maxage, 'ssl-fe-only');
    var clear = checkbox(true); field(SSL_T.f_clear_defaults, clear);
    function updateKind() {
        var fe = kind.value === 'frontend';
        [sniRow, hstsRow, maxRow].forEach(function (r) { r.hidden = !fe; });
    }
    kind.addEventListener('change', updateKind); updateKind();
    parts.dialog.appendChild(form);
    sslFinish(parts, SSL_T.custom_submit, function () {
        if (!name.value.trim()) return SSL_T.name_required;
        var p = {};
        Object.keys(protos).forEach(function (k) { p[k] = protos[k].checked; });
        return { url: '/ssl/create-custom-profile', body: {
            name: name.value.trim(), kind: kind.value, clear_defaults: clear.checked,
            settings: { protocols: p, denysslreneg: deny.value, sessreuse: reuse.checked, sesstimeout: parseInt(timeout.value, 10),
                        snienable: sni.checked, hsts: hsts.checked, hsts_maxage: parseInt(maxage.value, 10) } } };
    });
}

function sslTargetLabel(row) {
    var t = row.dataset.targetType;
    return row.dataset.targetName + ' (' + (t === 'vserver' ? row.dataset.vserverType.toUpperCase() : t === 'service' ? 'Service' : 'ServiceGroup') + ')';
}

function sslRequest(row, action, extra) {
    var backend = row.dataset.targetType !== 'vserver';
    var url = '/ssl/' + (action === 'bind' ? 'bind' : 'unbind') + (backend ? '-backend' : '') + '-profile';
    var body = backend ? { target_type: row.dataset.targetType, name: row.dataset.targetName }
                       : { vserver_name: row.dataset.targetName };
    if (extra) body.profile_name = extra;
    return { url: url, body: body };
}

function sslContext(rows) {
    var context = sslEl('div', 'sql-dialog-context');
    rows.forEach(function (pair) {
        var r = sslEl('div', 'sql-dialog-context-row');
        r.appendChild(sslEl('span', 'k', pair[0]));
        r.appendChild(sslEl('span', 'v', pair[1]));
        context.appendChild(r);
    });
    return context;
}

function openSslBindDialog(profileName, row) {
    var vserver = row.dataset.targetType === 'vserver';
    var current = row.dataset.currentProfile;
    var parts = sslDialog(SSL_T.bind_title);
    parts.dialog.appendChild(sslContext([[SSL_T.profile, profileName], [vserver ? SSL_T.vserver : SSL_T.service, sslTargetLabel(row)]]));
    parts.dialog.appendChild(sslEl('p', 'sql-dialog-note', vserver ? SSL_T.bind_text : SSL_T.bind_backend_text));
    if (current) parts.dialog.appendChild(sslEl('p', 'sql-dialog-warn', SSL_T.bind_replace.replace('{current}', current)));
    sslFinish(parts, SSL_T.bind_submit, function () { return sslRequest(row, 'bind', profileName); });
}

function openSslUnbindDialog(row) {
    var vserver = row.dataset.targetType === 'vserver';
    var parts = sslDialog(SSL_T.unbind_title);
    parts.dialog.appendChild(sslContext([[SSL_T.profile, row.dataset.currentProfile], [vserver ? SSL_T.vserver : SSL_T.service, sslTargetLabel(row)]]));
    parts.dialog.appendChild(sslEl('p', 'sql-dialog-note', vserver ? SSL_T.unbind_text : SSL_T.unbind_backend_text));
    sslFinish(parts, SSL_T.unbind_submit, function () { return sslRequest(row, 'unbind'); });
}

document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('.ssl-chip, .ssl-group-card').forEach(function (chip) {
        chip.addEventListener('dragstart', function (event) {
            event.dataTransfer.setData('text/plain', chip.dataset.itemName);
            event.dataTransfer.setData('application/x-ssl-item', chip.dataset.itemType);
            event.dataTransfer.effectAllowed = 'copy';
        });
    });
    document.querySelectorAll('.profile-card[data-editable="1"]').forEach(function (card) {
        card.addEventListener('dragover', function (event) { event.preventDefault(); event.dataTransfer.dropEffect = 'copy'; });
        card.addEventListener('dragenter', function (event) { event.preventDefault(); card.classList.add('drop-target'); });
        card.addEventListener('dragleave', function (event) { if (!card.contains(event.relatedTarget)) card.classList.remove('drop-target'); });
        card.addEventListener('drop', function (event) {
            event.preventDefault();
            card.classList.remove('drop-target');
            var itemType = event.dataTransfer.getData('application/x-ssl-item');
            var itemName = event.dataTransfer.getData('text/plain');
            if (!itemType || !itemName) return;
            if (itemType === 'curve' && card.dataset.profileKind === 'backend') { sslToast(SSL_T.curves + ': ' + SSL_T.wrong_fe, true); return; }
            openSslItemDialog('bind', card.dataset.profileName, itemType, itemName);
        });
    });
    document.querySelectorAll('.ssl-group-card[data-group-editable="1"]').forEach(function (card) {
        card.addEventListener('dragover', function (event) { event.preventDefault(); event.dataTransfer.dropEffect = 'copy'; });
        card.addEventListener('dragenter', function (event) { event.preventDefault(); card.classList.add('drop-target'); });
        card.addEventListener('dragleave', function (event) { if (!card.contains(event.relatedTarget)) card.classList.remove('drop-target'); });
        card.addEventListener('drop', function (event) {
            event.preventDefault(); event.stopPropagation();
            card.classList.remove('drop-target');
            if (event.dataTransfer.getData('application/x-ssl-item') !== 'cipher') { sslToast(SSL_T.group_add_only_cipher, true); return; }
            var cipher = event.dataTransfer.getData('text/plain');
            if (cipher) openSslGroupAddDialog(card.dataset.itemName, cipher);
        });
    });
    var search = document.getElementById('ssl-palette-search');
    if (search) search.addEventListener('input', function () {
        var q = search.value.trim().toLowerCase();
        document.querySelectorAll('.ssl-chip').forEach(function (chip) { chip.hidden = q !== '' && chip.dataset.itemName.toLowerCase().indexOf(q) === -1; });
    });
    document.querySelectorAll('.profile-card[data-profile-name][draggable="true"]').forEach(function (card) {
        card.addEventListener('dragstart', function (event) {
            event.dataTransfer.setData('text/plain', card.dataset.profileName);
            event.dataTransfer.setData('application/x-ssl-kind', card.dataset.profileKind || 'frontend');
            event.dataTransfer.effectAllowed = 'copy';
            card.classList.add('dragging');
        });
        card.addEventListener('dragend', function () { card.classList.remove('dragging'); });
    });
    document.querySelectorAll('.vserver-row').forEach(function (row) {
        row.addEventListener('dragover', function (event) { event.preventDefault(); event.dataTransfer.dropEffect = 'copy'; });
        row.addEventListener('dragenter', function (event) { event.preventDefault(); row.classList.add('drop-target'); });
        row.addEventListener('dragleave', function (event) { if (!row.contains(event.relatedTarget)) row.classList.remove('drop-target'); });
        row.addEventListener('drop', function (event) {
            event.preventDefault();
            row.classList.remove('drop-target');
            if (event.dataTransfer.getData('application/x-ssl-item')) return;
            var profileName = event.dataTransfer.getData('text/plain');
            if (!profileName) return;
            var kind = event.dataTransfer.getData('application/x-ssl-kind') || 'frontend';
            if (kind !== row.dataset.accepts) { sslToast(kind === 'frontend' ? SSL_T.wrong_fe : SSL_T.wrong_be, true); return; }
            openSslBindDialog(profileName, row);
        });
    });
});
