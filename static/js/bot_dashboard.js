/* BOT-Dashboard: ON/OFF-Checks eines Bot-Profils sofort speichern.
 * Bei einem Fehler wird die Checkbox auf den vorherigen Zustand zurueckgesetzt. */
document.addEventListener('change', function (event) {
    var box = event.target;
    if (!box.classList || !box.classList.contains('bot-check-box')) return;
    var row = box.closest('.check-row');
    var message = row.querySelector('.bot-toggle-message');
    var nameEl = row.querySelector('.check-name');
    var wanted = box.checked;
    box.disabled = true;
    message.className = 'check-action-message';
    message.textContent = '…';

    fetch('/bot/profile/' + encodeURIComponent(row.dataset.profile) + '/check/'
          + encodeURIComponent(row.dataset.checkKey) + '/toggle', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: wanted })
    })
        .then(function (response) {
            return response.json().then(function (data) { return { status: response.status, data: data }; });
        })
        .then(function (result) {
            box.disabled = false;
            var ok = !!result.data.success;
            if (ok) {
                if (nameEl) nameEl.classList.toggle('inactive', !wanted);
            } else {
                box.checked = !wanted;
            }
            message.classList.toggle('check-action-error', !ok);
            message.textContent = ok ? '✓' : (result.data.message || 'Fehler');
        })
        .catch(function () {
            box.disabled = false;
            box.checked = !wanted;
            message.classList.add('check-action-error');
            message.textContent = 'Netzwerkfehler';
        });
});


/* ---------- Bindungslisten (Block List, Allow List, Rate Limit, IP Reputation) ----------
 * Werden beim ersten Aufklappen eines Checks nachgeladen und koennen dort
 * hinzugefuegt/geloescht werden. Alle Werte werden per textContent gesetzt. */

function botNode(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
}

function botBindingUrl(container, suffix) {
    return '/bot/profile/' + encodeURIComponent(container.dataset.profile)
        + '/check/' + encodeURIComponent(container.dataset.checkKey) + '/bindings' + (suffix || '');
}

function botPost(url, body) {
    return fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
    }).then(function (response) {
        return response.json().then(function (data) { return { status: response.status, data: data }; });
    });
}

function botSetMessage(container, text, isError) {
    var el = container.querySelector('.bot-binding-message');
    if (!el) return;
    el.className = 'bot-binding-message check-action-message' + (isError ? ' check-action-error' : '');
    el.textContent = text || '';
}

function loadBotBindings(row, force) {
    var container = row.querySelector('.bot-bindings');
    if (!container || (container.dataset.loaded === '1' && !force)) return;
    container.dataset.loaded = '1';
    fetch(botBindingUrl(container))
        .then(function (response) {
            return response.json().then(function (data) { return { status: response.status, data: data }; });
        })
        .then(function (result) {
            if (!result.data.success) {
                container.dataset.loaded = '';
                container.replaceChildren(botNode('span', 'check-action-error', result.data.message || 'Fehler beim Laden.'));
                return;
            }
            renderBotBindings(container, result.data);
        })
        .catch(function () {
            container.dataset.loaded = '';
            container.replaceChildren(botNode('span', 'check-action-error', 'Netzwerkfehler beim Laden.'));
        });
}

function renderBotBindings(container, data) {
    var parts = [];

    if (data.rows.length === 0) {
        parts.push(botNode('p', 'empty-msg', 'Keine Einträge.'));
    } else {
        var table = botNode('table', 'bot-binding-table');
        var head = botNode('tr');
        data.columns.forEach(function (column) { head.appendChild(botNode('th', '', column.label)); });
        head.appendChild(botNode('th'));
        table.appendChild(head);
        data.rows.forEach(function (rowData) {
            var tr = botNode('tr');
            data.columns.forEach(function (column) {
                tr.appendChild(botNode('td', '', rowData.cells[column.name] || ''));
            });
            var cell = botNode('td');
            var del = botNode('button', 'bot-binding-delete', 'Löschen');
            del.type = 'button';
            del.addEventListener('click', function () {
                if (!window.confirm('Eintrag wirklich löschen?')) return;
                del.disabled = true;
                botPost(botBindingUrl(container, '/delete'), { key: rowData.key }).then(function (result) {
                    if (result.data.success) {
                        loadBotBindings(container.closest('.check-row'), true);
                    } else {
                        del.disabled = false;
                        botSetMessage(container, result.data.message || 'Fehler', true);
                    }
                }).catch(function () { del.disabled = false; botSetMessage(container, 'Netzwerkfehler', true); });
            });
            cell.appendChild(del);
            tr.appendChild(cell);
            table.appendChild(tr);
        });
        parts.push(table);
    }

    // Formular "Eintrag hinzufuegen"
    var form = botNode('div', 'bot-binding-form');
    form.appendChild(botNode('div', 'bot-binding-form-title', 'Eintrag hinzufügen'));
    var inputs = {};
    data.fields.forEach(function (field) {
        var line = botNode('div', 'detail-row');
        line.appendChild(botNode('span', 'k', field.label + (field.required ? ' *' : '')));
        if (field.input === 'select') {
            var select = document.createElement('select');
            if (!field.required) select.appendChild(new Option('–', ''));
            field.options.forEach(function (opt) { select.appendChild(new Option(opt, opt)); });
            inputs[field.name] = { kind: 'value', el: select };
            line.appendChild(select);
        } else if (field.input === 'checkbox-list') {
            var group = botNode('span', 'detail-field-checkbox-list');
            var boxes = [];
            field.options.forEach(function (opt) {
                var label = botNode('label', 'detail-checkbox-option');
                var box = document.createElement('input');
                box.type = 'checkbox'; box.value = opt;
                boxes.push(box);
                label.appendChild(box);
                label.appendChild(document.createTextNode(' ' + opt));
                group.appendChild(label);
            });
            inputs[field.name] = { kind: 'list', boxes: boxes };
            line.appendChild(group);
        } else {
            var input = document.createElement('input');
            input.type = 'text'; input.autocomplete = 'off';
            inputs[field.name] = { kind: 'value', el: input };
            line.appendChild(input);
        }
        form.appendChild(line);
    });
    var actions = botNode('div', 'check-detail-action-row');
    var add = botNode('button', 'check-action-save', 'Hinzufügen');
    add.type = 'button';
    var message = botNode('span', 'bot-binding-message check-action-message');
    actions.appendChild(add);
    actions.appendChild(message);
    form.appendChild(actions);
    add.addEventListener('click', function () {
        var values = {};
        Object.keys(inputs).forEach(function (name) {
            var spec = inputs[name];
            values[name] = spec.kind === 'list'
                ? spec.boxes.filter(function (b) { return b.checked; }).map(function (b) { return b.value; })
                : spec.el.value;
        });
        add.disabled = true;
        botSetMessage(container, '…', false);
        botPost(botBindingUrl(container, '/add'), { values: values }).then(function (result) {
            add.disabled = false;
            if (result.data.success) {
                loadBotBindings(container.closest('.check-row'), true);
            } else {
                botSetMessage(container, result.data.message || 'Fehler', true);
            }
        }).catch(function () { add.disabled = false; botSetMessage(container, 'Netzwerkfehler', true); });
    });
    parts.push(form);

    container.replaceChildren.apply(container, parts);
}
