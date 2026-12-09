/* BOT-Konfiguration: Profil anlegen und per Dialog an einen vServer binden.
 * Nutzt die sql-dialog-*-Klassen aus analysis.css. */

function botEl(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
}

function botToast(message, isError) {
    var toast = botEl('div', 'sql-toast' + (isError ? ' sql-toast-error' : ''), message);
    document.body.appendChild(toast);
    setTimeout(function () { toast.remove(); }, 12000);
}

function botJson(id) {
    var el = document.getElementById(id);
    try { return el ? JSON.parse(el.textContent) : []; } catch (e) { return []; }
}

function botDialog(title) {
    var overlay = botEl('div', 'sql-dialog-overlay');
    var dialog = botEl('div', 'sql-dialog');
    dialog.setAttribute('role', 'dialog');
    dialog.setAttribute('aria-modal', 'true');
    overlay.appendChild(dialog);
    dialog.appendChild(botEl('h3', 'sql-dialog-title', title));
    return { overlay: overlay, dialog: dialog };
}

function botField(dialog, label, value) {
    dialog.appendChild(botEl('label', 'sql-dialog-note', label));
    var input = document.createElement('input');
    input.type = 'text';
    input.className = 'deny-pattern-input';
    input.autocomplete = 'off';
    input.value = value || '';
    dialog.appendChild(input);
    return input;
}

/* Fuegt Fehlerzeile + Buttons an, verdrahtet Schliessen und Absenden.
 * buildRequest() liefert {url, body} oder einen String (= Validierungsfehler). */
function botFinish(parts, submitLabel, buildRequest) {
    var dialog = parts.dialog;
    var errorLine = botEl('div', 'sql-dialog-error');
    dialog.appendChild(errorLine);
    var actions = botEl('div', 'sql-dialog-actions');
    var cancel = botEl('button', 'sql-dialog-cancel', 'Abbrechen');
    var submit = botEl('button', 'sql-dialog-submit', submitLabel);
    cancel.type = 'button'; submit.type = 'button';
    actions.appendChild(cancel); actions.appendChild(submit);
    dialog.appendChild(actions);

    function close() {
        document.removeEventListener('keydown', onKey);
        parts.overlay.remove();
    }
    function onKey(event) { if (event.key === 'Escape') close(); }
    document.addEventListener('keydown', onKey);
    cancel.addEventListener('click', close);

    submit.addEventListener('click', function () {
        var request = buildRequest();
        if (typeof request === 'string') { errorLine.textContent = request; return; }
        submit.disabled = true; cancel.disabled = true;
        errorLine.textContent = '';
        fetch(request.url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(request.body)
        })
            .then(function (response) {
                return response.json().then(function (data) { return { status: response.status, data: data }; });
            })
            .then(function (result) {
                if (result.status === 401) {
                    close();
                    botToast('Sitzung abgelaufen – bitte neu anmelden.', true);
                } else if (result.data.success) {
                    close();
                    botToast(result.data.message, false);
                    setTimeout(function () { window.location.reload(); }, 1200);
                } else {
                    submit.disabled = false; cancel.disabled = false;
                    errorLine.textContent = result.data.message || 'Unbekannter Fehler.';
                }
            })
            .catch(function () {
                submit.disabled = false; cancel.disabled = false;
                errorLine.textContent = 'Netzwerkfehler – bitte erneut versuchen.';
            });
    });
    document.body.appendChild(parts.overlay);
}

function openBotCreateProfileDialog() {
    var parts = botDialog('Neues BOT-Profil erstellen');
    var nameInput = botField(parts.dialog, 'Name:');
    var commentInput = botField(parts.dialog, 'Kommentar (optional):');
    parts.dialog.appendChild(botEl('p', 'sql-dialog-help',
        'Legt ein leeres BOT-Profil an. Die einzelnen Checks werden danach im BOT-Dashboard ein- bzw. ausgeschaltet.'));
    botFinish(parts, 'Erstellen', function () {
        var name = nameInput.value.trim();
        if (!name) return 'Bitte einen Namen angeben.';
        return { url: '/bot/objects/create-profile', body: { name: name, comment: commentInput.value.trim() } };
    });
    nameInput.focus();
}

function botBuildRule(type, value) {
    var escaped = (value || '').replace(/"/g, '\\"');
    if (type === 'hostname') return 'HTTP.REQ.HOSTNAME.CONTAINS("' + escaped + '")';
    if (type === 'url') return 'HTTP.REQ.URL.CONTAINS("' + escaped + '")';
    return null;
}

/* Hoechste vergebene Prioritaet am vServer + 10, sonst 100. */
function botSuggestPriority(vserverRow) {
    var max = 0;
    vserverRow.querySelectorAll('.vp-priority').forEach(function (el) {
        var n = parseInt(el.textContent, 10);
        if (!isNaN(n) && n > max) max = n;
    });
    return max > 0 ? max + 10 : 100;
}

/* Gleicher Dialog wie bei WAF: Kontext, Policy-Name, Regel-Typ, Ausdruck, Prioritaet. */
function openBotBindDialog(profileName, vserverRow) {
    var vserverName = vserverRow.dataset.vserverName;
    var vserverType = vserverRow.dataset.vserverType;
    var parts = botDialog('Neue Policy anlegen und binden');
    var dialog = parts.dialog;

    var context = botEl('div', 'sql-dialog-context');
    [['Profil', profileName], ['VServer', vserverName + ' (' + vserverType.toUpperCase() + ')']].forEach(function (pair) {
        var row = botEl('div', 'sql-dialog-context-row');
        row.appendChild(botEl('span', 'k', pair[0]));
        row.appendChild(botEl('span', 'v', pair[1]));
        context.appendChild(row);
    });
    dialog.appendChild(context);

    dialog.appendChild(botEl('p', 'sql-dialog-note',
        'Legt eine neue BOT-Policy an, die auf dieses Profil zeigt, und bindet sie an diesen VServer. '
        + 'Bestehende Policies und Bindungen bleiben unverändert.'));

    dialog.appendChild(botEl('label', 'sql-dialog-note', 'Policy-Name:'));
    var nameInput = document.createElement('input');
    nameInput.type = 'text';
    nameInput.className = 'deny-pattern-input';
    nameInput.autocomplete = 'off';
    nameInput.value = ('pol-' + profileName + '-' + vserverName).slice(0, 80).replace(/[^A-Za-z0-9_.:@=#\- ]/g, '_');
    dialog.appendChild(nameInput);

    dialog.appendChild(botEl('label', 'sql-dialog-note', 'Regel-Typ:'));
    var typeSelect = document.createElement('select');
    typeSelect.className = 'cookie-transform-select';
    [['hostname', 'Hostname enthält'], ['url', 'URL-Pfad enthält'], ['raw', 'Freier Ausdruck']].forEach(function (pair) {
        var option = document.createElement('option');
        option.value = pair[0];
        option.textContent = pair[1];
        typeSelect.appendChild(option);
    });
    dialog.appendChild(typeSelect);

    var valueInput = document.createElement('input');
    valueInput.type = 'text';
    valueInput.className = 'deny-pattern-input';
    valueInput.placeholder = 'z. B. owa.example.com';
    dialog.appendChild(valueInput);

    dialog.appendChild(botEl('label', 'sql-dialog-note', 'Regel-Ausdruck (NetScaler-Expression):'));
    var ruleInput = document.createElement('textarea');
    ruleInput.className = 'deny-pattern-input';
    ruleInput.rows = 2;
    ruleInput.style.resize = 'vertical';
    ruleInput.style.fontFamily = 'var(--mono)';
    dialog.appendChild(ruleInput);

    // Ausdruck wird aus Typ+Wert erzeugt, bis der Nutzer ihn selbst bearbeitet.
    var ruleEditedManually = false;
    ruleInput.addEventListener('input', function () { ruleEditedManually = true; });
    function regenerateRule() {
        if (ruleEditedManually) return;
        var generated = botBuildRule(typeSelect.value, valueInput.value);
        if (generated !== null) ruleInput.value = generated;
    }
    typeSelect.addEventListener('change', function () {
        valueInput.hidden = typeSelect.value === 'raw';
        regenerateRule();
    });
    valueInput.addEventListener('input', regenerateRule);
    typeSelect.value = 'hostname';

    dialog.appendChild(botEl('label', 'sql-dialog-note', 'Priorität:'));
    var priorityInput = document.createElement('input');
    priorityInput.type = 'number';
    priorityInput.min = '1';
    priorityInput.className = 'deny-pattern-input';
    priorityInput.value = String(botSuggestPriority(vserverRow));
    dialog.appendChild(priorityInput);

    botFinish(parts, 'Anlegen & binden', function () {
        var policy = nameInput.value.trim();
        var rule = ruleInput.value.trim();
        var priority = priorityInput.value.trim();
        if (!policy) return 'Bitte einen Policy-Namen angeben.';
        if (!rule) return 'Bitte einen Regel-Ausdruck angeben.';
        if (!priority || Number(priority) <= 0) return 'Bitte eine gültige Priorität angeben.';
        return { url: '/bot/objects/bind-profile', body: {
            vserver_name: vserverName, vserver_type: vserverType,
            profile_name: profileName, policy_name: policy, rule: rule, priority: priority
        } };
    });
    valueInput.focus();
}

function openBotCloneSignatureDialog(card) {
    var source = card.dataset.signatureName;
    var parts = botDialog('Signatur klonen');
    parts.dialog.appendChild(botEl('p', 'sql-dialog-note', 'Quelle: ' + source));
    var nameInput = botField(parts.dialog, 'Name der neuen Signatur (höchstens 31 Zeichen):', 'custom_bot_signature');
    var commentInput = botField(parts.dialog, 'Kommentar (optional):');
    parts.dialog.appendChild(botEl('p', 'sql-dialog-help',
        'Default-Signaturen können nicht an Profile gebunden werden. Der Klon ist eine Kopie der in den '
        + 'NetScaler eingebauten Default-Signatur (wie "Clone" in der NetScaler-GUI). Danach kann er per '
        + 'Drag & Drop einem Profil zugewiesen und mit "Update" auf die neueste Version gebracht werden.'));
    botFinish(parts, 'Klonen', function () {
        var name = nameInput.value.trim();
        if (!name) return 'Bitte einen Namen angeben.';
        if (name.length > 31) return 'Der Name darf höchstens 31 Zeichen lang sein.';
        return { url: '/bot/objects/signatures/clone', body: { name: name, comment: commentInput.value.trim() } };
    });
    nameInput.focus();
}

function deleteBotSignature(card) {
    var name = card.dataset.signatureName;
    if (!window.confirm('Signatur "' + name + '" wirklich löschen? Das kann nicht rückgängig gemacht werden.')) return;
    fetch('/bot/objects/signatures/delete', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: name })
    })
        .then(function (r) { return r.json(); })
        .then(function (data) {
            botToast(data.message, !data.success);
            if (data.success) setTimeout(function () { window.location.reload(); }, 1200);
        })
        .catch(function () { botToast('Netzwerkfehler – bitte erneut versuchen.', true); });
}

/* Update-Dialog in der Signatur-Leiste: prueft auf neue Signaturen und aktualisiert veraltete eigene Objekte. */
function openBotSignatureUpdateDialog() {
    var parts = botDialog('Signatur-Updates');
    var info = botEl('p', 'sql-dialog-note', 'Prüfe auf neue Signaturen …');
    parts.dialog.appendChild(info);
    document.body.appendChild(parts.overlay);
    var closeBtn = botEl('button', 'sql-dialog-cancel', 'Schließen');
    closeBtn.type = 'button';
    var actions = botEl('div', 'sql-dialog-actions');
    actions.appendChild(closeBtn);
    parts.dialog.appendChild(actions);
    closeBtn.addEventListener('click', function () { parts.overlay.remove(); });

    fetch('/bot/objects/signatures/freshness')
        .then(function (r) { return r.json(); })
        .then(function (data) {
            if (!data.success) { info.textContent = data.message || 'Die Prüfung ist fehlgeschlagen.'; return; }
            var l = data.latest;
            var outdated = data.signatures.filter(function (s) { return s.outdated; });
            info.textContent = 'Neueste Version laut Citrix für Firmware ' + (data.ns_release || '?') + ': ' + l.version
                + ' (Release ' + l.release + ', Build ' + l.build + ', Stand ' + (data.mapping_date || '?') + ').'
                + (data.firmware_note ? ' ' + data.firmware_note : '');
            data.signatures.forEach(function (s) {
                if (s.version === null || s.version === undefined) return;
                var row = botEl('div', 'sql-dialog-context-row');
                row.appendChild(botEl('span', 'k', s.name));
                row.appendChild(botEl('span', 'v', 'Version ' + s.version + (s.outdated ? ' – veraltet' : (s.current ? ' – aktuell' : ''))));
                parts.dialog.insertBefore(row, actions);
            });
            if (!outdated.length) {
                parts.dialog.insertBefore(botEl('p', 'sql-dialog-note', 'Alle eigenen Signaturen sind aktuell. '
                    + 'Default-Signaturen pflegt der NetScaler selbst.'), actions);
                return;
            }
            parts.dialog.insertBefore(botEl('label', 'sql-dialog-note', 'Wer lädt die neuen Signaturdateien herunter?'), actions);
            var modeSelect = document.createElement('select');
            modeSelect.className = 'cookie-transform-select';
            [['netscaler', 'Der NetScaler selbst (braucht DNS und Internet)'],
             ['tool', 'Dieses Tool (NetScaler ohne Internetzugang)']].forEach(function (pair) {
                var o = document.createElement('option'); o.value = pair[0]; o.textContent = pair[1]; modeSelect.appendChild(o);
            });
            parts.dialog.insertBefore(modeSelect, actions);
            var urlLabel = botEl('label', 'sql-dialog-note', 'Adresse dieses Tools, wie der NetScaler sie erreicht:');
            var urlInput = document.createElement('input');
            urlInput.type = 'text'; urlInput.className = 'deny-pattern-input'; urlInput.autocomplete = 'off';
            urlInput.value = window.location.origin;
            urlLabel.hidden = true; urlInput.hidden = true;
            parts.dialog.insertBefore(urlLabel, actions);
            parts.dialog.insertBefore(urlInput, actions);
            parts.dialog.insertBefore(botEl('p', 'sql-dialog-help',
                'NetScaler: führt "update bot signature" aus und lädt von der dort konfigurierten Signature-URL. '
                + 'Dieses Tool: stellt die Citrix-Dateien selbst bereit; die Signature-URL der NetScaler-Bot-Einstellungen '
                + 'wird nur für die Dauer des Updates auf dieses Tool gesetzt und danach auf den ursprünglichen Wert '
                + 'zurückgesetzt. Die Adresse muss vom NetScaler aus erreichbar sein (IP statt Hostname, falls er '
                + 'keinen DNS hat; bei HTTPS muss er dem Zertifikat vertrauen, sonst http verwenden).'), actions);
            modeSelect.addEventListener('change', function () {
                var hide = modeSelect.value !== 'tool';
                urlLabel.hidden = hide; urlInput.hidden = hide;
            });
            var errorLine = botEl('div', 'sql-dialog-error');
            parts.dialog.insertBefore(errorLine, actions);
            var go = botEl('button', 'sql-dialog-submit', outdated.length + ' Signatur(en) aktualisieren');
            go.type = 'button';
            actions.appendChild(go);
            go.addEventListener('click', function () {
                go.disabled = true; closeBtn.disabled = true; errorLine.textContent = '';
                fetch('/bot/objects/signatures/update', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ source: modeSelect.value, base_url: urlInput.value.trim() })
                })
                    .then(function (r) { return r.json(); })
                    .then(function (res) {
                        if (res.success) {
                            parts.overlay.remove();
                            botToast(res.message, false);
                            setTimeout(function () { window.location.reload(); }, 1500);
                        } else {
                            go.disabled = false; closeBtn.disabled = false;
                            errorLine.textContent = res.message || 'Unbekannter Fehler.';
                        }
                    })
                    .catch(function () {
                        go.disabled = false; closeBtn.disabled = false;
                        errorLine.textContent = 'Netzwerkfehler – bitte erneut versuchen.';
                    });
            });
        })
        .catch(function () { info.textContent = 'Die Prüfung ist fehlgeschlagen (Netzwerkfehler).'; });
}

/* Aktualitaetspruefung gegen die Citrix-Mapping-Datei (still, bei Fehler bleibt die Anzeige neutral). */
function checkBotSignatureFreshness() {
    var status = document.getElementById('bot-sig-status');
    var fresh = document.getElementById('bot-sig-freshness');
    if (!status) return;
    fetch('/bot/objects/signatures/freshness')
        .then(function (r) { return r.json(); })
        .then(function (data) {
            if (!data.success) {
                status.textContent = data.message || 'Aktualität konnte nicht geprüft werden.';
                return;
            }
            var l = data.latest;
            status.textContent = 'Neueste Version laut Citrix für Firmware ' + (data.ns_release || '?') + ': ' + l.version
                + ' (Release ' + l.release + ', Build ' + l.build + ', Stand ' + (data.mapping_date || '?') + ')'
                + (data.firmware_note ? ' – ' + data.firmware_note : '');
            var outdated = 0, current = 0;
            data.signatures.forEach(function (sig) {
                var card = document.querySelector('.signature-card[data-signature-name="' + (window.CSS && CSS.escape ? CSS.escape(sig.name) : sig.name) + '"]');
                if (!card) return;
                var state = card.querySelector('.bot-sig-state');
                if (sig.outdated) {
                    outdated++;
                    state.textContent = 'Veraltet (neueste: ' + l.version + ')';
                    state.classList.add('rules-db-freshness-outdated');
                } else if (sig.current) {
                    current++;
                    state.textContent = 'Aktuell';
                    state.classList.add('rules-db-freshness-current');
                }
            });
            fresh.classList.remove('rules-db-freshness-current', 'rules-db-freshness-outdated');
            if (outdated) {
                fresh.classList.add('rules-db-freshness-outdated');
                fresh.textContent = outdated + ' Signatur(en) veraltet';
            } else if (current) {
                fresh.classList.add('rules-db-freshness-current');
                fresh.textContent = 'Alle eigenen Signaturen aktuell';
            }
        })
        .catch(function () { status.textContent = 'Aktualität konnte nicht geprüft werden.'; });
}

function openBotAssignSignatureDialog(signatureName, profileName) {
    var parts = botDialog('Signatur zuweisen');
    parts.dialog.appendChild(botEl('p', 'sql-dialog-note', 'Signatur: ' + signatureName));
    parts.dialog.appendChild(botEl('p', 'sql-dialog-note', 'Profil: ' + profileName));
    parts.dialog.appendChild(botEl('p', 'sql-dialog-help',
        'Weist dem Profil dieses Signatur-Objekt zu ("set bot profile -signature"). '
        + 'Eine zuvor zugewiesene Signatur wird dabei ersetzt, nicht ergänzt.'));
    botFinish(parts, 'Zuweisen', function () {
        return { url: '/bot/objects/assign-signature', body: { profile_name: profileName, signature_name: signatureName } };
    });
}

/* ---------- Drag & Drop: Profilkarte auf vServer-Zeile, Signaturkarte auf Profilkarte ---------- */
document.addEventListener('DOMContentLoaded', function () {
    checkBotSignatureFreshness();
    document.querySelectorAll('.signature-card[draggable="true"]').forEach(function (card) {
        card.addEventListener('dragstart', function (event) {
            event.dataTransfer.setData('text/plain', card.dataset.signatureName);
            event.dataTransfer.setData('application/x-object-kind', 'signature');
            event.dataTransfer.effectAllowed = 'copy';
            card.classList.add('dragging');
        });
        card.addEventListener('dragend', function () { card.classList.remove('dragging'); });
    });

    document.querySelectorAll('.profile-card[draggable="true"]:not(.signature-card)').forEach(function (card) {
        card.addEventListener('dragover', function (event) { event.preventDefault(); });
        card.addEventListener('dragenter', function (event) {
            event.preventDefault();
            card.classList.add('drop-target');
        });
        card.addEventListener('dragleave', function (event) {
            if (!card.contains(event.relatedTarget)) card.classList.remove('drop-target');
        });
        card.addEventListener('drop', function (event) {
            event.preventDefault();
            card.classList.remove('drop-target');
            if (event.dataTransfer.getData('application/x-object-kind') !== 'signature') return;
            var signatureName = event.dataTransfer.getData('text/plain');
            if (signatureName) openBotAssignSignatureDialog(signatureName, card.dataset.profileName);
        });
    });

    document.querySelectorAll('.profile-card[draggable="true"]:not(.signature-card)').forEach(function (card) {
        card.addEventListener('dragstart', function (event) {
            event.dataTransfer.setData('text/plain', card.dataset.profileName);
            event.dataTransfer.setData('application/x-object-kind', 'profile');
            event.dataTransfer.effectAllowed = 'copy';
            card.classList.add('dragging');
        });
        card.addEventListener('dragend', function () { card.classList.remove('dragging'); });
    });

    document.querySelectorAll('.vserver-row').forEach(function (row) {
        row.addEventListener('dragover', function (event) {
            event.preventDefault();
            event.dataTransfer.dropEffect = 'copy';
        });
        row.addEventListener('dragenter', function (event) {
            event.preventDefault();
            row.classList.add('drop-target');
        });
        row.addEventListener('dragleave', function (event) {
            // Nur beim echten Verlassen der Zeile, nicht beim Wechsel auf Kind-Elemente.
            if (!row.contains(event.relatedTarget)) row.classList.remove('drop-target');
        });
        row.addEventListener('drop', function (event) {
            event.preventDefault();
            row.classList.remove('drop-target');
            if (event.dataTransfer.getData('application/x-object-kind') === 'signature') return;
            var profileName = event.dataTransfer.getData('text/plain');
            if (!profileName) return;
            openBotBindDialog(profileName, row);
        });
    });
});
