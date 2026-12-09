/*
 * "Entfernen"-Button an den Policies eines VServers (WAF und BOT): loest die Bindung Policy <-> VServer.
 * Der Button traegt data-endpoint / data-policy / data-profile; VServer-Name und -Typ stehen an der
 * umgebenden .vserver-row (data-vserver-name / data-vserver-type).
 */
function openUnbindPolicyDialog(button) {
    var row = button.closest('.vserver-row');
    var vserverName = row.dataset.vserverName;
    var vserverType = row.dataset.vserverType;
    var policy = button.dataset.policy;
    var profile = button.dataset.profile;
    var endpoint = button.dataset.endpoint;

    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined) node.textContent = text;
        return node;
    }
    var overlay = el('div', 'sql-dialog-overlay');
    var dialog = el('div', 'sql-dialog');
    dialog.setAttribute('role', 'dialog');
    dialog.setAttribute('aria-modal', 'true');
    overlay.appendChild(dialog);

    dialog.appendChild(el('h3', 'sql-dialog-title', 'Policy vom VServer entfernen?'));
    var context = el('div', 'sql-dialog-context');
    [['VServer', vserverName + ' (' + vserverType.toUpperCase() + ')'], ['Policy', policy], ['Profil', profile || '–']].forEach(function (pair) {
        var line = el('div', 'sql-dialog-context-row');
        line.appendChild(el('span', 'k', pair[0]));
        line.appendChild(el('span', 'v', pair[1]));
        context.appendChild(line);
    });
    dialog.appendChild(context);
    dialog.appendChild(el('p', 'sql-dialog-note',
        'Löst nur die Bindung dieser Policy an den VServer ("unbind"). Die Policy und das Profil bleiben auf dem '
        + 'NetScaler bestehen und können erneut gebunden werden. Der Schutz für diesen VServer entfällt, '
        + 'sobald keine weitere Policy mit passendem Profil gebunden ist.'));

    var errorLine = el('div', 'sql-dialog-error');
    dialog.appendChild(errorLine);
    var actions = el('div', 'sql-dialog-actions');
    var cancel = el('button', 'sql-dialog-cancel', 'Abbrechen');
    var submit = el('button', 'sql-dialog-submit', 'Entfernen');
    cancel.type = 'button'; submit.type = 'button';
    actions.appendChild(cancel); actions.appendChild(submit);
    dialog.appendChild(actions);

    function close() { document.removeEventListener('keydown', onKey); overlay.remove(); }
    function onKey(event) { if (event.key === 'Escape') close(); }
    document.addEventListener('keydown', onKey);
    cancel.addEventListener('click', close);

    function toast(message, isError) {
        if (typeof showObjectsToast === 'function') showObjectsToast(message, isError);
        else if (typeof botToast === 'function') botToast(message, isError);
    }

    submit.addEventListener('click', function () {
        submit.disabled = true; cancel.disabled = true; errorLine.textContent = '';
        fetch(endpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ vserver_name: vserverName, vserver_type: vserverType, policy_name: policy })
        })
            .then(function (response) {
                return response.json().then(function (data) { return { status: response.status, data: data }; });
            })
            .then(function (result) {
                if (result.status === 401) { close(); toast('Sitzung abgelaufen – bitte neu anmelden.', true); }
                else if (result.data.success) {
                    close(); toast(result.data.message, false);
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
    document.body.appendChild(overlay);
}
