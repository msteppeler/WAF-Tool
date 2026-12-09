/*
 * Hinweis "CEF-Logging nicht aktiv" mit Button zum Aktivieren (WAF-Dashboard und Logging-Seite).
 * Beim Laden fragt die Seite /waf/cef-status ab; nur bei "off" wird der Hinweis sichtbar. Bei "unknown"
 * (Feld nicht lesbar) und Fehlern bleibt er verborgen - kein Alarm ohne gesicherte Aussage.
 */
(function () {
    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined) node.textContent = text;
        return node;
    }

    document.addEventListener('DOMContentLoaded', function () {
        var banner = document.getElementById('cef-banner');
        if (!banner) return;
        var button = document.getElementById('cef-banner-enable');
        var message = document.getElementById('cef-banner-message');
        var d = banner.dataset;

        fetch(d.statusUrl, { headers: { 'X-Requested-With': 'fetch' } })
            .then(function (response) { return response.ok ? response.json() : null; })
            .then(function (data) { if (data && data.status === 'off') banner.hidden = false; })
            .catch(function () { /* still bleiben */ });

        function openDialog() {
            var overlay = el('div', 'sql-dialog-overlay');
            var dialog = el('div', 'sql-dialog');
            dialog.setAttribute('role', 'dialog');
            dialog.setAttribute('aria-modal', 'true');
            overlay.appendChild(dialog);
            dialog.appendChild(el('h3', 'sql-dialog-title', d.confirmTitle));
            dialog.appendChild(el('p', 'sql-dialog-note', d.confirmText));
            var errorLine = el('div', 'sql-dialog-error');
            dialog.appendChild(errorLine);
            var actions = el('div', 'sql-dialog-actions');
            var cancel = el('button', 'sql-dialog-cancel', d.cancel);
            var submit = el('button', 'sql-dialog-submit', d.confirmSubmit);
            cancel.type = 'button'; submit.type = 'button';
            actions.appendChild(cancel); actions.appendChild(submit);
            dialog.appendChild(actions);

            function close() { document.removeEventListener('keydown', onKey); overlay.remove(); }
            function onKey(event) { if (event.key === 'Escape') close(); }
            document.addEventListener('keydown', onKey);
            cancel.addEventListener('click', close);

            submit.addEventListener('click', function () {
                submit.disabled = true; cancel.disabled = true; errorLine.textContent = '';
                fetch(d.enableUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' })
                    .then(function (response) {
                        return response.json().then(function (data) { return { status: response.status, data: data }; });
                    })
                    .then(function (result) {
                        if (result.status === 401) { close(); message.textContent = d.sessionExpired; return; }
                        if (result.data.success) {
                            close();
                            banner.classList.add('cef-banner-ok');
                            banner.querySelector('strong').textContent = result.data.message;
                            banner.querySelector('.cef-banner-text > span').textContent = '';
                            button.hidden = true;
                            setTimeout(function () { banner.hidden = true; }, 6000);
                        } else {
                            submit.disabled = false; cancel.disabled = false;
                            errorLine.textContent = result.data.message || '';
                        }
                    })
                    .catch(function () {
                        submit.disabled = false; cancel.disabled = false;
                        errorLine.textContent = d.networkError;
                    });
            });
            document.body.appendChild(overlay);
        }
        button.addEventListener('click', openDialog);
    });
})();
