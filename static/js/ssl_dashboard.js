/* SSL-Dashboard: Klick auf eine Kennzahl filtert die Tabellen; "Filter loeschen" bzw. erneuter Klick hebt den Filter auf. */
(function () {
    // Filter -> Bereich (data-filter-section) und optionales Zeilen-Tag (data-tags)
    var FILTERS = {
        profiles: { section: 'profiles', tag: null },
        custom: { section: 'profiles', tag: 'custom' },
        backendprofiles: { section: 'profiles', tag: 'backend' },
        vservers: { section: 'vservers', tag: null },
        vs_noprofile: { section: 'vservers', tag: 'noprofile' },
        vs_legacy: { section: 'vservers', tag: 'legacy' },
        vs_pqc: { section: 'vservers', tag: 'pqc' },
        services: { section: 'services', tag: null },
        svc_noprofile: { section: 'services', tag: 'noprofile' },
        svc_legacy: { section: 'services', tag: 'legacy' }
    };
    var active = null;

    function rowsOf(section) { return section.querySelectorAll('.ssl-row[data-tags]'); }

    function apply(name) {
        active = name;
        var def = name ? FILTERS[name] : null;
        var bar = document.getElementById('ssl-filterbar');
        document.querySelectorAll('.kpi[data-filter]').forEach(function (k) { k.classList.toggle('kpi-active', k.dataset.filter === name); });
        var totals = {};
        document.querySelectorAll('[data-filter-section]').forEach(function (section) {
            var key = section.dataset.filterSection;
            var show = !def || key === def.section;
            section.hidden = !show;
            var shown = 0;
            rowsOf(section).forEach(function (row) {
                var match = !def || !def.tag || (' ' + row.dataset.tags + ' ').indexOf(' ' + def.tag + ' ') !== -1;
                row.hidden = !match;
                if (match) shown++;
            });
            totals[key] = (totals[key] || 0) + shown;
            var note = section.querySelector('.ssl-filter-empty');
            if (note) note.remove();
            if (def && show && shown === 0 && rowsOf(section).length) {
                var p = document.createElement('p');
                p.className = 'empty-msg ssl-filter-empty';
                p.textContent = bar.dataset.empty;
                section.querySelector('.section-body').appendChild(p);
            }
            if (def && show) {
                var content = section.querySelector('.section-content');
                if (shown && content && !content.classList.contains('open')) toggleSection(section.id.replace('section-', ''));
            }
        });
        if (!def) { bar.hidden = true; return; }
        document.getElementById('ssl-filter-name').textContent = document.querySelector('.kpi[data-filter="' + name + '"]').dataset.label;
        document.getElementById('ssl-filter-count').textContent = totals[def.section] || 0;
        bar.hidden = false;
    }

    document.addEventListener('DOMContentLoaded', function () {
        // Aufklapp-Zustand der Bereiche merken (wie im WAF-/BOT-Dashboard)
        document.querySelectorAll('.ssl-section').forEach(function (section) {
            var id = section.id.replace('section-', ''), content = document.getElementById('content-' + id), toggle = document.getElementById('toggle-' + id), stored = null;
            try { stored = localStorage.getItem('section-' + id); } catch (e) {}
            if (!content || !stored) return;
            content.classList.toggle('open', stored === 'open'); if (toggle) toggle.classList.toggle('closed', stored !== 'open');
        });
        if (location.hash.length > 1) setTimeout(function () { sslJump(decodeURIComponent(location.hash.slice(1))); }, 100);
        document.querySelectorAll('.kpi[data-filter]').forEach(function (kpi) {
            kpi.addEventListener('click', function (event) {
                event.preventDefault();
                apply(active === kpi.dataset.filter ? null : kpi.dataset.filter);
            });
        });
        document.getElementById('ssl-filter-clear').addEventListener('click', function () { apply(null); });
        document.addEventListener('keydown', function (event) { if (event.key === 'Escape' && active) apply(null); });
    });
})();

/* Sprung zu einer Zeile (Profil, vServer, Service): Bereich und Details oeffnen, Zeile hervorheben. */
function sslJump(id) {
    var row = document.getElementById(id);
    if (!row) return;
    var content = row.closest('.section-content');
    if (content && !content.classList.contains('open')) toggleSection(content.id.replace('content-', ''));
    var details = document.getElementById('details-' + id);
    if (details) details.classList.add('open');
    setTimeout(function () { row.scrollIntoView({ behavior: 'smooth', block: 'center' }); }, 150);
    row.classList.add('highlight');
    setTimeout(function () { row.classList.remove('highlight'); }, 1600);
}
