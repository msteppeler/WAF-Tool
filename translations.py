"""
Leichtgewichtige Mehrsprachigkeit ohne zusätzliche Paketabhängigkeit (z.B.
Flask-Babel) - das Projekt hat keine requirements.txt/Paketverwaltung, über
die eine neue Abhängigkeit zuverlässig ins Docker-Image gelangen würde,
deshalb bewusst nur Python-Standardbibliothek.

Aktueller Umfang (siehe README): Sidebar, Login-Seite und Dashboard-Seite
sind vollständig übersetzt. Die dynamischen Erfolgs-/Fehlermeldungen der
einzelnen Routen (app.py) sowie die Analysis- und Objekte-Seiten sind NOCH
NICHT übersetzt - das ist eine bewusste erste Ausbaustufe, keine Auslassung
aus Versehen (bei der Textmenge im gesamten Tool wäre alles auf einmal zu
fehleranfällig gewesen).
"""

SUPPORTED_LOCALES = ['de', 'it', 'fr', 'en']
DEFAULT_LOCALE = 'en'

TRANSLATIONS = {
    'de': {
        'configuration.vserver_no_policy': 'keine Policy',
        'configuration.vserver_backend_label': 'Backend',
        'configuration.vserver_no_backend': 'kein Backend gebunden',
        'configuration.vserver_no_policy_bound': 'Keine AppFW-Policy an diesen VServer gebunden.',
        'configuration.intro': 'VServer mit ihren Backends (Service/ServiceGroup) und gebundenen WAF-Policies - Grundlage für die objektbezogene Regel-Erstellung. Aktuell nur lesend.',
        'configuration.section_signature_categories': 'Signatur-Kategorien',
        'configuration.section_signatures': 'Signaturen',
        'configuration.section_waf_profiles': 'WAF-Profile',
        'configuration.section_vservers': 'VServer',
        'configuration.categories_intro': 'Gegen die NVD (CVE-Datenbank) abgeglichene Kategorien. Auf ein Profil ziehen, um sie vorzumerken. "{build_link}" baut daraus ein echtes Signatur-Objekt (noch nicht gegen eine echte Appliance verifiziert, siehe README).',
        'configuration.rules_db_loaded': 'Regel-Datenbank: {rule_count} Regeln (Schema {schema}, Version {version})',
        'configuration.rules_db_not_loaded': 'Regel-Datenbank: noch nicht geladen',
        'configuration.rules_db_update_button': 'Regel-Datenbank aktualisieren',
        'configuration.category_cve_count': '{count} CVEs · {terms}',
        'configuration.category_rule_match': '{matched} von {total} mit passender NetScaler-Regel',
        'configuration.details_link': 'Details anzeigen',
        'configuration.build_link': 'In NetScaler erstellen',
        'configuration.delete_link': 'Löschen',
        'configuration.signatures_intro': 'Signatur auf ein Profil ziehen, um sie diesem Profil zuzuweisen. Eingebaute Signatur-Sets von Citrix werden nicht angezeigt.',
        'configuration.no_custom_signatures': 'Keine eigenen Signatur-Objekte gefunden (nur eingebaute Sets vorhanden oder API-Fehler).',
        'configuration.waf_profiles_intro': 'Profil auf einen VServer ziehen, um eine neue Policy dafür anzulegen und zu binden. Eine Signatur-Karte auf ein Profil ziehen, um sie zuzuweisen.',
        'configuration.profile_signature_label': 'Signatur: {name}',
        'configuration.profile_pending_label': 'Vorgemerkt: {names}',
        'configuration.no_vservers': 'Keine LB- oder CS-VServer gefunden oder API-Fehler.',
        'configuration.js_loading_signature_file': 'Lädt Signaturdatei (kann einen Moment dauern)…',
        'configuration.js_freshness_never_loaded': 'Aktuell verfügbar: Version {version} (noch nicht geladen)',
        'configuration.js_freshness_current': '✓ Signatur aktuell',
        'configuration.js_freshness_outdated': '⚠ Neue Signaturversion verfügbar (Version {newest}, geladen: Version {loaded}) – bitte Regel-Datenbank aktualisieren',
        'sidebar.ns_version': 'Version',
        'configuration.title_tag': 'Konfiguration – WAF Monitor',
        'time.minute_1': '1 Minute',
        'time.minutes_3': '3 Minuten',
        'time.minutes_5': '5 Minuten',
        'logging.title_tag': 'Protokollierung – WAF Monitor',
        'logging.entries_from': 'Einträge aus',
        'logging.search_placeholder': 'Suche, z. B. Transaktions-ID',
        'logging.clear_filter_title': 'Filter löschen',
        'logging.action_label': 'Aktion',
        'logging.poll_interval_label': 'Aktualisieren alle',
        'logging.fetch_now': 'Jetzt abrufen',
        'logging.fetch_now_title': 'Sofort neu vom NetScaler abrufen',
        'logging.clear_list': 'Liste leeren',
        'logging.clear_list_title': 'Nur die Anzeige leeren, nicht das ns.log',
        'logging.no_filter_matches': 'Keine Einträge entsprechen den Filterkriterien.',
        'logging.no_entries': 'Keine Einträge in {filename} gefunden.',
        'logging.detail_message': 'Meldung',
        'logging.detail_request_url': 'Request-URL',
        'logging.detail_severity': 'Schweregrad',
        'logging.js_updating': 'aktualisiere…',
        'logging.js_session_expired': 'Sitzung abgelaufen – bitte neu anmelden',
        'logging.js_last_updated_prefix': 'zuletzt aktualisiert um ',
        'logging.js_update_failed': 'Aktualisierung fehlgeschlagen – Verbindung prüfen',
        'logging.js_list_cleared_prefix': 'Liste geleert um ',
        'logging.js_list_cleared_suffix': ' – wird bei der nächsten Aktualisierung (Polling oder „Fetch now“) neu befüllt.',
        'sidebar.tagline': 'appfw · policy console',
        'sidebar.navigation': 'Navigation',
        'sidebar.dashboard': 'Dashboard',
        'sidebar.policies': 'Policies',
        'sidebar.default_profiles': 'Default-Profile',
        'sidebar.custom_profiles': 'Custom-Profile',
        'sidebar.configuration': 'Konfiguration',
        'sidebar.logging': 'Protokollierung',
        'sidebar.logged_in_as': 'Angemeldet als',
        'sidebar.logout': 'Abmelden',

        'login.title_tag': 'Anmeldung – WAF Monitor',
        'login.heading': 'Anmelden',
        'login.hint': 'Zugangsdaten des NetScaler-Geräts eingeben.',
        'login.field_nsip': 'NetScaler-IP',
        'login.field_nsip_placeholder': 'z. B. 10.20.30.40',
        'login.field_username': 'Benutzername',
        'login.field_password': 'Passwort',
        'login.submit': 'Anmelden',
        'login.footnote': 'NITRO API · Verbindung per HTTPS empfohlen',

        'dashboard.title': 'Übersicht',
        'dashboard.section_policies': 'WAF Policies',
        'dashboard.no_policies': 'Keine WAF Policies gefunden oder API-Fehler.',
        'dashboard.section_default_profiles': 'Default-Profile (Built-in)',
        'dashboard.no_default_profiles': 'Keine Default-Profile vorhanden.',
        'dashboard.section_custom_profiles': 'Custom-Profile (Eigene)',
        'dashboard.no_custom_profiles': 'Keine Custom-Profile vorhanden.',
        'dashboard.kpi_policies': 'WAF Policies',
        'dashboard.kpi_default_profiles': 'Default-Profile',
        'dashboard.kpi_custom_profiles': 'Custom-Profile',

        'policy.hits': 'Hits',
        'policy.not_bound': 'nicht gebunden',
        'policy.detail_profile': 'Profil',
        'policy.detail_hits': 'Hits',
        'policy.detail_vserver': 'vServer',
        'policy.no_binding': 'Keine Bindung gefunden',
        'policy.detail_comment': 'Kommentar',
        'policy.detail_rule': 'Regel',

        'profile.no_config': 'Keine weiteren Konfigurationsdaten vorhanden.',
        'profile.security_checks': 'Security Checks',
        'profile.general_settings': 'General Profile Settings',
        'check.save': 'Speichern',
        'check.discard': 'Verwerfen',

        'footer.nitro_api': 'NITRO API',
    },
    'it': {
        'configuration.vserver_no_policy': 'nessuna policy',
        'configuration.vserver_backend_label': 'Backend',
        'configuration.vserver_no_backend': 'nessun backend associato',
        'configuration.vserver_no_policy_bound': 'Nessuna policy AppFW associata a questo vServer.',
        'configuration.intro': 'vServer con i rispettivi backend (Service/ServiceGroup) e le policy WAF associate - base per la creazione di regole basata sugli oggetti. Attualmente in sola lettura.',
        'configuration.section_signature_categories': 'Categorie di firme',
        'configuration.section_signatures': 'Firme',
        'configuration.section_waf_profiles': 'Profili WAF',
        'configuration.section_vservers': 'vServer',
        'configuration.categories_intro': 'Categorie confrontate con l’NVD (database CVE). Trascina su un profilo per metterla in attesa. "{build_link}" crea da questa un vero oggetto firma (non ancora verificato su un’appliance reale, vedi README).',
        'configuration.rules_db_loaded': 'Database delle regole: {rule_count} regole (schema {schema}, versione {version})',
        'configuration.rules_db_not_loaded': 'Database delle regole: non ancora caricato',
        'configuration.rules_db_update_button': 'Aggiorna database delle regole',
        'configuration.category_cve_count': '{count} CVE · {terms}',
        'configuration.category_rule_match': '{matched} di {total} con regola NetScaler corrispondente',
        'configuration.details_link': 'Mostra dettagli',
        'configuration.build_link': 'Crea in NetScaler',
        'configuration.delete_link': 'Elimina',
        'configuration.signatures_intro': 'Trascina una firma su un profilo per assegnarla a quel profilo. I set di firme integrati di Citrix non vengono mostrati.',
        'configuration.no_custom_signatures': 'Nessun oggetto firma personalizzato trovato (solo set integrati presenti o errore API).',
        'configuration.waf_profiles_intro': 'Trascina un profilo su un vServer per creare e associare una nuova policy. Trascina una firma su un profilo per assegnarla.',
        'configuration.profile_signature_label': 'Firma: {name}',
        'configuration.profile_pending_label': 'In attesa: {names}',
        'configuration.no_vservers': 'Nessun vServer LB o CS trovato oppure errore API.',
        'configuration.js_loading_signature_file': 'Caricamento del file delle firme (può richiedere un momento)…',
        'configuration.js_freshness_never_loaded': 'Attualmente disponibile: versione {version} (non ancora caricata)',
        'configuration.js_freshness_current': '✓ Firma aggiornata',
        'configuration.js_freshness_outdated': '⚠ Nuova versione delle firme disponibile (versione {newest}, caricata: versione {loaded}) – aggiornare il database delle regole',
        'sidebar.ns_version': 'Versione',
        'configuration.title_tag': 'Configurazione – WAF Monitor',
        'time.minute_1': '1 minuto',
        'time.minutes_3': '3 minuti',
        'time.minutes_5': '5 minuti',
        'logging.title_tag': 'Registrazione – WAF Monitor',
        'logging.entries_from': 'Voci da',
        'logging.search_placeholder': 'Cerca, es. ID transazione',
        'logging.clear_filter_title': 'Cancella filtro',
        'logging.action_label': 'Azione',
        'logging.poll_interval_label': 'Aggiorna ogni',
        'logging.fetch_now': 'Recupera ora',
        'logging.fetch_now_title': 'Recupera subito i dati dal NetScaler',
        'logging.clear_list': 'Svuota elenco',
        'logging.clear_list_title': 'Svuota solo la visualizzazione, non il ns.log',
        'logging.no_filter_matches': 'Nessuna voce corrisponde ai criteri di filtro.',
        'logging.no_entries': 'Nessuna voce trovata in {filename}.',
        'logging.detail_message': 'Messaggio',
        'logging.detail_request_url': 'Request-URL',
        'logging.detail_severity': 'Gravità',
        'logging.js_updating': 'aggiornamento in corso…',
        'logging.js_session_expired': 'Sessione scaduta – effettua di nuovo l’accesso',
        'logging.js_last_updated_prefix': 'ultimo aggiornamento alle ',
        'logging.js_update_failed': 'Aggiornamento non riuscito – controlla la connessione',
        'logging.js_list_cleared_prefix': 'Elenco svuotato alle ',
        'logging.js_list_cleared_suffix': ' – verrà ripopolato al prossimo aggiornamento (polling o „Fetch now“).',
        'sidebar.tagline': 'appfw · console policy',
        'sidebar.navigation': 'Navigazione',
        'sidebar.dashboard': 'Dashboard',
        'sidebar.policies': 'Policy',
        'sidebar.default_profiles': 'Profili predefiniti',
        'sidebar.custom_profiles': 'Profili personalizzati',
        'sidebar.configuration': 'Configurazione',
        'sidebar.logging': 'Registrazione',
        'sidebar.logged_in_as': 'Connesso come',
        'sidebar.logout': 'Disconnetti',

        'login.title_tag': 'Accesso – WAF Monitor',
        'login.heading': 'Accedi',
        'login.hint': 'Inserisci le credenziali del dispositivo NetScaler.',
        'login.field_nsip': 'IP NetScaler',
        'login.field_nsip_placeholder': 'es. 10.20.30.40',
        'login.field_username': 'Nome utente',
        'login.field_password': 'Password',
        'login.submit': 'Accedi',
        'login.footnote': 'NITRO API · Si consiglia una connessione HTTPS',

        'dashboard.title': 'Panoramica',
        'dashboard.section_policies': 'WAF Policy',
        'dashboard.no_policies': 'Nessuna policy WAF trovata o errore API.',
        'dashboard.section_default_profiles': 'Profili predefiniti (integrati)',
        'dashboard.no_default_profiles': 'Nessun profilo predefinito disponibile.',
        'dashboard.section_custom_profiles': 'Profili personalizzati (propri)',
        'dashboard.no_custom_profiles': 'Nessun profilo personalizzato disponibile.',
        'dashboard.kpi_policies': 'WAF Policy',
        'dashboard.kpi_default_profiles': 'Profili predefiniti',
        'dashboard.kpi_custom_profiles': 'Profili personalizzati',

        'policy.hits': 'Hit',
        'policy.not_bound': 'non associato',
        'policy.detail_profile': 'Profilo',
        'policy.detail_hits': 'Hit',
        'policy.detail_vserver': 'vServer',
        'policy.no_binding': 'Nessuna associazione trovata',
        'policy.detail_comment': 'Commento',
        'policy.detail_rule': 'Regola',

        'profile.no_config': 'Nessun altro dato di configurazione disponibile.',
        'profile.security_checks': 'Security Checks',
        'profile.general_settings': 'General Profile Settings',
        'check.save': 'Salva',
        'check.discard': 'Annulla',

        'footer.nitro_api': 'NITRO API',
    },
    'fr': {
        'configuration.vserver_no_policy': 'aucune policy',
        'configuration.vserver_backend_label': 'Backend',
        'configuration.vserver_no_backend': 'aucun backend lié',
        'configuration.vserver_no_policy_bound': 'Aucune policy AppFW liée à ce vServer.',
        'configuration.intro': 'vServers avec leurs backends (Service/ServiceGroup) et les policies WAF liées - base pour la création de règles par objet. Actuellement en lecture seule.',
        'configuration.section_signature_categories': 'Catégories de signatures',
        'configuration.section_signatures': 'Signatures',
        'configuration.section_waf_profiles': 'Profils WAF',
        'configuration.section_vservers': 'vServers',
        'configuration.categories_intro': 'Catégories comparées à la NVD (base de données CVE). Glisser sur un profil pour la mettre en attente. « {build_link} » en crée un véritable objet de signature (pas encore vérifié sur une appliance réelle, voir README).',
        'configuration.rules_db_loaded': 'Base de règles : {rule_count} règles (schéma {schema}, version {version})',
        'configuration.rules_db_not_loaded': 'Base de règles : pas encore chargée',
        'configuration.rules_db_update_button': 'Mettre à jour la base de règles',
        'configuration.category_cve_count': '{count} CVE · {terms}',
        'configuration.category_rule_match': '{matched} sur {total} avec une règle NetScaler correspondante',
        'configuration.details_link': 'Afficher les détails',
        'configuration.build_link': 'Créer dans NetScaler',
        'configuration.delete_link': 'Supprimer',
        'configuration.signatures_intro': 'Glisser une signature sur un profil pour la lui assigner. Les jeux de signatures intégrés de Citrix ne sont pas affichés.',
        'configuration.no_custom_signatures': 'Aucun objet de signature personnalisé trouvé (seuls des jeux intégrés existent, ou erreur API).',
        'configuration.waf_profiles_intro': "Glisser un profil sur un vServer pour créer et lier une nouvelle policy. Glisser une signature sur un profil pour l'assigner.",
        'configuration.profile_signature_label': 'Signature : {name}',
        'configuration.profile_pending_label': 'En attente : {names}',
        'configuration.no_vservers': 'Aucun vServer LB ou CS trouvé, ou erreur API.',
        'configuration.js_loading_signature_file': 'Chargement du fichier de signatures (peut prendre un moment)…',
        'configuration.js_freshness_never_loaded': 'Actuellement disponible : version {version} (pas encore chargée)',
        'configuration.js_freshness_current': '✓ Signature à jour',
        'configuration.js_freshness_outdated': '⚠ Nouvelle version des signatures disponible (version {newest}, chargée : version {loaded}) – veuillez mettre à jour la base de règles',
        'sidebar.ns_version': 'Version',
        'configuration.title_tag': 'Configuration – WAF Monitor',
        'time.minute_1': '1 minute',
        'time.minutes_3': '3 minutes',
        'time.minutes_5': '5 minutes',
        'logging.title_tag': 'Journalisation – WAF Monitor',
        'logging.entries_from': 'Entrées depuis',
        'logging.search_placeholder': 'Rechercher, p. ex. ID de transaction',
        'logging.clear_filter_title': 'Effacer le filtre',
        'logging.action_label': 'Action',
        'logging.poll_interval_label': 'Actualiser toutes les',
        'logging.fetch_now': 'Récupérer maintenant',
        'logging.fetch_now_title': 'Récupérer immédiatement depuis le NetScaler',
        'logging.clear_list': 'Vider la liste',
        'logging.clear_list_title': "Vide uniquement l'affichage, pas le ns.log",
        'logging.no_filter_matches': 'Aucune entrée ne correspond aux critères de filtre.',
        'logging.no_entries': 'Aucune entrée trouvée dans {filename}.',
        'logging.detail_message': 'Message',
        'logging.detail_request_url': 'Request-URL',
        'logging.detail_severity': 'Gravité',
        'logging.js_updating': 'actualisation en cours…',
        'logging.js_session_expired': 'Session expirée – veuillez vous reconnecter',
        'logging.js_last_updated_prefix': 'dernière actualisation à ',
        'logging.js_update_failed': 'Échec de l’actualisation – vérifiez la connexion',
        'logging.js_list_cleared_prefix': 'Liste vidée à ',
        'logging.js_list_cleared_suffix': ' – sera à nouveau remplie lors de la prochaine actualisation (polling ou « Fetch now »).',
        'sidebar.tagline': 'appfw · console policy',
        'sidebar.navigation': 'Navigation',
        'sidebar.dashboard': 'Dashboard',
        'sidebar.policies': 'Policies',
        'sidebar.default_profiles': 'Profils par défaut',
        'sidebar.custom_profiles': 'Profils personnalisés',
        'sidebar.configuration': 'Configuration',
        'sidebar.logging': 'Journalisation',
        'sidebar.logged_in_as': 'Connecté en tant que',
        'sidebar.logout': 'Déconnexion',

        'login.title_tag': 'Connexion – WAF Monitor',
        'login.heading': 'Connexion',
        'login.hint': "Saisissez les identifiants de l'appliance NetScaler.",
        'login.field_nsip': 'IP NetScaler',
        'login.field_nsip_placeholder': 'p. ex. 10.20.30.40',
        'login.field_username': "Nom d'utilisateur",
        'login.field_password': 'Mot de passe',
        'login.submit': 'Se connecter',
        'login.footnote': 'API NITRO · Connexion HTTPS recommandée',

        'dashboard.title': 'Aperçu',
        'dashboard.section_policies': 'WAF Policies',
        'dashboard.no_policies': 'Aucune policy WAF trouvée ou erreur API.',
        'dashboard.section_default_profiles': 'Profils par défaut (intégrés)',
        'dashboard.no_default_profiles': 'Aucun profil par défaut disponible.',
        'dashboard.section_custom_profiles': 'Profils personnalisés (propres)',
        'dashboard.no_custom_profiles': 'Aucun profil personnalisé disponible.',
        'dashboard.kpi_policies': 'WAF Policies',
        'dashboard.kpi_default_profiles': 'Profils par défaut',
        'dashboard.kpi_custom_profiles': 'Profils personnalisés',

        'policy.hits': 'Hits',
        'policy.not_bound': 'non liée',
        'policy.detail_profile': 'Profil',
        'policy.detail_hits': 'Hits',
        'policy.detail_vserver': 'vServer',
        'policy.no_binding': 'Aucune liaison trouvée',
        'policy.detail_comment': 'Commentaire',
        'policy.detail_rule': 'Règle',

        'profile.no_config': 'Aucune autre donnée de configuration disponible.',
        'profile.security_checks': 'Security Checks',
        'profile.general_settings': 'General Profile Settings',
        'check.save': 'Enregistrer',
        'check.discard': 'Annuler',

        'footer.nitro_api': 'NITRO API',
    },
    'en': {
        'configuration.vserver_no_policy': 'no policy',
        'configuration.vserver_backend_label': 'Backend',
        'configuration.vserver_no_backend': 'no backend bound',
        'configuration.vserver_no_policy_bound': 'No AppFW policy bound to this vServer.',
        'configuration.intro': 'vServers with their backends (service/service group) and bound WAF policies - basis for object-based rule creation. Currently read-only.',
        'configuration.section_signature_categories': 'Signature Categories',
        'configuration.section_signatures': 'Signatures',
        'configuration.section_waf_profiles': 'WAF Profiles',
        'configuration.section_vservers': 'vServers',
        'configuration.categories_intro': 'Categories matched against the NVD (CVE database). Drag onto a profile to mark it pending. "{build_link}" builds a real signature object from it (not yet verified against a real appliance, see README).',
        'configuration.rules_db_loaded': 'Rule database: {rule_count} rules (schema {schema}, version {version})',
        'configuration.rules_db_not_loaded': 'Rule database: not loaded yet',
        'configuration.rules_db_update_button': 'Update rule database',
        'configuration.category_cve_count': '{count} CVEs · {terms}',
        'configuration.category_rule_match': '{matched} of {total} with a matching NetScaler rule',
        'configuration.details_link': 'Show details',
        'configuration.build_link': 'Create in NetScaler',
        'configuration.delete_link': 'Delete',
        'configuration.signatures_intro': "Drag a signature onto a profile to assign it to that profile. Citrix's built-in signature sets are not shown.",
        'configuration.no_custom_signatures': 'No custom signature objects found (only built-in sets present, or an API error).',
        'configuration.waf_profiles_intro': 'Drag a profile onto a vServer to create and bind a new policy for it. Drag a signature onto a profile to assign it.',
        'configuration.profile_signature_label': 'Signature: {name}',
        'configuration.profile_pending_label': 'Pending: {names}',
        'configuration.no_vservers': 'No LB or CS vServers found, or an API error.',
        'configuration.js_loading_signature_file': 'Loading signature file (can take a moment)…',
        'configuration.js_freshness_never_loaded': 'Currently available: version {version} (not loaded yet)',
        'configuration.js_freshness_current': '✓ Signature up to date',
        'configuration.js_freshness_outdated': '⚠ New signature version available (version {newest}, loaded: version {loaded}) – please update the rule database',
        'sidebar.ns_version': 'Version',
        'configuration.title_tag': 'Configuration – WAF Monitor',
        'time.minute_1': '1 minute',
        'time.minutes_3': '3 minutes',
        'time.minutes_5': '5 minutes',
        'logging.title_tag': 'Logging – WAF Monitor',
        'logging.entries_from': 'Entries from',
        'logging.search_placeholder': 'Search, e.g. transaction ID',
        'logging.clear_filter_title': 'Clear filter',
        'logging.action_label': 'Action',
        'logging.poll_interval_label': 'Refresh every',
        'logging.fetch_now': 'Fetch now',
        'logging.fetch_now_title': 'Fetch immediately from the NetScaler',
        'logging.clear_list': 'Clear list',
        'logging.clear_list_title': 'Clears only the display, not the ns.log',
        'logging.no_filter_matches': 'No entries match the filter criteria.',
        'logging.no_entries': 'No entries found in {filename}.',
        'logging.detail_message': 'Message',
        'logging.detail_request_url': 'Request-URL',
        'logging.detail_severity': 'Severity',
        'logging.js_updating': 'refreshing…',
        'logging.js_session_expired': 'Session expired – please log in again',
        'logging.js_last_updated_prefix': 'last updated at ',
        'logging.js_update_failed': 'Refresh failed – check the connection',
        'logging.js_list_cleared_prefix': 'List cleared at ',
        'logging.js_list_cleared_suffix': ' – will be refilled on the next update (polling or "Fetch now").',
        'sidebar.tagline': 'appfw · policy console',
        'sidebar.navigation': 'Navigation',
        'sidebar.dashboard': 'Dashboard',
        'sidebar.policies': 'Policies',
        'sidebar.default_profiles': 'Default Profiles',
        'sidebar.custom_profiles': 'Custom Profiles',
        'sidebar.configuration': 'Configuration',
        'sidebar.logging': 'Logging',
        'sidebar.logged_in_as': 'Logged in as',
        'sidebar.logout': 'Log out',

        'login.title_tag': 'Login – WAF Monitor',
        'login.heading': 'Log in',
        'login.hint': 'Enter the NetScaler device credentials.',
        'login.field_nsip': 'NetScaler IP',
        'login.field_nsip_placeholder': 'e.g. 10.20.30.40',
        'login.field_username': 'Username',
        'login.field_password': 'Password',
        'login.submit': 'Log in',
        'login.footnote': 'NITRO API · HTTPS connection recommended',

        'dashboard.title': 'Overview',
        'dashboard.section_policies': 'WAF Policies',
        'dashboard.no_policies': 'No WAF policies found or API error.',
        'dashboard.section_default_profiles': 'Default Profiles (Built-in)',
        'dashboard.no_default_profiles': 'No default profiles available.',
        'dashboard.section_custom_profiles': 'Custom Profiles (Own)',
        'dashboard.no_custom_profiles': 'No custom profiles available.',
        'dashboard.kpi_policies': 'WAF Policies',
        'dashboard.kpi_default_profiles': 'Default Profiles',
        'dashboard.kpi_custom_profiles': 'Custom Profiles',

        'policy.hits': 'Hits',
        'policy.not_bound': 'not bound',
        'policy.detail_profile': 'Profile',
        'policy.detail_hits': 'Hits',
        'policy.detail_vserver': 'vServer',
        'policy.no_binding': 'No binding found',
        'policy.detail_comment': 'Comment',
        'policy.detail_rule': 'Rule',

        'profile.no_config': 'No further configuration data available.',
        'profile.security_checks': 'Security Checks',
        'profile.general_settings': 'General Profile Settings',
        'check.save': 'Save',
        'check.discard': 'Discard',

        'footer.nitro_api': 'NITRO API',
    },
}


def detect_locale(accept_language_header):
    """
    Wählt die beste unterstützte Sprache (de/it/fr/en) aus dem
    "Accept-Language"-Header des Browsers. Fällt auf Englisch zurück, wenn
    keine der im Header genannten Sprachen unterstützt wird (so vom Nutzer
    gewünscht) oder der Header fehlt/leer ist.
    """
    if not accept_language_header:
        return DEFAULT_LOCALE
    # Header-Format: "de-DE,de;q=0.9,en;q=0.8" - nach Priorität (q) sortiert,
    # dann jeweils nur den Sprachanteil vor einem eventuellen "-" betrachten.
    entries = []
    for part in accept_language_header.split(','):
        part = part.strip()
        if not part:
            continue
        if ';q=' in part:
            lang, q = part.split(';q=', 1)
            try:
                quality = float(q)
            except ValueError:
                quality = 1.0
        else:
            lang, quality = part, 1.0
        entries.append((lang.strip().split('-')[0].lower(), quality))
    entries.sort(key=lambda pair: pair[1], reverse=True)
    for lang, _ in entries:
        if lang in SUPPORTED_LOCALES:
            return lang
    return DEFAULT_LOCALE


def translate(locale, key, **kwargs):
    """Gibt die Übersetzung von 'key' in 'locale' zurück, fällt auf Englisch
    und dann auf den Key selbst zurück, falls nicht vorhanden (damit ein
    fehlender Schlüssel sichtbar auffällt statt eine Exception zu werfen).
    Übergebene kwargs werden per str.format() in Platzhalter eingesetzt
    (z.B. 'log.no_entries': 'Keine Einträge in {filename} gefunden.')."""
    table = TRANSLATIONS.get(locale, TRANSLATIONS[DEFAULT_LOCALE])
    text = table.get(key, TRANSLATIONS[DEFAULT_LOCALE].get(key, key))
    if kwargs:
        try:
            return text.format(**kwargs)
        except (KeyError, IndexError):
            return text
    return text


# ---------------------------------------------------------------------------
# BOT-Management-Texte (Dashboard, Konfiguration, Logging-Filter)
# ---------------------------------------------------------------------------
_BOT_TEXTS = {
    'de': {
        'sidebar.bot_profiles': 'Profile',
        'logging.source_label': 'Quelle',
                'bot.signatures_intro': 'Signatur auf ein Profil ziehen, um sie diesem Profil zuzuweisen. Die Signatur steuert, welche Bots (z. B. Suchmaschinen, Scraper) erkannt werden.',
        'bot.no_signatures': 'Keine BOT-Signaturen gefunden (oder API-Fehler).',
        'bot.signature_default': 'Default',
        'bot.profile_signature_label': 'Signatur: {name}',
        'bot.sig_checking': 'Aktualität wird geprüft …',
        'bot.sig_version': 'Version {version}',
        'bot.sig_clone': 'Clone',
        'bot.sig_update_button': 'Auf Updates prüfen',
        'bot.sig_delete': 'Löschen',
        'bot.dashboard_title': 'BOT-Dashboard',
        'bot.dashboard_title_tag': 'BOT-Dashboard',
        'bot.config_title': 'BOT-Konfiguration',
        'bot.config_title_tag': 'BOT-Konfiguration – WAF Monitor',
        'bot.config_intro': 'Eigene BOT-Profile anlegen und per Drag & Drop auf einen vServer ziehen – dabei wird eine neue BOT-Policy angelegt und gebunden.',
        'bot.kpi_policies': 'BOT-Policies',
        'bot.kpi_profiles': 'BOT-Profile',
        'bot.section_policies': 'BOT-Policies',
        'bot.section_profiles': 'BOT-Profile',
        'bot.no_policies': 'Keine BOT-Policies gefunden (oder Bot Management ist nicht lizenziert).',
        'bot.no_profiles': 'Keine BOT-Profile gefunden (oder Bot Management ist nicht lizenziert).',
        'bot.checks': 'Bot-Checks',
        'bot.bindings_hint': 'Einträge werden geladen…',
        'bot.general': 'Allgemein',
        'bot.enabled': 'Aktiv',
        'bot.bind_link': 'An vServer binden',
        'bot.vserver_no_policy': 'keine BOT-Policy',
        'bot.vserver_no_policy_bound': 'Keine BOT-Policy gebunden.',
    },
    'en': {
        'sidebar.bot_profiles': 'Profiles',
        'logging.source_label': 'Source',
                'bot.signatures_intro': 'Drag a signature onto a profile to assign it to that profile. The signature defines which bots (e.g. search engines, scrapers) are detected.',
        'bot.no_signatures': 'No BOT signatures found (or API error).',
        'bot.signature_default': 'Default',
        'bot.profile_signature_label': 'Signature: {name}',
        'bot.sig_checking': 'Checking for updates …',
        'bot.sig_version': 'Version {version}',
        'bot.sig_clone': 'Clone',
        'bot.sig_update_button': 'Check for updates',
        'bot.sig_delete': 'Delete',
        'bot.dashboard_title': 'BOT Dashboard',
        'bot.dashboard_title_tag': 'BOT Dashboard',
        'bot.config_title': 'BOT Configuration',
        'bot.config_title_tag': 'BOT Configuration – WAF Monitor',
        'bot.config_intro': 'Create custom BOT profiles and drag them onto a vServer – a new BOT policy is created and bound.',
        'bot.kpi_policies': 'BOT Policies',
        'bot.kpi_profiles': 'BOT Profiles',
        'bot.section_policies': 'BOT Policies',
        'bot.section_profiles': 'BOT Profiles',
        'bot.no_policies': 'No BOT policies found (or Bot Management is not licensed).',
        'bot.no_profiles': 'No BOT profiles found (or Bot Management is not licensed).',
        'bot.checks': 'Bot checks',
        'bot.bindings_hint': 'Loading entries…',
        'bot.general': 'General',
        'bot.enabled': 'Enabled',
        'bot.bind_link': 'Bind to vServer',
        'bot.vserver_no_policy': 'no BOT policy',
        'bot.vserver_no_policy_bound': 'No BOT policy bound.',
    },
    'it': {
        'sidebar.bot_profiles': 'Profili',
        'logging.source_label': 'Origine',
                'bot.signatures_intro': 'Trascina una firma su un profilo per assegnarla a quel profilo.',
        'bot.no_signatures': 'Nessuna firma BOT trovata (o errore API).',
        'bot.signature_default': 'Default',
        'bot.profile_signature_label': 'Firma: {name}',
        'bot.sig_checking': 'Verifica aggiornamenti …',
        'bot.sig_version': 'Versione {version}',
        'bot.sig_clone': 'Clone',
        'bot.sig_update_button': 'Verifica aggiornamenti',
        'bot.sig_delete': 'Elimina',
        'bot.dashboard_title': 'Dashboard BOT',
        'bot.config_title': 'Configurazione BOT',
        'bot.kpi_policies': 'Policy BOT',
        'bot.kpi_profiles': 'Profili BOT',
        'bot.section_policies': 'Policy BOT',
        'bot.section_profiles': 'Profili BOT',
        'bot.enabled': 'Attivo',
        'bot.general': 'Generale',
        'bot.checks': 'Controlli bot',
        'bot.bindings_hint': 'Caricamento voci…',
        'bot.config_intro': 'Crea profili BOT personalizzati e trascinali su un vServer: viene creata e associata una nuova policy BOT.',
        'bot.config_title_tag': 'Configurazione BOT – WAF Monitor',
        'bot.dashboard_title_tag': 'Dashboard BOT',
        'bot.no_policies': 'Nessuna policy BOT trovata (o Bot Management non è con licenza).',
        'bot.no_profiles': 'Nessun profilo BOT trovato (o Bot Management non è con licenza).',
        'bot.bind_link': 'Associa a vServer',
        'bot.vserver_no_policy': 'nessuna policy BOT',
        'bot.vserver_no_policy_bound': 'Nessuna policy BOT associata.',
    },
    'fr': {
        'sidebar.bot_profiles': 'Profils',
        'logging.source_label': 'Source',
                'bot.signatures_intro': 'Glisser une signature sur un profil pour la lui assigner.',
        'bot.no_signatures': 'Aucune signature BOT trouvée (ou erreur API).',
        'bot.signature_default': 'Default',
        'bot.profile_signature_label': 'Signature : {name}',
        'bot.sig_checking': 'Vérification des mises à jour …',
        'bot.sig_version': 'Version {version}',
        'bot.sig_clone': 'Clone',
        'bot.sig_update_button': 'Rechercher des mises à jour',
        'bot.sig_delete': 'Supprimer',
        'bot.dashboard_title': 'Tableau de bord BOT',
        'bot.config_title': 'Configuration BOT',
        'bot.kpi_policies': 'Policies BOT',
        'bot.kpi_profiles': 'Profils BOT',
        'bot.section_policies': 'Policies BOT',
        'bot.section_profiles': 'Profils BOT',
        'bot.enabled': 'Actif',
        'bot.general': 'Général',
        'bot.checks': 'Contrôles bot',
        'bot.bindings_hint': 'Chargement des entrées…',
        'bot.config_intro': 'Créez des profils BOT personnalisés et glissez-les sur un vServer : une nouvelle policy BOT est créée et liée.',
        'bot.config_title_tag': 'Configuration BOT – WAF Monitor',
        'bot.dashboard_title_tag': 'Tableau de bord BOT',
        'bot.no_policies': 'Aucune policy BOT trouvée (ou Bot Management n\'est pas sous licence).',
        'bot.no_profiles': 'Aucun profil BOT trouvé (ou Bot Management n\'est pas sous licence).',
        'bot.bind_link': 'Lier à un vServer',
        'bot.vserver_no_policy': 'aucune policy BOT',
        'bot.vserver_no_policy_bound': 'Aucune policy BOT liée.',
    },
}
for _locale, _texts in _BOT_TEXTS.items():
    TRANSLATIONS[_locale].update(_texts)

# ---------------------------------------------------------------------------
# CEF-Logging-Hinweis (WAF-Dashboard, Logging-Seite)
# ---------------------------------------------------------------------------
_CEF_TEXTS = {'de': {'cef.banner_title': 'CEF-Logging ist nicht aktiv', 'cef.banner_text': 'Dieses Tool wertet WAF-Ereignisse im CEF-Format aus. Ist CEF-Logging aus (NetScaler-Standard), schreibt die WAF im nativen Format, und hier erscheinen keine WAF-Einträge.', 'cef.enable_button': 'CEF-Logging aktivieren', 'cef.confirm_title': 'CEF-Logging aktivieren?', 'cef.confirm_text': 'Setzt global „set appfw settings -CEFLogging ON“. Das gilt für alle WAF-Profile: neue WAF-Meldungen in ns.log und an angebundene Syslog-Server erscheinen danach im CEF-Format statt im nativen Format. Auswertungen, die das native Format erwarten, können davon betroffen sein. Bereits geschriebene Zeilen bleiben unverändert.', 'cef.confirm_submit': 'Aktivieren', 'cef.cancel': 'Abbrechen', 'cef.session_expired': 'Sitzung abgelaufen – bitte neu anmelden.', 'cef.network_error': 'Netzwerkfehler – bitte erneut versuchen.'}, 'en': {'cef.banner_title': 'CEF logging is not active', 'cef.banner_text': 'This tool reads WAF events in CEF format. With CEF logging off (the NetScaler default) the WAF writes the native format, and no WAF entries appear here.', 'cef.enable_button': 'Enable CEF logging', 'cef.confirm_title': 'Enable CEF logging?', 'cef.confirm_text': 'Sets "set appfw settings -CEFLogging ON" globally. It applies to all WAF profiles: new WAF messages in ns.log and on connected syslog servers will use the CEF format instead of the native format. Evaluations that expect the native format may be affected. Lines already written stay unchanged.', 'cef.confirm_submit': 'Enable', 'cef.cancel': 'Cancel', 'cef.session_expired': 'Session expired – please log in again.', 'cef.network_error': 'Network error – please try again.'}, 'it': {'cef.banner_title': 'Il logging CEF non è attivo', 'cef.banner_text': 'Questo strumento legge gli eventi WAF in formato CEF. Con il logging CEF disattivato (impostazione predefinita di NetScaler) il WAF scrive nel formato nativo e qui non compaiono voci WAF.', 'cef.enable_button': 'Attiva logging CEF', 'cef.confirm_title': 'Attivare il logging CEF?', 'cef.confirm_text': 'Imposta globalmente "set appfw settings -CEFLogging ON". Vale per tutti i profili WAF: i nuovi messaggi WAF in ns.log e sui server syslog collegati useranno il formato CEF invece di quello nativo. Le analisi che si aspettano il formato nativo potrebbero esserne influenzate. Le righe già scritte restano invariate.', 'cef.confirm_submit': 'Attiva', 'cef.cancel': 'Annulla', 'cef.session_expired': 'Sessione scaduta – accedi di nuovo.', 'cef.network_error': 'Errore di rete – riprova.'}, 'fr': {'cef.banner_title': 'La journalisation CEF n’est pas active', 'cef.banner_text': 'Cet outil lit les événements WAF au format CEF. Avec la journalisation CEF désactivée (réglage par défaut de NetScaler), le WAF écrit au format natif et aucune entrée WAF n’apparaît ici.', 'cef.enable_button': 'Activer la journalisation CEF', 'cef.confirm_title': 'Activer la journalisation CEF ?', 'cef.confirm_text': 'Définit globalement « set appfw settings -CEFLogging ON ». Cela s’applique à tous les profils WAF : les nouveaux messages WAF dans ns.log et sur les serveurs syslog connectés utiliseront le format CEF au lieu du format natif. Les analyses qui attendent le format natif peuvent être affectées. Les lignes déjà écrites restent inchangées.', 'cef.confirm_submit': 'Activer', 'cef.cancel': 'Annuler', 'cef.session_expired': 'Session expirée – veuillez vous reconnecter.', 'cef.network_error': 'Erreur réseau – veuillez réessayer.'}}
for _locale, _texts in _CEF_TEXTS.items():
    TRANSLATIONS[_locale].update(_texts)

# ---------------------------------------------------------------------------
# SSL-Konfigurationsseite
# ---------------------------------------------------------------------------
_SSL_TEXTS = {
    'de': {
        'ssl.title_tag': 'SSL-Konfiguration – WAF Monitor',
        'ssl.config_title': 'SSL-Konfiguration',
        'ssl.config_intro': 'Front-End-SSL-Profile des NetScalers: Default-Profil aktivieren, Profile nach BSI, NIST oder „Kompatibel“ anlegen und per Drag & Drop an einen SSL-vServer binden. Noch nicht an einer echten Appliance verifiziert – erst im Lab testen.',
        'ssl.default_off_title': 'Das SSL-Default-Profil ist nicht aktiv',
        'ssl.default_off_text': 'Ohne Default-Profil arbeiten die SSL-Einstellungen im klassischen Modus. Das Aktivieren ist nicht rückgängig zu machen.',
        'ssl.default_enable_button': 'Default-Profil aktivieren',
        'ssl.default_unknown': 'Der Status des Default-Profils konnte nicht gelesen werden.',
        'ssl.default_on': 'Das SSL-Default-Profil ist aktiv.',
        'ssl.default_dialog_title': 'Default-Profil aktivieren?',
        'ssl.default_dialog_text': 'Setzt „set ssl parameter -defaultProfile ENABLED“. Das lässt sich über GUI/CLI nicht mehr abschalten. Alle SSL-vServer und -Services erhalten die Standardprofile (ns_default_ssl_profile_frontend/backend); eigene Backend-Einstellungen können verloren gehen. Dieses Tool speichert die Konfiguration anschließend automatisch – sichern Sie vorher die ns.conf.',
        'ssl.default_backup_check': 'Ich habe die Konfiguration (ns.conf) gesichert und möchte das Default-Profil aktivieren.',
        'ssl.section_catalog': 'Neue CipherGroups (BSI / NIST / Kompatibel)',
        'ssl.catalog_intro': 'Namensschema <Quelle>_<Jahr>. Das Anlegen erzeugt nur die CipherGroup (kein Profil, keine Bindung an einen vServer). Ziehen Sie die Gruppe anschließend per Drag & Drop auf ein eigenes Profil. Was der NetScaler nicht anbietet, wird übersprungen und gemeldet. Kurven/PQC (X25519_MLKEM768) gehören zum Profil und kommen aus der Palette.',
        'ssl.exists': 'vorhanden',
        'ssl.suites_count': '{count} Cipher-Suiten',
        'ssl.curves': 'Kurven',
        'ssl.checked': 'Katalog-Stand: {date}',
        'ssl.details': 'Details',
        'ssl.create': 'CipherGroup anlegen',
        'ssl.section_profiles': 'Vorhandene SSL-Profile',
        'ssl.profiles_intro': 'Front-End-Profil auf einen vServer ziehen, um es zu binden. Back-End-Profile sind nur zur Ansicht.',
        'ssl.type_frontend': 'Front End',
        'ssl.type_backend': 'Back End',
        'ssl.builtin': 'eingebaut',
        'ssl.catalog_tag': 'Katalog',
        'ssl.no_profiles': 'Keine SSL-Profile gefunden (oder API-Fehler).',
        'ssl.section_vservers': 'SSL-vServer',
        'ssl.profile_label': 'Profil',
        'ssl.no_profile': 'kein Profil',
        'ssl.no_vservers': 'Keine SSL-LB- oder -CS-vServer gefunden oder API-Fehler.',
        'ssl.cancel': 'Abbrechen',
        'ssl.close': 'Schließen',
        'ssl.loading': 'Lädt …',
        'ssl.none_bound': '(keine)',
        'ssl.session_expired': 'Sitzung abgelaufen – bitte neu anmelden.',
        'ssl.network_error': 'Netzwerkfehler – bitte erneut versuchen.',
        'ssl.create_dialog_title': 'CipherGroup anlegen',
        'ssl.create_dialog_text': 'Legt eine CipherGroup mit den folgenden Cipher-Suiten (in dieser Reihenfolge) an. Es wird kein Profil angelegt oder geändert. Durchgestrichene Suiten bietet der NetScaler nicht an.',
        'ssl.bind_dialog_title': 'Profil an vServer binden',
        'ssl.bind_dialog_text': 'Setzt das Profil am vServer (set ssl vserver -sslProfile). Neue Verbindungen verwenden sofort die Cipher des Profils; Clients, die nur ältere Verfahren beherrschen, können dann nicht mehr verbinden.',
        'ssl.bind_replace': 'Achtung: Der vServer nutzt bereits das Profil „{current}“; es wird ersetzt.',
        'ssl.bind_submit': 'Binden',
        'ssl.details_title': 'Details',
        'ssl.verify_note': 'Die Listen sind aus öffentlichen Zusammenfassungen abgeleitet und nicht gegen das Originaldokument von BSI/NIST oder eine echte Appliance geprüft – vor dem Produktiveinsatz verifizieren.',
        'ssl.suite_unavailable': 'Vom NetScaler nicht angeboten',
        'ssl.ciphers': 'Cipher-Suiten',
    },
    'en': {
        'ssl.title_tag': 'SSL configuration – WAF Monitor',
        'ssl.config_title': 'SSL configuration',
        'ssl.config_intro': 'Front-end SSL profiles of the NetScaler: enable the default profile, create profiles following BSI, NIST or "Compatible", and bind them to an SSL vServer by drag and drop. Not yet verified on a real appliance – test in a lab first.',
        'ssl.default_off_title': 'The SSL default profile is not enabled',
        'ssl.default_off_text': 'Without the default profile, SSL settings work in the classic mode. Enabling it cannot be undone.',
        'ssl.default_enable_button': 'Enable default profile',
        'ssl.default_unknown': 'The state of the default profile could not be read.',
        'ssl.default_on': 'The SSL default profile is enabled.',
        'ssl.default_dialog_title': 'Enable default profile?',
        'ssl.default_dialog_text': 'Runs "set ssl parameter -defaultProfile ENABLED". This cannot be turned off again via GUI/CLI. All SSL vServers and services get the default profiles (ns_default_ssl_profile_frontend/backend); custom backend settings may be lost. This tool saves the configuration automatically afterwards – back up ns.conf first.',
        'ssl.default_backup_check': 'I have backed up the configuration (ns.conf) and want to enable the default profile.',
        'ssl.section_catalog': 'New cipher groups (BSI / NIST / Compatible)',
        'ssl.catalog_intro': 'Naming scheme <source>_<year>. Creating only creates the cipher group (no profile, no binding to a vServer). Afterwards drag the group onto a custom profile. Anything the NetScaler does not offer is skipped and reported. Curves/PQC (X25519_MLKEM768) belong to the profile and come from the palette.',
        'ssl.exists': 'exists',
        'ssl.suites_count': '{count} cipher suites',
        'ssl.curves': 'Curves',
        'ssl.checked': 'Catalog date: {date}',
        'ssl.details': 'Details',
        'ssl.create': 'Create cipher group',
        'ssl.section_profiles': 'Existing SSL profiles',
        'ssl.profiles_intro': 'Drag a front-end profile onto a vServer to bind it. Back-end profiles are view-only.',
        'ssl.type_frontend': 'Front end',
        'ssl.type_backend': 'Back end',
        'ssl.builtin': 'built-in',
        'ssl.catalog_tag': 'catalog',
        'ssl.no_profiles': 'No SSL profiles found (or API error).',
        'ssl.section_vservers': 'SSL vServers',
        'ssl.profile_label': 'Profile',
        'ssl.no_profile': 'no profile',
        'ssl.no_vservers': 'No SSL LB or CS vServers found, or API error.',
        'ssl.cancel': 'Cancel',
        'ssl.close': 'Close',
        'ssl.loading': 'Loading …',
        'ssl.none_bound': '(none)',
        'ssl.session_expired': 'Session expired – please log in again.',
        'ssl.network_error': 'Network error – please try again.',
        'ssl.create_dialog_title': 'Create cipher group',
        'ssl.create_dialog_text': 'Creates a cipher group with the following cipher suites (in this order). No profile is created or changed. Struck-through suites are not offered by the NetScaler.',
        'ssl.bind_dialog_title': 'Bind profile to vServer',
        'ssl.bind_dialog_text': 'Sets the profile on the vServer (set ssl vserver -sslProfile). New connections use the profile\'s ciphers immediately; clients that only support older methods can no longer connect.',
        'ssl.bind_replace': 'Note: the vServer already uses the profile "{current}"; it will be replaced.',
        'ssl.bind_submit': 'Bind',
        'ssl.details_title': 'Details',
        'ssl.verify_note': 'The lists are derived from public summaries and have not been checked against the original BSI/NIST document or a real appliance – verify before production use.',
        'ssl.suite_unavailable': 'Not offered by the NetScaler',
        'ssl.ciphers': 'Cipher suites',
    },
    'it': {
        'ssl.title_tag': 'Configurazione SSL – WAF Monitor',
        'ssl.config_title': 'Configurazione SSL',
        'ssl.config_intro': 'Profili SSL front-end del NetScaler: attivare il profilo predefinito, creare profili secondo BSI, NIST o «Compatibile» e associarli a un vServer SSL con drag & drop. Non ancora verificato su un\'appliance reale – prima testare in laboratorio.',
        'ssl.default_off_title': 'Il profilo SSL predefinito non è attivo',
        'ssl.default_off_text': 'Senza profilo predefinito le impostazioni SSL funzionano in modalità classica. L\'attivazione non è reversibile.',
        'ssl.default_enable_button': 'Attiva profilo predefinito',
        'ssl.default_unknown': 'Impossibile leggere lo stato del profilo predefinito.',
        'ssl.default_on': 'Il profilo SSL predefinito è attivo.',
        'ssl.default_dialog_title': 'Attivare il profilo predefinito?',
        'ssl.default_dialog_text': 'Esegue «set ssl parameter -defaultProfile ENABLED». Non è più disattivabile da GUI/CLI. Tutti i vServer e servizi SSL ricevono i profili predefiniti (ns_default_ssl_profile_frontend/backend); le impostazioni backend personalizzate possono andare perse. Questo strumento salva poi automaticamente la configurazione – eseguire prima un backup di ns.conf.',
        'ssl.default_backup_check': 'Ho salvato la configurazione (ns.conf) e voglio attivare il profilo predefinito.',
        'ssl.section_catalog': 'Nuovi gruppi di cipher (BSI / NIST / Compatibile)',
        'ssl.catalog_intro': 'Schema dei nomi <fonte>_<anno>. La creazione genera solo il gruppo di cipher (nessun profilo, nessuna associazione a un vServer). Poi trascinare il gruppo su un profilo personalizzato. Ciò che il NetScaler non offre viene saltato e segnalato. Curve/PQC (X25519_MLKEM768) appartengono al profilo e provengono dalla palette.',
        'ssl.exists': 'presente',
        'ssl.suites_count': '{count} cipher suite',
        'ssl.curves': 'Curve',
        'ssl.checked': 'Stato del catalogo: {date}',
        'ssl.details': 'Dettagli',
        'ssl.create': 'Crea gruppo di cipher',
        'ssl.section_profiles': 'Profili SSL esistenti',
        'ssl.profiles_intro': 'Trascinare un profilo front-end su un vServer per associarlo. I profili back-end sono solo in visualizzazione.',
        'ssl.type_frontend': 'Front end',
        'ssl.type_backend': 'Back end',
        'ssl.builtin': 'integrato',
        'ssl.catalog_tag': 'catalogo',
        'ssl.no_profiles': 'Nessun profilo SSL trovato (o errore API).',
        'ssl.section_vservers': 'vServer SSL',
        'ssl.profile_label': 'Profilo',
        'ssl.no_profile': 'nessun profilo',
        'ssl.no_vservers': 'Nessun vServer LB o CS SSL trovato o errore API.',
        'ssl.cancel': 'Annulla',
        'ssl.close': 'Chiudi',
        'ssl.loading': 'Caricamento …',
        'ssl.none_bound': '(nessuno)',
        'ssl.session_expired': 'Sessione scaduta – accedi di nuovo.',
        'ssl.network_error': 'Errore di rete – riprova.',
        'ssl.create_dialog_title': 'Crea gruppo di cipher',
        'ssl.create_dialog_text': 'Crea un gruppo di cipher con le seguenti cipher suite (in questo ordine). Nessun profilo viene creato o modificato. Le suite barrate non sono offerte dal NetScaler.',
        'ssl.bind_dialog_title': 'Associa profilo al vServer',
        'ssl.bind_dialog_text': 'Imposta il profilo sul vServer (set ssl vserver -sslProfile). Le nuove connessioni usano subito i cipher del profilo; i client che supportano solo metodi più vecchi non potranno più connettersi.',
        'ssl.bind_replace': 'Attenzione: il vServer usa già il profilo «{current}»; verrà sostituito.',
        'ssl.bind_submit': 'Associa',
        'ssl.details_title': 'Dettagli',
        'ssl.verify_note': 'Gli elenchi derivano da riepiloghi pubblici e non sono stati verificati rispetto al documento originale BSI/NIST né su un\'appliance reale – verificare prima dell\'uso in produzione.',
        'ssl.suite_unavailable': 'Non offerta dal NetScaler',
        'ssl.ciphers': 'Cipher suite',
    },
    'fr': {
        'ssl.title_tag': 'Configuration SSL – WAF Monitor',
        'ssl.config_title': 'Configuration SSL',
        'ssl.config_intro': 'Profils SSL front-end du NetScaler : activer le profil par défaut, créer des profils selon BSI, NIST ou « Compatible » et les lier à un vServer SSL par glisser-déposer. Pas encore vérifié sur une appliance réelle – tester d\'abord en laboratoire.',
        'ssl.default_off_title': 'Le profil SSL par défaut n\'est pas activé',
        'ssl.default_off_text': 'Sans profil par défaut, les paramètres SSL fonctionnent en mode classique. L\'activation est irréversible.',
        'ssl.default_enable_button': 'Activer le profil par défaut',
        'ssl.default_unknown': 'L\'état du profil par défaut n\'a pas pu être lu.',
        'ssl.default_on': 'Le profil SSL par défaut est activé.',
        'ssl.default_dialog_title': 'Activer le profil par défaut ?',
        'ssl.default_dialog_text': 'Exécute « set ssl parameter -defaultProfile ENABLED ». Cela ne peut plus être désactivé via GUI/CLI. Tous les vServers et services SSL reçoivent les profils par défaut (ns_default_ssl_profile_frontend/backend) ; des réglages backend personnalisés peuvent être perdus. Cet outil enregistre ensuite automatiquement la configuration – sauvegardez d\'abord ns.conf.',
        'ssl.default_backup_check': 'J\'ai sauvegardé la configuration (ns.conf) et je veux activer le profil par défaut.',
        'ssl.section_catalog': 'Nouveaux groupes de chiffrements (BSI / NIST / Compatible)',
        'ssl.catalog_intro': 'Schéma de nommage <source>_<année>. La création ne crée que le groupe de chiffrements (aucun profil, aucune liaison à un vServer). Glissez ensuite le groupe sur un profil personnalisé. Ce que le NetScaler ne propose pas est ignoré et signalé. Courbes/PQC (X25519_MLKEM768) font partie du profil et viennent de la palette.',
        'ssl.exists': 'existe',
        'ssl.suites_count': '{count} suites de chiffrement',
        'ssl.curves': 'Courbes',
        'ssl.checked': 'État du catalogue : {date}',
        'ssl.details': 'Détails',
        'ssl.create': 'Créer le groupe',
        'ssl.section_profiles': 'Profils SSL existants',
        'ssl.profiles_intro': 'Glissez un profil front-end sur un vServer pour le lier. Les profils back-end sont en lecture seule.',
        'ssl.type_frontend': 'Front end',
        'ssl.type_backend': 'Back end',
        'ssl.builtin': 'intégré',
        'ssl.catalog_tag': 'catalogue',
        'ssl.no_profiles': 'Aucun profil SSL trouvé (ou erreur API).',
        'ssl.section_vservers': 'vServers SSL',
        'ssl.profile_label': 'Profil',
        'ssl.no_profile': 'aucun profil',
        'ssl.no_vservers': 'Aucun vServer LB ou CS SSL trouvé, ou erreur API.',
        'ssl.cancel': 'Annuler',
        'ssl.close': 'Fermer',
        'ssl.loading': 'Chargement …',
        'ssl.none_bound': '(aucun)',
        'ssl.session_expired': 'Session expirée – veuillez vous reconnecter.',
        'ssl.network_error': 'Erreur réseau – veuillez réessayer.',
        'ssl.create_dialog_title': 'Créer le groupe de chiffrements',
        'ssl.create_dialog_text': 'Crée un groupe de chiffrements avec les suites suivantes (dans cet ordre). Aucun profil n\'est créé ni modifié. Les suites barrées ne sont pas proposées par le NetScaler.',
        'ssl.bind_dialog_title': 'Lier le profil au vServer',
        'ssl.bind_dialog_text': 'Définit le profil sur le vServer (set ssl vserver -sslProfile). Les nouvelles connexions utilisent immédiatement les chiffrements du profil ; les clients ne gérant que d\'anciennes méthodes ne pourront plus se connecter.',
        'ssl.bind_replace': 'Attention : le vServer utilise déjà le profil « {current} » ; il sera remplacé.',
        'ssl.bind_submit': 'Lier',
        'ssl.details_title': 'Détails',
        'ssl.verify_note': 'Les listes sont dérivées de résumés publics et n\'ont été vérifiées ni par rapport au document original BSI/NIST ni sur une appliance réelle – à vérifier avant tout usage en production.',
        'ssl.suite_unavailable': 'Non proposée par le NetScaler',
        'ssl.ciphers': 'Suites de chiffrement',
    },
}
for _locale, _texts in _SSL_TEXTS.items():
    TRANSLATIONS[_locale].update(_texts)

TRANSLATIONS['de'].update({'ssl.dash_title_tag': 'SSL-Dashboard – WAF Monitor', 'ssl.dash_title': 'SSL-Dashboard', 'ssl.dash_profiles': 'SSL-Profile', 'ssl.kpi_profiles': 'Profile', 'ssl.kpi_custom': 'Eigene Profile', 'ssl.kpi_vservers': 'SSL-vServer', 'ssl.kpi_noprofile': 'vServer ohne Profil', 'ssl.kpi_legacy': 'vServer mit TLS ≤ 1.1', 'ssl.kpi_pqc': 'vServer mit PQC', 'ssl.col_name': 'Name', 'ssl.col_type': 'Typ', 'ssl.col_protocols': 'Protokolle', 'ssl.col_used': 'Verwendet von', 'ssl.legacy_hint': 'Veraltete Protokolle sind aktiv', 'ssl.remove': 'Entfernen', 'ssl.remove_title': 'Profil von diesem vServer lösen', 'ssl.no_profile_bound': 'An diesen vServer ist kein SSL-Profil gebunden.', 'ssl.unbind_dialog_title': 'Profil entfernen?', 'ssl.unbind_dialog_text': 'Löst das Profil vom vServer. Ist das Default-Profil aktiv, nutzt der vServer danach wieder das Standardprofil ns_default_ssl_profile_frontend; die Cipher-Auswahl ändert sich sofort. Das Profil selbst bleibt erhalten.'})
TRANSLATIONS['en'].update({'ssl.dash_title_tag': 'SSL dashboard – WAF Monitor', 'ssl.dash_title': 'SSL dashboard', 'ssl.dash_profiles': 'SSL profiles', 'ssl.kpi_profiles': 'Profiles', 'ssl.kpi_custom': 'Custom profiles', 'ssl.kpi_vservers': 'SSL vServers', 'ssl.kpi_noprofile': 'vServers without profile', 'ssl.kpi_legacy': 'vServers with TLS ≤ 1.1', 'ssl.kpi_pqc': 'vServers with PQC', 'ssl.col_name': 'Name', 'ssl.col_type': 'Type', 'ssl.col_protocols': 'Protocols', 'ssl.col_used': 'Used by', 'ssl.legacy_hint': 'Legacy protocols are enabled', 'ssl.remove': 'Remove', 'ssl.remove_title': 'Unbind the profile from this vServer', 'ssl.no_profile_bound': 'No SSL profile is bound to this vServer.', 'ssl.unbind_dialog_title': 'Remove profile?', 'ssl.unbind_dialog_text': 'Unbinds the profile from the vServer. If the default profile is enabled, the vServer then uses the default profile ns_default_ssl_profile_frontend again; the cipher selection changes immediately. The profile itself is kept.'})
TRANSLATIONS['it'].update({'ssl.dash_title_tag': 'Dashboard SSL – WAF Monitor', 'ssl.dash_title': 'Dashboard SSL', 'ssl.dash_profiles': 'Profili SSL', 'ssl.kpi_profiles': 'Profili', 'ssl.kpi_custom': 'Profili personalizzati', 'ssl.kpi_vservers': 'vServer SSL', 'ssl.kpi_noprofile': 'vServer senza profilo', 'ssl.kpi_legacy': 'vServer con TLS ≤ 1.1', 'ssl.kpi_pqc': 'vServer con PQC', 'ssl.col_name': 'Nome', 'ssl.col_type': 'Tipo', 'ssl.col_protocols': 'Protocolli', 'ssl.col_used': 'Usato da', 'ssl.legacy_hint': 'Protocolli obsoleti attivi', 'ssl.remove': 'Rimuovi', 'ssl.remove_title': 'Scollega il profilo da questo vServer', 'ssl.no_profile_bound': 'Nessun profilo SSL associato a questo vServer.', 'ssl.unbind_dialog_title': 'Rimuovere il profilo?', 'ssl.unbind_dialog_text': 'Scollega il profilo dal vServer. Se il profilo predefinito è attivo, il vServer usa di nuovo ns_default_ssl_profile_frontend; la selezione dei cipher cambia subito. Il profilo stesso resta.'})
TRANSLATIONS['fr'].update({'ssl.dash_title_tag': 'Tableau de bord SSL – WAF Monitor', 'ssl.dash_title': 'Tableau de bord SSL', 'ssl.dash_profiles': 'Profils SSL', 'ssl.kpi_profiles': 'Profils', 'ssl.kpi_custom': 'Profils personnalisés', 'ssl.kpi_vservers': 'vServers SSL', 'ssl.kpi_noprofile': 'vServers sans profil', 'ssl.kpi_legacy': 'vServers avec TLS ≤ 1.1', 'ssl.kpi_pqc': 'vServers avec PQC', 'ssl.col_name': 'Nom', 'ssl.col_type': 'Type', 'ssl.col_protocols': 'Protocoles', 'ssl.col_used': 'Utilisé par', 'ssl.legacy_hint': 'Des protocoles obsolètes sont actifs', 'ssl.remove': 'Retirer', 'ssl.remove_title': 'Détacher le profil de ce vServer', 'ssl.no_profile_bound': "Aucun profil SSL n'est lié à ce vServer.", 'ssl.unbind_dialog_title': 'Retirer le profil ?', 'ssl.unbind_dialog_text': 'Détache le profil du vServer. Si le profil par défaut est activé, le vServer utilise de nouveau ns_default_ssl_profile_frontend ; la sélection des chiffrements change immédiatement. Le profil lui-même est conservé.'})
TRANSLATIONS['de'].update({'ssl.kpi_backend_profiles': 'Back-End-Profile', 'ssl.kpi_services': 'SSL-Services', 'ssl.kpi_svc_noprofile': 'Services ohne Profil', 'ssl.kpi_svc_legacy': 'Services mit TLS ≤ 1.1', 'ssl.filter_active': 'Filter', 'ssl.filter_clear': 'Filter löschen', 'ssl.filter_none': 'Keine Einträge für diesen Filter.', 'ssl.section_services': 'SSL-Services (Back End)', 'ssl.services_intro': 'Back-End-Profil auf einen Service oder eine ServiceGroup ziehen (Verbindung vom NetScaler zum Server). Front-End-Profile lassen sich hier nicht binden.', 'ssl.no_services': 'Keine SSL-Services oder -ServiceGroups gefunden oder API-Fehler.', 'ssl.kind_service': 'Service', 'ssl.kind_servicegroup': 'ServiceGroup', 'ssl.kind_service_label': 'Service', 'ssl.remove_title_service': 'Profil von diesem Service lösen', 'ssl.no_profile_bound_service': 'An diesen Service ist kein SSL-Profil gebunden.', 'ssl.bind_backend_text': 'Setzt das Profil am Service (set ssl service/servicegroup -sslProfile). Neue Verbindungen zum Server nutzen sofort die Cipher des Profils; unterstützt der Server sie nicht, schlägt der Handshake fehl.', 'ssl.unbind_backend_text': 'Löst das Profil vom Service. Ist das Default-Profil aktiv, nutzt der Service danach wieder ns_default_ssl_profile_backend. Das Profil selbst bleibt erhalten.', 'ssl.wrong_target_fe': 'Front-End-Profile können nur an vServer gebunden werden.', 'ssl.wrong_target_be': 'Back-End-Profile können nur an Services oder ServiceGroups gebunden werden.'})
TRANSLATIONS['en'].update({'ssl.kpi_backend_profiles': 'Back-end profiles', 'ssl.kpi_services': 'SSL services', 'ssl.kpi_svc_noprofile': 'Services without profile', 'ssl.kpi_svc_legacy': 'Services with TLS ≤ 1.1', 'ssl.filter_active': 'Filter', 'ssl.filter_clear': 'Clear filter', 'ssl.filter_none': 'No entries for this filter.', 'ssl.section_services': 'SSL services (back end)', 'ssl.services_intro': 'Drag a back-end profile onto a service or service group (connection from the NetScaler to the server). Front-end profiles cannot be bound here.', 'ssl.no_services': 'No SSL services or service groups found, or API error.', 'ssl.kind_service': 'Service', 'ssl.kind_servicegroup': 'Service group', 'ssl.kind_service_label': 'Service', 'ssl.remove_title_service': 'Unbind the profile from this service', 'ssl.no_profile_bound_service': 'No SSL profile is bound to this service.', 'ssl.bind_backend_text': "Sets the profile on the service (set ssl service/servicegroup -sslProfile). New connections to the server use the profile's ciphers immediately; if the server does not support them, the handshake fails.", 'ssl.unbind_backend_text': 'Unbinds the profile from the service. If the default profile is enabled, the service then uses ns_default_ssl_profile_backend again. The profile itself is kept.', 'ssl.wrong_target_fe': 'Front-end profiles can only be bound to vServers.', 'ssl.wrong_target_be': 'Back-end profiles can only be bound to services or service groups.'})
TRANSLATIONS['it'].update({'ssl.kpi_backend_profiles': 'Profili back-end', 'ssl.kpi_services': 'Servizi SSL', 'ssl.kpi_svc_noprofile': 'Servizi senza profilo', 'ssl.kpi_svc_legacy': 'Servizi con TLS ≤ 1.1', 'ssl.filter_active': 'Filtro', 'ssl.filter_clear': 'Rimuovi filtro', 'ssl.filter_none': 'Nessuna voce per questo filtro.', 'ssl.section_services': 'Servizi SSL (back end)', 'ssl.services_intro': 'Trascinare un profilo back-end su un servizio o service group (connessione dal NetScaler al server). I profili front-end non possono essere associati qui.', 'ssl.no_services': 'Nessun servizio o service group SSL trovato o errore API.', 'ssl.kind_service': 'Servizio', 'ssl.kind_servicegroup': 'Service group', 'ssl.kind_service_label': 'Servizio', 'ssl.remove_title_service': 'Scollega il profilo da questo servizio', 'ssl.no_profile_bound_service': 'Nessun profilo SSL associato a questo servizio.', 'ssl.bind_backend_text': "Imposta il profilo sul servizio (set ssl service/servicegroup -sslProfile). Le nuove connessioni verso il server usano subito i cipher del profilo; se il server non li supporta, l'handshake fallisce.", 'ssl.unbind_backend_text': 'Scollega il profilo dal servizio. Se il profilo predefinito è attivo, il servizio usa di nuovo ns_default_ssl_profile_backend. Il profilo stesso resta.', 'ssl.wrong_target_fe': 'I profili front-end possono essere associati solo ai vServer.', 'ssl.wrong_target_be': 'I profili back-end possono essere associati solo a servizi o service group.'})
TRANSLATIONS['fr'].update({'ssl.kpi_backend_profiles': 'Profils back-end', 'ssl.kpi_services': 'Services SSL', 'ssl.kpi_svc_noprofile': 'Services sans profil', 'ssl.kpi_svc_legacy': 'Services avec TLS ≤ 1.1', 'ssl.filter_active': 'Filtre', 'ssl.filter_clear': 'Effacer le filtre', 'ssl.filter_none': 'Aucune entrée pour ce filtre.', 'ssl.section_services': 'Services SSL (back end)', 'ssl.services_intro': 'Glissez un profil back-end sur un service ou un groupe de services (connexion du NetScaler vers le serveur). Les profils front-end ne peuvent pas être liés ici.', 'ssl.no_services': 'Aucun service ou groupe de services SSL trouvé, ou erreur API.', 'ssl.kind_service': 'Service', 'ssl.kind_servicegroup': 'Groupe de services', 'ssl.kind_service_label': 'Service', 'ssl.remove_title_service': 'Détacher le profil de ce service', 'ssl.no_profile_bound_service': "Aucun profil SSL n'est lié à ce service.", 'ssl.bind_backend_text': 'Définit le profil sur le service (set ssl service/servicegroup -sslProfile). Les nouvelles connexions vers le serveur utilisent immédiatement les chiffrements du profil ; si le serveur ne les gère pas, le handshake échoue.', 'ssl.unbind_backend_text': 'Détache le profil du service. Si le profil par défaut est activé, le service utilise de nouveau ns_default_ssl_profile_backend. Le profil lui-même est conservé.', 'ssl.wrong_target_fe': "Les profils front-end ne peuvent être liés qu'aux vServers.", 'ssl.wrong_target_be': "Les profils back-end ne peuvent être liés qu'aux services ou groupes de services."})
TRANSLATIONS['de']['ssl.profiles_intro'] = 'Front-End-Profil auf einen vServer, Back-End-Profil auf einen Service oder eine ServiceGroup ziehen, um es zu binden.'
TRANSLATIONS['en']['ssl.profiles_intro'] = 'Drag a front-end profile onto a vServer, or a back-end profile onto a service or service group, to bind it.'
TRANSLATIONS['it']['ssl.profiles_intro'] = 'Trascinare un profilo front-end su un vServer, o un profilo back-end su un servizio o service group, per associarlo.'
TRANSLATIONS['fr']['ssl.profiles_intro'] = 'Glissez un profil front-end sur un vServer, ou un profil back-end sur un service ou groupe de services, pour le lier.'
TRANSLATIONS['de'].update({'ssl.palette_title': 'Cipher, Gruppen und Kurven', 'ssl.palette_intro': 'Ziehen Sie Einträge auf ein eigenes Profil (Karte unten), um sie zu binden. Neue Einträge werden am Ende der Prioritätenliste angehängt; die Reihenfolge entspricht der Reihenfolge des Bindens. Gelb markiert sind veraltete Verfahren.', 'ssl.palette_search': 'Suchen …', 'ssl.palette_ciphers': 'Einzel-Cipher', 'ssl.palette_groups': 'Cipher-Gruppen', 'ssl.palette_curves': 'Kurven (nur Front End)', 'ssl.palette_catalog_source': 'Die Cipher-Liste konnte nicht von der Appliance gelesen werden; angezeigt werden die Cipher des Katalogs.', 'ssl.palette_weak': 'Veraltet/schwach:', 'ssl.custom_btn': 'Eigenes Profil erstellen', 'ssl.custom_title': 'Eigenes SSL-Profil erstellen', 'ssl.f_name': 'Name', 'ssl.f_name_hint': 'Erlaubt: Buchstaben, Ziffern und _ . : @ = # - (max. 127). Namen von Default-Profilen sind reserviert.', 'ssl.f_kind': 'Typ', 'ssl.f_protocols': 'Protokolle', 'ssl.f_denyreneg': 'Renegotiation verweigern', 'ssl.f_sessreuse': 'Session-Wiederverwendung', 'ssl.f_sesstimeout': 'Session-Timeout (s)', 'ssl.f_sni': 'SNI aktivieren', 'ssl.f_hsts': 'HSTS aktivieren', 'ssl.f_hsts_maxage': 'HSTS max-age (s)', 'ssl.f_clear_defaults': 'Vorbelegung (Standard-Cipher/Kurven) entfernen – das Profil startet leer', 'ssl.f_legacy_warn': 'Achtung: SSL 3.0, TLS 1.0 und TLS 1.1 gelten als unsicher.', 'ssl.custom_submit': 'Profil anlegen', 'ssl.item_bind_title': 'Cipher binden', 'ssl.item_bind_text': 'Das Element wird am Ende der Prioritätenliste an das Profil gebunden. Neue Verbindungen nutzen es, sobald das Profil an einem vServer/Service hängt.', 'ssl.item_unbind_title': 'Element lösen', 'ssl.item_unbind_text': 'Das Element wird vom Profil gelöst. Hat das Profil danach keine Cipher mehr, ist kein Handshake möglich.', 'ssl.item_remove': 'Entfernen', 'ssl.delete_profile': 'Profil löschen', 'ssl.delete_title': 'Profil löschen?', 'ssl.delete_text': 'Löscht das Profil vom NetScaler. Das geht nur, solange es an keinen vServer/Service gebunden ist.', 'ssl.delete_submit': 'Löschen', 'ssl.item_cipher': 'Cipher', 'ssl.item_group': 'Gruppe', 'ssl.item_curve': 'Kurve', 'ssl.builtin_readonly': 'Eingebaute Profile sind nur lesbar.', 'ssl.name_required': 'Bitte einen Namen eingeben.'})
TRANSLATIONS['en'].update({'ssl.palette_title': 'Ciphers, groups and curves', 'ssl.palette_intro': 'Drag entries onto a custom profile (card below) to bind them. New entries are appended to the end of the priority list; the order follows the order of binding. Outdated methods are marked yellow.', 'ssl.palette_search': 'Search …', 'ssl.palette_ciphers': 'Individual ciphers', 'ssl.palette_groups': 'Cipher groups', 'ssl.palette_curves': 'Curves (front end only)', 'ssl.palette_catalog_source': 'The cipher list could not be read from the appliance; the catalog ciphers are shown instead.', 'ssl.palette_weak': 'Outdated/weak:', 'ssl.custom_btn': 'Create custom profile', 'ssl.custom_title': 'Create custom SSL profile', 'ssl.f_name': 'Name', 'ssl.f_name_hint': 'Allowed: letters, digits and _ . : @ = # - (max. 127). Names of default profiles are reserved.', 'ssl.f_kind': 'Type', 'ssl.f_protocols': 'Protocols', 'ssl.f_denyreneg': 'Deny SSL renegotiation', 'ssl.f_sessreuse': 'Session reuse', 'ssl.f_sesstimeout': 'Session timeout (s)', 'ssl.f_sni': 'Enable SNI', 'ssl.f_hsts': 'Enable HSTS', 'ssl.f_hsts_maxage': 'HSTS max-age (s)', 'ssl.f_clear_defaults': 'Remove the default assignment (default ciphers/curves) – the profile starts empty', 'ssl.f_legacy_warn': 'Warning: SSL 3.0, TLS 1.0 and TLS 1.1 are considered insecure.', 'ssl.custom_submit': 'Create profile', 'ssl.item_bind_title': 'Bind cipher', 'ssl.item_bind_text': 'The item is bound to the profile at the end of the priority list. New connections use it once the profile is bound to a vServer/service.', 'ssl.item_unbind_title': 'Unbind item', 'ssl.item_unbind_text': 'The item is removed from the profile. If the profile has no ciphers left, no handshake is possible.', 'ssl.item_remove': 'Remove', 'ssl.delete_profile': 'Delete profile', 'ssl.delete_title': 'Delete profile?', 'ssl.delete_text': 'Deletes the profile from the NetScaler. This only works while it is not bound to any vServer/service.', 'ssl.delete_submit': 'Delete', 'ssl.item_cipher': 'Cipher', 'ssl.item_group': 'Group', 'ssl.item_curve': 'Curve', 'ssl.builtin_readonly': 'Built-in profiles are read-only.', 'ssl.name_required': 'Please enter a name.'})
TRANSLATIONS['it'].update({'ssl.palette_title': 'Cipher, gruppi e curve', 'ssl.palette_intro': "Trascinare le voci su un profilo personalizzato (scheda sotto) per associarle. Le nuove voci vengono aggiunte in fondo alla lista di priorità; l'ordine segue quello di associazione. I metodi obsoleti sono in giallo.", 'ssl.palette_search': 'Cerca …', 'ssl.palette_ciphers': 'Cipher singoli', 'ssl.palette_groups': 'Gruppi di cipher', 'ssl.palette_curves': 'Curve (solo front end)', 'ssl.palette_catalog_source': "Impossibile leggere l'elenco dei cipher dall'appliance; vengono mostrati i cipher del catalogo.", 'ssl.palette_weak': 'Obsoleto/debole:', 'ssl.custom_btn': 'Crea profilo personalizzato', 'ssl.custom_title': 'Crea profilo SSL personalizzato', 'ssl.f_name': 'Nome', 'ssl.f_name_hint': 'Consentiti: lettere, cifre e _ . : @ = # - (max. 127). I nomi dei profili predefiniti sono riservati.', 'ssl.f_kind': 'Tipo', 'ssl.f_protocols': 'Protocolli', 'ssl.f_denyreneg': 'Nega rinegoziazione SSL', 'ssl.f_sessreuse': 'Riutilizzo sessione', 'ssl.f_sesstimeout': 'Timeout sessione (s)', 'ssl.f_sni': 'Attiva SNI', 'ssl.f_hsts': 'Attiva HSTS', 'ssl.f_hsts_maxage': 'HSTS max-age (s)', 'ssl.f_clear_defaults': "Rimuovi l'assegnazione predefinita (cipher/curve) – il profilo parte vuoto", 'ssl.f_legacy_warn': 'Attenzione: SSL 3.0, TLS 1.0 e TLS 1.1 sono considerati non sicuri.', 'ssl.custom_submit': 'Crea profilo', 'ssl.item_bind_title': 'Associa cipher', 'ssl.item_bind_text': 'La voce viene associata al profilo in fondo alla lista di priorità. Le nuove connessioni la usano appena il profilo è associato a un vServer/servizio.', 'ssl.item_unbind_title': 'Rimuovi voce', 'ssl.item_unbind_text': 'La voce viene rimossa dal profilo. Se non restano cipher, nessun handshake è possibile.', 'ssl.item_remove': 'Rimuovi', 'ssl.delete_profile': 'Elimina profilo', 'ssl.delete_title': 'Eliminare il profilo?', 'ssl.delete_text': 'Elimina il profilo dal NetScaler. Possibile solo se non è associato ad alcun vServer/servizio.', 'ssl.delete_submit': 'Elimina', 'ssl.item_cipher': 'Cipher', 'ssl.item_group': 'Gruppo', 'ssl.item_curve': 'Curva', 'ssl.builtin_readonly': 'I profili integrati sono di sola lettura.', 'ssl.name_required': 'Inserire un nome.'})
TRANSLATIONS['fr'].update({'ssl.palette_title': 'Chiffrements, groupes et courbes', 'ssl.palette_intro': "Glissez des entrées sur un profil personnalisé (carte ci-dessous) pour les lier. Les nouvelles entrées sont ajoutées en fin de liste de priorité ; l'ordre suit celui de la liaison. Les méthodes obsolètes sont en jaune.", 'ssl.palette_search': 'Rechercher …', 'ssl.palette_ciphers': 'Chiffrements individuels', 'ssl.palette_groups': 'Groupes de chiffrements', 'ssl.palette_curves': 'Courbes (front end uniquement)', 'ssl.palette_catalog_source': "La liste des chiffrements n'a pas pu être lue depuis l'appliance ; les chiffrements du catalogue sont affichés.", 'ssl.palette_weak': 'Obsolète/faible :', 'ssl.custom_btn': 'Créer un profil personnalisé', 'ssl.custom_title': 'Créer un profil SSL personnalisé', 'ssl.f_name': 'Nom', 'ssl.f_name_hint': 'Autorisés : lettres, chiffres et _ . : @ = # - (max. 127). Les noms des profils par défaut sont réservés.', 'ssl.f_kind': 'Type', 'ssl.f_protocols': 'Protocoles', 'ssl.f_denyreneg': 'Refuser la renégociation SSL', 'ssl.f_sessreuse': 'Réutilisation de session', 'ssl.f_sesstimeout': 'Timeout de session (s)', 'ssl.f_sni': 'Activer SNI', 'ssl.f_hsts': 'Activer HSTS', 'ssl.f_hsts_maxage': 'HSTS max-age (s)', 'ssl.f_clear_defaults': "Supprimer l'affectation par défaut (chiffrements/courbes) – le profil démarre vide", 'ssl.f_legacy_warn': 'Attention : SSL 3.0, TLS 1.0 et TLS 1.1 sont considérés comme non sûrs.', 'ssl.custom_submit': 'Créer le profil', 'ssl.item_bind_title': 'Lier le chiffrement', 'ssl.item_bind_text': "L'élément est lié au profil en fin de liste de priorité. Les nouvelles connexions l'utilisent dès que le profil est lié à un vServer/service.", 'ssl.item_unbind_title': "Détacher l'élément", 'ssl.item_unbind_text': "L'élément est retiré du profil. S'il ne reste aucun chiffrement, aucun handshake n'est possible.", 'ssl.item_remove': 'Retirer', 'ssl.delete_profile': 'Supprimer le profil', 'ssl.delete_title': 'Supprimer le profil ?', 'ssl.delete_text': "Supprime le profil du NetScaler. Possible seulement s'il n'est lié à aucun vServer/service.", 'ssl.delete_submit': 'Supprimer', 'ssl.item_cipher': 'Chiffrement', 'ssl.item_group': 'Groupe', 'ssl.item_curve': 'Courbe', 'ssl.builtin_readonly': 'Les profils intégrés sont en lecture seule.', 'ssl.name_required': 'Veuillez saisir un nom.'})


# CipherGroup-Katalog, Loeschen-Link, Update-Pruefung
TRANSLATIONS['de'].update({'ssl.create_group': 'Anlegen', 'ssl.delete_link': 'Löschen', 'ssl.group_delete_title': 'CipherGroup löschen?', 'ssl.group_delete_text': 'Löscht die CipherGroup vom NetScaler. Das geht nur, solange sie an keinem Profil hängt. Danach kann sie neu angelegt werden (z. B. nach einem Katalog-Update).', 'ssl.update_btn': 'Update – nach neuen BSI/NIST-Empfehlungen suchen', 'ssl.upd_title': 'Update-Prüfung', 'ssl.upd_hint': 'Die Prüfung ändert den Katalog nicht und liest keine Cipher-Listen aus den PDFs. Bei „neue Ausgabe“ die Quelle prüfen und den Katalog (ssl_policies.py) um einen neuen Eintrag ergänzen.', 'ssl.upd_catalog': 'Stand im Katalog', 'ssl.upd_found': 'Gefunden', 'ssl.upd_open': 'Quelle öffnen', 'ssl.upd_current': 'Keine neuere Ausgabe gefunden.', 'ssl.upd_new': 'Neue Ausgabe gefunden – bitte prüfen und den Katalog ergänzen.', 'ssl.upd_review': 'Aktuelle Ausgabe wird derzeit überarbeitet – Entwurf/Revision beobachten.', 'ssl.upd_unknown': 'Seite erreicht, Version aber nicht erkennbar – bitte manuell prüfen.', 'ssl.upd_unreachable': 'Quelle nicht erreichbar (Netzwerk/Proxy).', 'ssl.upd_checking': 'Prüfe Quellen …'})
TRANSLATIONS['en'].update({'ssl.create_group': 'Create', 'ssl.delete_link': 'Delete', 'ssl.group_delete_title': 'Delete cipher group?', 'ssl.group_delete_text': 'Deletes the cipher group from the NetScaler. Only possible while it is not bound to any profile. It can be created again afterwards (e.g. after a catalog update).', 'ssl.update_btn': 'Update – check for new BSI/NIST recommendations', 'ssl.upd_title': 'Update check', 'ssl.upd_hint': 'The check does not change the catalog and does not read cipher lists from the PDFs. If a new edition is reported, review the source and add a new entry to the catalog (ssl_policies.py).', 'ssl.upd_catalog': 'Catalog version', 'ssl.upd_found': 'Found', 'ssl.upd_open': 'Open source', 'ssl.upd_current': 'No newer edition found.', 'ssl.upd_new': 'New edition found – please review and extend the catalog.', 'ssl.upd_review': 'The current edition is under revision – watch for a draft/revision.', 'ssl.upd_unknown': 'Page reached, but the version could not be determined – please check manually.', 'ssl.upd_unreachable': 'Source not reachable (network/proxy).', 'ssl.upd_checking': 'Checking sources …'})
TRANSLATIONS['it'].update({'ssl.create_group': 'Crea', 'ssl.delete_link': 'Elimina', 'ssl.group_delete_title': 'Eliminare il gruppo di cipher?', 'ssl.group_delete_text': 'Elimina il gruppo di cipher dal NetScaler. Possibile solo se non è associato ad alcun profilo. Può essere ricreato (ad es. dopo un aggiornamento del catalogo).', 'ssl.update_btn': 'Aggiorna – cerca nuove raccomandazioni BSI/NIST', 'ssl.upd_title': 'Verifica aggiornamenti', 'ssl.upd_hint': 'La verifica non modifica il catalogo e non legge elenchi di cipher dai PDF. Se viene segnalata una nuova edizione, controllare la fonte e aggiungere una nuova voce al catalogo (ssl_policies.py).', 'ssl.upd_catalog': 'Versione nel catalogo', 'ssl.upd_found': 'Trovata', 'ssl.upd_open': 'Apri fonte', 'ssl.upd_current': 'Nessuna edizione più recente trovata.', 'ssl.upd_new': 'Nuova edizione trovata – verificare e ampliare il catalogo.', 'ssl.upd_review': "L'edizione attuale è in revisione – osservare bozza/revisione.", 'ssl.upd_unknown': 'Pagina raggiunta, versione non riconoscibile – verificare manualmente.', 'ssl.upd_unreachable': 'Fonte non raggiungibile (rete/proxy).', 'ssl.upd_checking': 'Controllo delle fonti …'})
TRANSLATIONS['fr'].update({'ssl.create_group': 'Créer', 'ssl.delete_link': 'Supprimer', 'ssl.group_delete_title': 'Supprimer le groupe de chiffrements ?', 'ssl.group_delete_text': "Supprime le groupe de chiffrements du NetScaler. Possible seulement s'il n'est lié à aucun profil. Il peut être recréé ensuite (p. ex. après une mise à jour du catalogue).", 'ssl.update_btn': 'Mise à jour – rechercher de nouvelles recommandations BSI/NIST', 'ssl.upd_title': 'Vérification des mises à jour', 'ssl.upd_hint': 'La vérification ne modifie pas le catalogue et ne lit pas les listes de chiffrements des PDF. Si une nouvelle édition est signalée, contrôlez la source et ajoutez une entrée au catalogue (ssl_policies.py).', 'ssl.upd_catalog': 'Version du catalogue', 'ssl.upd_found': 'Trouvée', 'ssl.upd_open': 'Ouvrir la source', 'ssl.upd_current': 'Aucune édition plus récente trouvée.', 'ssl.upd_new': 'Nouvelle édition trouvée – à vérifier et à ajouter au catalogue.', 'ssl.upd_review': "L'édition actuelle est en cours de révision – surveiller un projet/une révision.", 'ssl.upd_unknown': 'Page atteinte, version non identifiable – vérifier manuellement.', 'ssl.upd_unreachable': 'Source inaccessible (réseau/proxy).', 'ssl.upd_checking': 'Vérification des sources …'})


# Cipher-Gruppen-Bereich, Profil-Einstellungen
TRANSLATIONS['de'].update({'ssl.groups_title': 'Cipher-Gruppen', 'ssl.groups_intro': 'Alle Cipher-Gruppen der Appliance (auch die angelegten BSI-/NIST-/Kompatibel-Gruppen). Ziehen Sie eine Gruppe auf ein eigenes Profil, um sie zu binden. „Hinzufügen“ definiert eine eigene Gruppe aus Einzel-Ciphern.', 'ssl.group_add': 'Gruppe hinzufügen', 'ssl.group_name': 'Name der Gruppe', 'ssl.group_pick': 'Cipher auswählen – die Reihenfolge der Auswahl ist die Priorität:', 'ssl.group_selected': 'Ausgewählt', 'ssl.group_submit': 'Gruppe anlegen', 'ssl.group_catalog': 'Katalog', 'ssl.group_builtin': 'vordefiniert', 'ssl.group_custom': 'benutzerdefiniert', 'ssl.group_members': 'Cipher der Gruppe', 'ssl.settings': 'Einstellungen'})
TRANSLATIONS['en'].update({'ssl.groups_title': 'Cipher groups', 'ssl.groups_intro': 'All cipher groups on the appliance (including the created BSI/NIST/Compatible groups). Drag a group onto a custom profile to bind it. "Add" defines your own group from individual ciphers.', 'ssl.group_add': 'Add group', 'ssl.group_name': 'Group name', 'ssl.group_pick': 'Select ciphers – the order of selection is the priority:', 'ssl.group_selected': 'Selected', 'ssl.group_submit': 'Create group', 'ssl.group_catalog': 'catalog', 'ssl.group_builtin': 'predefined', 'ssl.group_custom': 'user-defined', 'ssl.group_members': 'Ciphers of the group', 'ssl.settings': 'Settings'})
TRANSLATIONS['it'].update({'ssl.groups_title': 'Gruppi di cipher', 'ssl.groups_intro': 'Tutti i gruppi di cipher dell\'appliance (inclusi i gruppi BSI/NIST/Compatibile creati). Trascinare un gruppo su un profilo personalizzato per associarlo. "Aggiungi" definisce un gruppo proprio da cipher singoli.', 'ssl.group_add': 'Aggiungi gruppo', 'ssl.group_name': 'Nome del gruppo', 'ssl.group_pick': "Selezionare i cipher – l'ordine di selezione è la priorità:", 'ssl.group_selected': 'Selezionati', 'ssl.group_submit': 'Crea gruppo', 'ssl.group_catalog': 'catalogo', 'ssl.group_builtin': 'predefinito', 'ssl.group_custom': "definito dall'utente", 'ssl.group_members': 'Cipher del gruppo', 'ssl.settings': 'Impostazioni'})
TRANSLATIONS['fr'].update({'ssl.groups_title': 'Groupes de chiffrements', 'ssl.groups_intro': "Tous les groupes de chiffrements de l'appliance (y compris les groupes BSI/NIST/Compatible créés). Glissez un groupe sur un profil personnalisé pour le lier. « Ajouter » définit votre propre groupe à partir de chiffrements individuels.", 'ssl.group_add': 'Ajouter un groupe', 'ssl.group_name': 'Nom du groupe', 'ssl.group_pick': "Sélectionnez les chiffrements – l'ordre de sélection est la priorité :", 'ssl.group_selected': 'Sélectionnés', 'ssl.group_submit': 'Créer le groupe', 'ssl.group_catalog': 'catalogue', 'ssl.group_builtin': 'prédéfini', 'ssl.group_custom': "défini par l'utilisateur", 'ssl.group_members': 'Chiffrements du groupe', 'ssl.settings': 'Paramètres'})


# Front-/Back-End-Sektionen, Modus beim Binden einer Gruppe
TRANSLATIONS['de'].update({'ssl.section_profiles_fe': 'SSL-Profile – Front End', 'ssl.section_profiles_be': 'SSL-Profile – Back End', 'ssl.profiles_intro_fe': 'Front-End-Profile (Client zum NetScaler): auf einen vServer ziehen, um sie zu binden.', 'ssl.profiles_intro_be': 'Back-End-Profile (NetScaler zum Server): auf einen Service oder eine ServiceGroup ziehen, um sie zu binden.', 'ssl.mode_title': 'Vorhandene Einträge im Profil', 'ssl.mode_append': 'Unten anhängen (nach den {count} vorhandenen Einträgen)', 'ssl.mode_replace': 'Ersetzen (die {count} vorhandenen Einträge werden gelöst)', 'ssl.mode_replace_warn': 'Die neue Gruppe wird zuerst gebunden, danach werden die alten Einträge gelöst. Hängt das Profil schon an vServern/Services, gilt die neue Auswahl sofort.'})
TRANSLATIONS['en'].update({'ssl.section_profiles_fe': 'SSL profiles – front end', 'ssl.section_profiles_be': 'SSL profiles – back end', 'ssl.profiles_intro_fe': 'Front-end profiles (client to NetScaler): drag onto a vServer to bind.', 'ssl.profiles_intro_be': 'Back-end profiles (NetScaler to server): drag onto a service or service group to bind.', 'ssl.mode_title': 'Existing entries in the profile', 'ssl.mode_append': 'Append at the end (after the {count} existing entries)', 'ssl.mode_replace': 'Replace (the {count} existing entries are unbound)', 'ssl.mode_replace_warn': 'The new group is bound first, then the old entries are unbound. If the profile is already bound to vServers/services, the new selection applies immediately.'})
TRANSLATIONS['it'].update({'ssl.section_profiles_fe': 'Profili SSL – front end', 'ssl.section_profiles_be': 'Profili SSL – back end', 'ssl.profiles_intro_fe': 'Profili front-end (client verso NetScaler): trascinare su un vServer per associarli.', 'ssl.profiles_intro_be': 'Profili back-end (NetScaler verso server): trascinare su un servizio o service group per associarli.', 'ssl.mode_title': 'Voci esistenti nel profilo', 'ssl.mode_append': 'Aggiungi in fondo (dopo le {count} voci esistenti)', 'ssl.mode_replace': 'Sostituisci (le {count} voci esistenti vengono rimosse)', 'ssl.mode_replace_warn': 'Il nuovo gruppo viene associato per primo, poi le voci vecchie vengono rimosse. Se il profilo è già associato a vServer/servizi, la nuova selezione vale subito.'})
TRANSLATIONS['fr'].update({'ssl.section_profiles_fe': 'Profils SSL – front end', 'ssl.section_profiles_be': 'Profils SSL – back end', 'ssl.profiles_intro_fe': 'Profils front-end (client vers NetScaler) : glissez sur un vServer pour les lier.', 'ssl.profiles_intro_be': 'Profils back-end (NetScaler vers serveur) : glissez sur un service ou groupe de services pour les lier.', 'ssl.mode_title': 'Entrées existantes du profil', 'ssl.mode_append': 'Ajouter à la fin (après les {count} entrées existantes)', 'ssl.mode_replace': 'Remplacer (les {count} entrées existantes sont détachées)', 'ssl.mode_replace_warn': "Le nouveau groupe est lié d'abord, puis les anciennes entrées sont détachées. Si le profil est déjà lié à des vServers/services, la nouvelle sélection s'applique immédiatement."})


# Katalog-Revision, Namensvorschlag im Update-Dialog
TRANSLATIONS['de'].update({'ssl.revision': 'Katalog-Revision {n}', 'ssl.upd_suggest': 'Vorschlag für den neuen Katalogeintrag: {name} (in ssl_policies.py ergänzen, danach hier anlegen).', 'ssl.upd_suggest_exists': '{name} ist bereits im Katalog – oben anlegen, falls noch nicht geschehen.'})
TRANSLATIONS['en'].update({'ssl.revision': 'Catalog revision {n}', 'ssl.upd_suggest': 'Suggested name for the new catalog entry: {name} (add it in ssl_policies.py, then create it here).', 'ssl.upd_suggest_exists': '{name} is already in the catalog – create it above if not done yet.'})
TRANSLATIONS['it'].update({'ssl.revision': 'Revisione del catalogo {n}', 'ssl.upd_suggest': 'Nome suggerito per la nuova voce di catalogo: {name} (aggiungerla in ssl_policies.py, poi crearla qui).', 'ssl.upd_suggest_exists': '{name} è già nel catalogo – crearlo sopra se non ancora fatto.'})
TRANSLATIONS['fr'].update({'ssl.revision': 'Révision du catalogue {n}', 'ssl.upd_suggest': "Nom suggéré pour la nouvelle entrée du catalogue : {name} (l'ajouter dans ssl_policies.py, puis la créer ici).", 'ssl.upd_suggest_exists': "{name} figure déjà dans le catalogue – le créer ci-dessus si ce n'est pas fait."})


# Gruppen-Details: Hinweis bei leerer Antwort
TRANSLATIONS['de']['ssl.group_members_empty'] = 'Die Appliance hat keine Cipher für diese Gruppe geliefert. Bitte auf dem NetScaler mit „show ssl cipher <Gruppenname>“ prüfen. Abgefragte Objekte:'
TRANSLATIONS['en']['ssl.group_members_empty'] = 'The appliance returned no ciphers for this group. Please check on the NetScaler with "show ssl cipher <group name>". Objects queried:'
TRANSLATIONS['it']['ssl.group_members_empty'] = 'L\'appliance non ha restituito cipher per questo gruppo. Verificare sul NetScaler con "show ssl cipher <nome gruppo>". Oggetti interrogati:'
TRANSLATIONS['fr']['ssl.group_members_empty'] = "L'appliance n'a renvoyé aucun chiffrement pour ce groupe. Vérifiez sur le NetScaler avec « show ssl cipher <nom du groupe> ». Objets interrogés :"


# Katalog-Bundle: Gruppe + Front-/Back-End-Profil
TRANSLATIONS['de'].update({'ssl.create': 'CipherGroup + Profile anlegen', 'ssl.create_dialog_title': 'CipherGroup und Profile anlegen', 'ssl.catalog_intro': 'Namensschema <Quelle>_<Jahr>. Das Anlegen erzeugt die CipherGroup und je ein Front-End- und Back-End-Profil (<Name>_FRONTEND / _BACKEND) mit empfohlenen Einstellungen; die Gruppe wird an beide Profile gebunden, das Front-End-Profil bekommt zusätzlich die empfohlenen Kurven (inkl. PQC X25519_MLKEM768, nur TLS 1.3). Es wird nichts an vServer oder Services gebunden. Vorhandene Profile werden nie verändert. Was der NetScaler nicht anbietet, wird übersprungen und gemeldet.', 'ssl.create_dialog_text': 'Legt die CipherGroup mit den folgenden Cipher-Suiten (in dieser Reihenfolge) an, dazu ein Front-End- und ein Back-End-Profil mit den unten gezeigten Einstellungen. Durchgestrichene Suiten bietet der NetScaler nicht an. Es wird nichts an vServer/Services gebunden.', 'ssl.bundle_profile': 'Profil'})
TRANSLATIONS['en'].update({'ssl.create': 'Create cipher group + profiles', 'ssl.create_dialog_title': 'Create cipher group and profiles', 'ssl.catalog_intro': 'Naming scheme <source>_<year>. Creating makes the cipher group plus a front-end and a back-end profile (<name>_FRONTEND / _BACKEND) with recommended settings; the group is bound to both profiles, and the front-end profile also gets the recommended curves (incl. PQC X25519_MLKEM768, TLS 1.3 only). Nothing is bound to vServers or services. Existing profiles are never changed. Anything the NetScaler does not offer is skipped and reported.', 'ssl.create_dialog_text': 'Creates the cipher group with the following cipher suites (in this order), plus a front-end and a back-end profile with the settings shown below. Struck-through suites are not offered by the NetScaler. Nothing is bound to vServers/services.', 'ssl.bundle_profile': 'Profile'})
TRANSLATIONS['it'].update({'ssl.create': 'Crea gruppo di cipher + profili', 'ssl.create_dialog_title': 'Crea gruppo di cipher e profili', 'ssl.catalog_intro': 'Schema dei nomi <fonte>_<anno>. La creazione genera il gruppo di cipher più un profilo front-end e uno back-end (<nome>_FRONTEND / _BACKEND) con impostazioni consigliate; il gruppo viene associato a entrambi i profili e il profilo front-end riceve anche le curve consigliate (incl. PQC X25519_MLKEM768, solo TLS 1.3). Nulla viene associato a vServer o servizi. I profili esistenti non vengono mai modificati. Ciò che il NetScaler non offre viene saltato e segnalato.', 'ssl.create_dialog_text': 'Crea il gruppo di cipher con le seguenti cipher suite (in questo ordine), più un profilo front-end e uno back-end con le impostazioni mostrate sotto. Le suite barrate non sono offerte dal NetScaler. Nulla viene associato a vServer/servizi.', 'ssl.bundle_profile': 'Profilo'})
TRANSLATIONS['fr'].update({'ssl.create': 'Créer groupe + profils', 'ssl.create_dialog_title': 'Créer le groupe de chiffrements et les profils', 'ssl.catalog_intro': "Schéma de nommage <source>_<année>. La création génère le groupe de chiffrements ainsi qu'un profil front-end et un profil back-end (<nom>_FRONTEND / _BACKEND) avec les paramètres recommandés ; le groupe est lié aux deux profils et le profil front-end reçoit aussi les courbes recommandées (dont PQC X25519_MLKEM768, TLS 1.3 uniquement). Rien n'est lié aux vServers ni aux services. Les profils existants ne sont jamais modifiés. Ce que le NetScaler ne propose pas est ignoré et signalé.", 'ssl.create_dialog_text': "Crée le groupe de chiffrements avec les suites suivantes (dans cet ordre), plus un profil front-end et un profil back-end avec les paramètres indiqués ci-dessous. Les suites barrées ne sont pas proposées par le NetScaler. Rien n'est lié aux vServers/services.", 'ssl.bundle_profile': 'Profil'})


# Cipher per Drag & Drop auf eigene Gruppe
TRANSLATIONS['de'].update({'ssl.group_add_title': 'Cipher zur Gruppe hinzufügen', 'ssl.group_add_text': 'Der Cipher wird unten an die Gruppe angehängt (nächste Priorität). Bereits an Profile gebundene Gruppen wirken sofort mit.', 'ssl.group_add_submit': 'Hinzufügen', 'ssl.group_add_only_cipher': 'Auf eine Gruppe lassen sich nur einzelne Cipher ziehen.'})
TRANSLATIONS['en'].update({'ssl.group_add_title': 'Add cipher to group', 'ssl.group_add_text': 'The cipher is appended to the end of the group (next priority). Profiles that already use the group are affected immediately.', 'ssl.group_add_submit': 'Add', 'ssl.group_add_only_cipher': 'Only single ciphers can be dropped onto a group.'})
TRANSLATIONS['it'].update({'ssl.group_add_title': 'Aggiungi cipher al gruppo', 'ssl.group_add_text': 'Il cipher viene aggiunto in fondo al gruppo (priorità successiva). I profili che già usano il gruppo ne sono subito interessati.', 'ssl.group_add_submit': 'Aggiungi', 'ssl.group_add_only_cipher': 'Su un gruppo si possono trascinare solo singoli cipher.'})
TRANSLATIONS['fr'].update({'ssl.group_add_title': 'Ajouter un chiffrement au groupe', 'ssl.group_add_text': 'Le chiffrement est ajouté à la fin du groupe (priorité suivante). Les profils qui utilisent déjà le groupe sont immédiatement concernés.', 'ssl.group_add_submit': 'Ajouter', 'ssl.group_add_only_cipher': 'Seuls des chiffrements individuels peuvent être déposés sur un groupe.'})


# Sidebar: HA-Rolle
TRANSLATIONS['de'].update({'sidebar.ns_role': 'Knoten', 'sidebar.role_standalone': 'Standalone', 'sidebar.role_primary': 'Primary', 'sidebar.role_secondary': 'Secondary'})
TRANSLATIONS['en'].update({'sidebar.ns_role': 'Node role', 'sidebar.role_standalone': 'Standalone', 'sidebar.role_primary': 'Primary', 'sidebar.role_secondary': 'Secondary'})
TRANSLATIONS['it'].update({'sidebar.ns_role': 'Ruolo nodo', 'sidebar.role_standalone': 'Standalone', 'sidebar.role_primary': 'Primary', 'sidebar.role_secondary': 'Secondary'})
TRANSLATIONS['fr'].update({'sidebar.ns_role': 'Rôle du nœud', 'sidebar.role_standalone': 'Standalone', 'sidebar.role_primary': 'Primary', 'sidebar.role_secondary': 'Secondary'})


# SSL-Dashboard im Stil des WAF/BOT-Dashboards
TRANSLATIONS['de'].update({'ssl.dash_default_profiles': 'Default-Profile (Built-in)', 'ssl.dash_custom_profiles': 'Custom-Profile (Eigene)', 'ssl.dash_used_by': 'Verwendet von', 'ssl.dash_used_by_n': 'gebunden an {n}', 'ssl.dash_unused': 'nicht gebunden', 'ssl.dash_comment': 'Kommentar', 'ssl.dash_state': 'Status', 'ssl.dash_open_config': 'In der Konfiguration öffnen'})
TRANSLATIONS['en'].update({'ssl.dash_default_profiles': 'Default profiles (built-in)', 'ssl.dash_custom_profiles': 'Custom profiles', 'ssl.dash_used_by': 'Used by', 'ssl.dash_used_by_n': 'bound to {n}', 'ssl.dash_unused': 'not bound', 'ssl.dash_comment': 'Comment', 'ssl.dash_state': 'State', 'ssl.dash_open_config': 'Open in configuration'})
TRANSLATIONS['it'].update({'ssl.dash_default_profiles': 'Profili predefiniti (built-in)', 'ssl.dash_custom_profiles': 'Profili personalizzati', 'ssl.dash_used_by': 'Usato da', 'ssl.dash_used_by_n': 'associato a {n}', 'ssl.dash_unused': 'non associato', 'ssl.dash_comment': 'Commento', 'ssl.dash_state': 'Stato', 'ssl.dash_open_config': 'Apri nella configurazione'})
TRANSLATIONS['fr'].update({'ssl.dash_default_profiles': 'Profils par défaut (intégrés)', 'ssl.dash_custom_profiles': 'Profils personnalisés', 'ssl.dash_used_by': 'Utilisé par', 'ssl.dash_used_by_n': 'lié à {n}', 'ssl.dash_unused': 'non lié', 'ssl.dash_comment': 'Commentaire', 'ssl.dash_state': 'État', 'ssl.dash_open_config': 'Ouvrir dans la configuration'})


# Hardening
_HD = {
 'de': {'hd.rollback_pre': 'Rücknahme-Befehle vorab herunterladen', 'hd.rollback_hint': 'Empfohlen: Die Datei enthält die CLI-Befehle, die diese Änderungen wieder rückgängig machen. Lade sie vor dem Ausführen herunter, falls die Verbindung danach abbrechen könnte.', 'hd.rollback_dl': 'Rücknahme-Befehle herunterladen (.txt)', 'hd.rollback_hint_after': 'Bei Problemen mit der neuen Konfiguration: Befehle auf der NetScaler-CLI ausführen und danach save ns config.', 'hd.kpi_filter_hint': "Klicken, um die Liste nach dieser Kennzahl zu filtern (erneut klicken hebt den Filter auf)", 'hd.lang': 'de', 'sidebar.hardening': 'Hardening', 'hd.title_tag': 'Hardening – WAF Monitor', 'hd.title': 'Hardening',
  'hd.intro': 'Die laufende NetScaler-Konfiguration wird gegen bewährte Härtungsempfehlungen geprüft, unter anderem aus dem Citrix Secure Deployment Guide und von Carl Stalhood. Angezeigt werden nur gefundene Abweichungen. Mit dem Häkchen entscheidest du, welche Punkte umgesetzt werden; ausgeführt wird erst nach Bestätigung unten.',
  'hd.kpi_found': 'Befunde', 'hd.kpi_high': 'Risiko hoch', 'hd.kpi_medium': 'Risiko mittel', 'hd.kpi_low': 'Risiko niedrig', 'hd.kpi_fixable': 'Umsetzbar', 'hd.kpi_info': 'Nur Hinweis',
  'hd.scan_info': '{n} Prüfungen ausgewertet (Live-Konfiguration über NITRO, nicht der ns.conf-Text).',
  'hd.unreadable': '{n} Prüfungen konnten nicht beurteilt werden (Objekt nicht lesbar):',
  'hd.select_safe': 'Empfohlene auswählen', 'hd.select_none': 'Keine auswählen', 'hd.expand_all': 'Alle aufklappen', 'hd.collapse_all': 'Alle zuklappen', 'hd.rescan': 'Neu prüfen',
  'hd.none_found': 'Keine Abweichungen gefunden.', 'hd.apply_label': 'Umsetzen', 'hd.switch_title': 'Haken setzen, um diesen Punkt beim Ausführen umzusetzen', 'hd.info_only': 'Hinweis', 'hd.info_title': 'Nur Hinweis, wird nicht automatisch umgesetzt',
  'hd.level_high': 'hoch', 'hd.level_medium': 'mittel', 'hd.level_low': 'niedrig', 'hd.objects_n': '{n} Objekt(e)', 'hd.found': 'Gefunden', 'hd.source': 'Quelle', 'hd.risk': 'Risiko-Wert',
  'hd.danger_short_lockout': 'Aussperr-Risiko', 'hd.danger_short_traffic': 'Auswirkung auf Verkehr',
  'hd.danger_lockout': 'Kann den Zugriff auf Verwaltung oder dieses Tool unterbrechen. Standardmäßig AUS.', 'hd.danger_traffic': 'Kann den Datenverkehr bestehender Anwendungen beeinflussen. Standardmäßig AUS, vorher testen.',
  'hd.ph_text': 'Wert', 'hd.ph_int': 'Zahl', 'hd.ph_ip': 'IP-Adresse', 'hd.ph_host': 'IP oder Hostname', 'hd.ph_name': 'Name',
  'hd.manual_title': 'Nicht automatisch prüfbar (manuelle Aufgaben)', 'hd.manual_intro': 'Diese Punkte lassen sich nicht über die NITRO-Schnittstelle prüfen oder setzen und müssen manuell kontrolliert werden.', 'hd.source_link': 'Quelle',
  'hd.run': 'Ausführen', 'hd.selected': '{n} Punkt(e) ausgewählt', 'hd.none_selected': 'Nichts ausgewählt', 'hd.confirm_title': 'Ausgewählte Punkte umsetzen?', 'hd.confirm_run': 'Jetzt ausführen', 'hd.cancel': 'Abbrechen',
  'hd.danger_ack': 'Riskante Punkte: bitte einzeln bestätigen, dass du die Auswirkung kennst.', 'hd.running': 'Wird umgesetzt …', 'hd.result_ok': 'umgesetzt', 'hd.result_skipped': 'bereits erfüllt', 'hd.result_failed': 'fehlgeschlagen',
  'hd.done': 'Ergebnis', 'hd.reload': 'Neu laden', 'hd.close': 'Schließen', 'hd.missing_param': 'Pflichtfeld fehlt bei', 'hd.net_error': 'Verbindungsfehler beim Ausführen.'},
 'en': {'hd.rollback_pre': 'Download undo commands first', 'hd.rollback_hint': 'Recommended: the file contains the CLI commands that revert these changes. Download it before running if the connection might drop afterwards.', 'hd.rollback_dl': 'Download undo commands (.txt)', 'hd.rollback_hint_after': 'If the new configuration causes problems: run the commands on the NetScaler CLI, then save ns config.', 'hd.kpi_filter_hint': "Click to filter the list by this figure (click again to clear)", 'hd.lang': 'en', 'sidebar.hardening': 'Hardening', 'hd.title_tag': 'Hardening – WAF Monitor', 'hd.title': 'Hardening',
  'hd.intro': 'The running NetScaler configuration is checked against established hardening recommendations, including the Citrix Secure Deployment Guide and Carl Stalhood. Only findings are shown. The checkbox decides which items are applied; nothing runs until you confirm at the bottom.',
  'hd.kpi_found': 'Findings', 'hd.kpi_high': 'High risk', 'hd.kpi_medium': 'Medium risk', 'hd.kpi_low': 'Low risk', 'hd.kpi_fixable': 'Fixable', 'hd.kpi_info': 'Notice only',
  'hd.scan_info': '{n} checks evaluated (live configuration via NITRO, not the ns.conf text).',
  'hd.unreadable': '{n} checks could not be evaluated (object not readable):',
  'hd.select_safe': 'Select recommended', 'hd.select_none': 'Select none', 'hd.expand_all': 'Expand all', 'hd.collapse_all': 'Collapse all', 'hd.rescan': 'Rescan',
  'hd.none_found': 'No deviations found.', 'hd.apply_label': 'Apply', 'hd.switch_title': 'Tick to apply this item when you run', 'hd.info_only': 'Notice', 'hd.info_title': 'Notice only, not applied automatically',
  'hd.level_high': 'high', 'hd.level_medium': 'medium', 'hd.level_low': 'low', 'hd.objects_n': '{n} object(s)', 'hd.found': 'Found', 'hd.source': 'Source', 'hd.risk': 'Risk score',
  'hd.danger_short_lockout': 'Lock-out risk', 'hd.danger_short_traffic': 'Traffic impact',
  'hd.danger_lockout': 'May interrupt access to management or to this tool. Off by default.', 'hd.danger_traffic': 'May affect the traffic of existing applications. Off by default, test first.',
  'hd.ph_text': 'Value', 'hd.ph_int': 'Number', 'hd.ph_ip': 'IP address', 'hd.ph_host': 'IP or hostname', 'hd.ph_name': 'Name',
  'hd.manual_title': 'Not automatically checkable (manual tasks)', 'hd.manual_intro': 'These items cannot be checked or set through NITRO and must be verified manually.', 'hd.source_link': 'Source',
  'hd.run': 'Run', 'hd.selected': '{n} item(s) selected', 'hd.none_selected': 'Nothing selected', 'hd.confirm_title': 'Apply the selected items?', 'hd.confirm_run': 'Run now', 'hd.cancel': 'Cancel',
  'hd.danger_ack': 'Risky items: please confirm each one that you understand the impact.', 'hd.running': 'Applying …', 'hd.result_ok': 'applied', 'hd.result_skipped': 'already compliant', 'hd.result_failed': 'failed',
  'hd.done': 'Result', 'hd.reload': 'Reload', 'hd.close': 'Close', 'hd.missing_param': 'Required field missing in', 'hd.net_error': 'Connection error while applying.'},
 'it': {'hd.rollback_pre': 'Scarica prima i comandi di ripristino', 'hd.rollback_hint': 'Consigliato: il file contiene i comandi CLI che annullano queste modifiche. Scaricalo prima dell\'esecuzione se la connessione potrebbe cadere.', 'hd.rollback_dl': 'Scarica i comandi di ripristino (.txt)', 'hd.rollback_hint_after': 'In caso di problemi: eseguire i comandi sulla CLI NetScaler e poi save ns config.', 'hd.kpi_filter_hint': "Clic per filtrare l\'elenco (clic di nuovo per annullare)", 'hd.lang': 'en', 'sidebar.hardening': 'Hardening', 'hd.title_tag': 'Hardening – WAF Monitor', 'hd.title': 'Hardening',
  'hd.intro': 'La configurazione NetScaler in esecuzione viene verificata rispetto a raccomandazioni di hardening consolidate, tra cui il Citrix Secure Deployment Guide e Carl Stalhood. Vengono mostrate solo le deviazioni. La casella decide quali voci applicare; nulla viene eseguito senza conferma in basso.',
  'hd.kpi_found': 'Rilevamenti', 'hd.kpi_high': 'Rischio alto', 'hd.kpi_medium': 'Rischio medio', 'hd.kpi_low': 'Rischio basso', 'hd.kpi_fixable': 'Applicabili', 'hd.kpi_info': 'Solo avviso',
  'hd.scan_info': '{n} controlli valutati (configurazione live via NITRO, non il testo di ns.conf).', 'hd.unreadable': '{n} controlli non valutabili (oggetto non leggibile):',
  'hd.select_safe': 'Seleziona consigliati', 'hd.select_none': 'Deseleziona', 'hd.expand_all': 'Espandi tutto', 'hd.collapse_all': 'Comprimi tutto', 'hd.rescan': 'Ripeti controllo',
  'hd.none_found': 'Nessuna deviazione trovata.', 'hd.apply_label': 'Applica', 'hd.switch_title': 'Seleziona per applicare questa voce all\'esecuzione', 'hd.info_only': 'Avviso', 'hd.info_title': 'Solo avviso, non applicato automaticamente',
  'hd.level_high': 'alto', 'hd.level_medium': 'medio', 'hd.level_low': 'basso', 'hd.objects_n': '{n} oggetto/i', 'hd.found': 'Trovato', 'hd.source': 'Fonte', 'hd.risk': 'Valore di rischio',
  'hd.danger_short_lockout': 'Rischio blocco accesso', 'hd.danger_short_traffic': 'Impatto sul traffico',
  'hd.danger_lockout': 'Può interrompere l\'accesso alla gestione o a questo strumento. Disattivato di default.', 'hd.danger_traffic': 'Può influire sul traffico delle applicazioni esistenti. Disattivato di default, testare prima.',
  'hd.ph_text': 'Valore', 'hd.ph_int': 'Numero', 'hd.ph_ip': 'Indirizzo IP', 'hd.ph_host': 'IP o hostname', 'hd.ph_name': 'Nome',
  'hd.manual_title': 'Non verificabili automaticamente (attività manuali)', 'hd.manual_intro': 'Queste voci non possono essere verificate o impostate tramite NITRO e vanno controllate manualmente.', 'hd.source_link': 'Fonte',
  'hd.run': 'Esegui', 'hd.selected': '{n} voce/i selezionata/e', 'hd.none_selected': 'Nessuna selezione', 'hd.confirm_title': 'Applicare le voci selezionate?', 'hd.confirm_run': 'Esegui ora', 'hd.cancel': 'Annulla',
  'hd.danger_ack': 'Voci rischiose: confermare singolarmente di conoscerne l\'impatto.', 'hd.running': 'Applicazione in corso …', 'hd.result_ok': 'applicato', 'hd.result_skipped': 'già conforme', 'hd.result_failed': 'non riuscito',
  'hd.done': 'Risultato', 'hd.reload': 'Ricarica', 'hd.close': 'Chiudi', 'hd.missing_param': 'Campo obbligatorio mancante in', 'hd.net_error': 'Errore di connessione.'},
 'fr': {'hd.rollback_pre': 'Télécharger d\'abord les commandes d\'annulation', 'hd.rollback_hint': 'Recommandé : le fichier contient les commandes CLI qui annulent ces modifications. Téléchargez-le avant l\'exécution si la connexion risque de tomber.', 'hd.rollback_dl': 'Télécharger les commandes d\'annulation (.txt)', 'hd.rollback_hint_after': 'En cas de problème : exécuter les commandes sur la CLI NetScaler puis save ns config.', 'hd.kpi_filter_hint': "Cliquer pour filtrer la liste (recliquer pour annuler)", 'hd.lang': 'en', 'sidebar.hardening': 'Hardening', 'hd.title_tag': 'Hardening – WAF Monitor', 'hd.title': 'Hardening',
  'hd.intro': "La configuration NetScaler en cours est comparée aux recommandations de durcissement reconnues, dont le Citrix Secure Deployment Guide et Carl Stalhood. Seuls les écarts sont affichés. La case à cocher décide des points appliqués ; rien n'est exécuté sans confirmation en bas.",
  'hd.kpi_found': 'Constats', 'hd.kpi_high': 'Risque élevé', 'hd.kpi_medium': 'Risque moyen', 'hd.kpi_low': 'Risque faible', 'hd.kpi_fixable': 'Applicables', 'hd.kpi_info': 'Information seule',
  'hd.scan_info': '{n} contrôles évalués (configuration active via NITRO, pas le texte de ns.conf).', 'hd.unreadable': '{n} contrôles non évaluables (objet illisible) :',
  'hd.select_safe': 'Sélectionner les recommandés', 'hd.select_none': 'Tout désélectionner', 'hd.expand_all': 'Tout déplier', 'hd.collapse_all': 'Tout replier', 'hd.rescan': 'Relancer',
  'hd.none_found': 'Aucun écart trouvé.', 'hd.apply_label': 'Appliquer', 'hd.switch_title': 'Cocher pour appliquer ce point à l\'exécution', 'hd.info_only': 'Info', 'hd.info_title': 'Information seule, non appliquée automatiquement',
  'hd.level_high': 'élevé', 'hd.level_medium': 'moyen', 'hd.level_low': 'faible', 'hd.objects_n': '{n} objet(s)', 'hd.found': 'Constaté', 'hd.source': 'Source', 'hd.risk': 'Valeur de risque',
  'hd.danger_short_lockout': 'Risque de blocage', 'hd.danger_short_traffic': 'Impact sur le trafic',
  'hd.danger_lockout': "Peut interrompre l'accès à l'administration ou à cet outil. Désactivé par défaut.", 'hd.danger_traffic': "Peut affecter le trafic des applications existantes. Désactivé par défaut, tester d'abord.",
  'hd.ph_text': 'Valeur', 'hd.ph_int': 'Nombre', 'hd.ph_ip': 'Adresse IP', 'hd.ph_host': 'IP ou nom d\'hôte', 'hd.ph_name': 'Nom',
  'hd.manual_title': 'Non vérifiables automatiquement (tâches manuelles)', 'hd.manual_intro': 'Ces points ne peuvent pas être vérifiés ni appliqués via NITRO et doivent être contrôlés manuellement.', 'hd.source_link': 'Source',
  'hd.run': 'Exécuter', 'hd.selected': '{n} point(s) sélectionné(s)', 'hd.none_selected': 'Rien de sélectionné', 'hd.confirm_title': 'Appliquer les points sélectionnés ?', 'hd.confirm_run': 'Exécuter maintenant', 'hd.cancel': 'Annuler',
  'hd.danger_ack': "Points risqués : confirmez individuellement que vous en connaissez l'impact.", 'hd.running': 'Application en cours …', 'hd.result_ok': 'appliqué', 'hd.result_skipped': 'déjà conforme', 'hd.result_failed': 'échec',
  'hd.done': 'Résultat', 'hd.reload': 'Recharger', 'hd.close': 'Fermer', 'hd.missing_param': 'Champ obligatoire manquant dans', 'hd.net_error': 'Erreur de connexion.'},
}
for _loc, _texts in _HD.items():
    TRANSLATIONS[_loc].update(_texts)

_HD_MSG = {'de': {'hd.msg_session': 'Sitzung abgelaufen. Bitte erneut anmelden.', 'hd.msg_none_selected': 'Keine Punkte ausgewählt.', 'hd.msg_nothing_to_undo': 'Nichts zurückzunehmen (alle Punkte bereits erfüllt oder nicht lesbar).', 'hd.msg_unknown': 'Unbekannter oder nicht umsetzbarer Punkt.', 'hd.msg_no_ack': 'Risikohinweis nicht bestätigt - nicht ausgeführt.', 'hd.msg_unreadable': 'Der aktuelle Zustand ließ sich nicht lesen - nicht ausgeführt.', 'hd.msg_already_ok': 'Bereits erfüllt - nichts zu tun.', 'hd.msg_unexpected': 'Unerwarteter Fehler bei der Umsetzung.', 'hd.rb_title': '# NetScaler Hardening - Rücknahme-Befehle', 'hd.rb_created': '# Erstellt: {now}   Appliance: {nsip}', 'hd.rb_l1': '# Die Befehle stellen die Werte wieder her, die VOR der Umsetzung gelesen wurden. Auf der NetScaler-CLI ausführen', 'hd.rb_l2': '# (oder in der GUI nachvollziehen) und anschließend die Konfiguration speichern: save ns config', 'hd.rb_l3': '# Reihenfolge: zuletzt umgesetzte Punkte zuerst. Wurde zwischenzeitlich etwas anderes geändert, vorher prüfen.', 'hd.rb_manual': '# (kein automatischer Rückweg - bitte manuell prüfen)'}, 'en': {'hd.msg_session': 'Session expired. Please sign in again.', 'hd.msg_none_selected': 'No items selected.', 'hd.msg_nothing_to_undo': 'Nothing to roll back (all items already compliant or not readable).', 'hd.msg_unknown': 'Unknown item or item cannot be applied.', 'hd.msg_no_ack': 'Risk warning not acknowledged - not executed.', 'hd.msg_unreadable': 'The current state could not be read - not executed.', 'hd.msg_already_ok': 'Already compliant - nothing to do.', 'hd.msg_unexpected': 'Unexpected error while applying.', 'hd.rb_title': '# NetScaler Hardening - rollback commands', 'hd.rb_created': '# Created: {now}   Appliance: {nsip}', 'hd.rb_l1': '# These commands restore the values that were read BEFORE the change. Run them on the NetScaler CLI', 'hd.rb_l2': '# (or reproduce them in the GUI) and then save the configuration: save ns config', 'hd.rb_l3': '# Order: most recently applied items first. If something else was changed in the meantime, check first.', 'hd.rb_manual': '# (no automatic rollback - please check manually)'}, 'it': {'hd.msg_session': 'Sessione scaduta. Accedi di nuovo.', 'hd.msg_none_selected': 'Nessuna voce selezionata.', 'hd.msg_nothing_to_undo': 'Niente da ripristinare (tutte le voci già conformi o non leggibili).', 'hd.msg_unknown': 'Voce sconosciuta o non applicabile.', 'hd.msg_no_ack': 'Avviso di rischio non confermato - non eseguito.', 'hd.msg_unreadable': 'Impossibile leggere lo stato attuale - non eseguito.', 'hd.msg_already_ok': 'Già conforme - nulla da fare.', 'hd.msg_unexpected': "Errore imprevisto durante l'applicazione.", 'hd.rb_title': '# NetScaler Hardening - comandi di ripristino', 'hd.rb_created': '# Creato: {now}   Appliance: {nsip}', 'hd.rb_l1': '# I comandi ripristinano i valori letti PRIMA della modifica. Eseguirli nella CLI di NetScaler', 'hd.rb_l2': '# (o riprodurli nella GUI) e poi salvare la configurazione: save ns config', 'hd.rb_l3': '# Ordine: prima le voci applicate per ultime. Se nel frattempo è stato modificato altro, verificare prima.', 'hd.rb_manual': '# (nessun ripristino automatico - verificare manualmente)'}, 'fr': {'hd.msg_session': 'Session expirée. Veuillez vous reconnecter.', 'hd.msg_none_selected': 'Aucun point sélectionné.', 'hd.msg_nothing_to_undo': 'Rien à annuler (tous les points sont déjà conformes ou illisibles).', 'hd.msg_unknown': 'Point inconnu ou non applicable.', 'hd.msg_no_ack': 'Avertissement de risque non confirmé - non exécuté.', 'hd.msg_unreadable': "L'état actuel n'a pas pu être lu - non exécuté.", 'hd.msg_already_ok': 'Déjà conforme - rien à faire.', 'hd.msg_unexpected': "Erreur inattendue lors de l'application.", 'hd.rb_title': "# NetScaler Hardening - commandes d'annulation", 'hd.rb_created': '# Créé : {now}   Appliance : {nsip}', 'hd.rb_l1': '# Ces commandes rétablissent les valeurs lues AVANT la modification. À exécuter dans la CLI NetScaler', 'hd.rb_l2': '# (ou à reproduire dans la GUI), puis enregistrer la configuration : save ns config', 'hd.rb_l3': "# Ordre : les points appliqués en dernier d'abord. Si autre chose a été modifié entre-temps, vérifier d'abord.", 'hd.rb_manual': "# (pas d'annulation automatique - vérifier manuellement)"}}
for _loc, _texts in _HD_MSG.items():
    TRANSLATIONS[_loc].update(_texts)

_UI_TEXTS = {'de': {'ui.error_title': 'Fehler', 'ui.back_to_dashboard': 'Zurück zum Dashboard', 'ui.priority': 'Priorität', 'ui.unbind_title': 'Policy von diesem VServer lösen (unbind)', 'ui.remove': 'Entfernen', 'ui.not_found': 'nicht gefunden', 'ui.cc_switch': 'Auf Transform umstellen (Cookie Consistency)', 'ui.cc_switch_note': 'Stellt den Check profilweit von Block auf Transform um - wirkt auf alle Requests über dieses Profil, nicht nur auf diesen Treffer.', 'ui.cc_adjust': 'Cookie-Transform-Einstellungen anpassen', 'ui.cc_adjust_note': 'Dieser Treffer wird bereits nicht blockiert. Hier lassen sich die Transform-Einstellungen (Encrypt/Proxy/Flags) trotzdem profilweit setzen oder ändern - wirkt auf alle Requests über dieses Profil.', 'ui.relax_create': 'Relaxation Rule erstellen', 'ui.csrf_note': 'Gilt nur für diese Form-Origin-/Form-Action-URL-Kombination, nicht profilweit. Beide Felder sind bei diesem Check Pflicht.', 'ui.bo_estimated': 'Länge geschätzt aus der Zeichenzahl der geloggten URL – in der Meldung wurde kein exakter Wert von NetScaler gefunden. Vor dem Übernehmen prüfen.', 'ui.bo_activate': 'Activate (Block für Buffer Overflow aktivieren)', 'ui.deny_create': 'Deny-URL-Regel erstellen', 'ui.deny_note': 'Weist künftige Zugriffe auf diese URL ab (Deny URL hat Vorrang vor Start URL). Das Muster lässt sich im Dialog anpassen; standardmäßig trifft es den Pfad unabhängig von Host-Angabe und Query-String.', 'ui.filter_all': 'Alle', 'ui.filter_blocked': 'Blockiert', 'ui.filter_not_blocked': 'Nicht blockiert', 'ui.add': 'Hinzufügen'}, 'en': {'ui.error_title': 'Error', 'ui.back_to_dashboard': 'Back to dashboard', 'ui.priority': 'Priority', 'ui.unbind_title': 'Unbind policy from this vServer', 'ui.remove': 'Remove', 'ui.not_found': 'not found', 'ui.cc_switch': 'Switch to Transform (Cookie Consistency)', 'ui.cc_switch_note': 'Switches the check profile-wide from Block to Transform - affects all requests through this profile, not just this hit.', 'ui.cc_adjust': 'Adjust cookie transform settings', 'ui.cc_adjust_note': 'This hit is already not blocked. You can still set or change the transform settings (Encrypt/Proxy/Flags) profile-wide here - affects all requests through this profile.', 'ui.relax_create': 'Create relaxation rule', 'ui.csrf_note': 'Applies only to this form origin / form action URL combination, not profile-wide. Both fields are required for this check.', 'ui.bo_estimated': 'Length estimated from the character count of the logged URL - NetScaler did not report an exact value in the message. Verify before applying.', 'ui.bo_activate': 'Activate (enable blocking for Buffer Overflow)', 'ui.deny_create': 'Create deny URL rule', 'ui.deny_note': 'Rejects future requests to this URL (Deny URL takes precedence over Start URL). The pattern can be adjusted in the dialog; by default it matches the path regardless of host and query string.', 'ui.filter_all': 'All', 'ui.filter_blocked': 'Blocked', 'ui.filter_not_blocked': 'Not blocked', 'ui.add': 'Add'}, 'it': {'ui.error_title': 'Errore', 'ui.back_to_dashboard': 'Torna alla dashboard', 'ui.priority': 'Priorità', 'ui.unbind_title': 'Scollega la policy da questo vServer (unbind)', 'ui.remove': 'Rimuovi', 'ui.not_found': 'non trovato', 'ui.cc_switch': 'Passa a Transform (Cookie Consistency)', 'ui.cc_switch_note': 'Imposta il controllo su tutto il profilo da Block a Transform: vale per tutte le richieste di questo profilo, non solo per questo evento.', 'ui.cc_adjust': 'Modifica impostazioni Cookie Transform', 'ui.cc_adjust_note': "Questo evento non è già bloccato. Qui si possono comunque impostare o modificare le impostazioni Transform (Encrypt/Proxy/Flags) per l'intero profilo: vale per tutte le richieste di questo profilo.", 'ui.relax_create': 'Crea relaxation rule', 'ui.csrf_note': "Vale solo per questa combinazione di Form Origin e Form Action URL, non per l'intero profilo. Entrambi i campi sono obbligatori per questo controllo.", 'ui.bo_estimated': "Lunghezza stimata dal numero di caratteri dell'URL registrato: NetScaler non ha indicato un valore esatto nel messaggio. Verificare prima di applicare.", 'ui.bo_activate': 'Activate (attiva il blocco per Buffer Overflow)', 'ui.deny_create': 'Crea regola Deny URL', 'ui.deny_note': 'Rifiuta i futuri accessi a questo URL (Deny URL ha la precedenza su Start URL). Il pattern può essere modificato nella finestra; per impostazione predefinita corrisponde al percorso indipendentemente da host e query string.', 'ui.filter_all': 'Tutti', 'ui.filter_blocked': 'Bloccati', 'ui.filter_not_blocked': 'Non bloccati', 'ui.add': 'Aggiungi'}, 'fr': {'ui.error_title': 'Erreur', 'ui.back_to_dashboard': 'Retour au tableau de bord', 'ui.priority': 'Priorité', 'ui.unbind_title': 'Détacher la policy de ce vServer (unbind)', 'ui.remove': 'Retirer', 'ui.not_found': 'introuvable', 'ui.cc_switch': 'Passer à Transform (Cookie Consistency)', 'ui.cc_switch_note': 'Fait passer le contrôle de Block à Transform pour tout le profil : concerne toutes les requêtes via ce profil, pas seulement cette occurrence.', 'ui.cc_adjust': 'Ajuster les paramètres Cookie Transform', 'ui.cc_adjust_note': "Cette occurrence n'est déjà pas bloquée. Vous pouvez tout de même définir ou modifier ici les paramètres Transform (Encrypt/Proxy/Flags) pour tout le profil : concerne toutes les requêtes via ce profil.", 'ui.relax_create': 'Créer une relaxation rule', 'ui.csrf_note': "S'applique uniquement à cette combinaison Form Origin / Form Action URL, pas à tout le profil. Les deux champs sont obligatoires pour ce contrôle.", 'ui.bo_estimated': "Longueur estimée d'après le nombre de caractères de l'URL journalisée : NetScaler n'a pas indiqué de valeur exacte dans le message. À vérifier avant application.", 'ui.bo_activate': 'Activate (activer le blocage pour Buffer Overflow)', 'ui.deny_create': 'Créer une règle Deny URL', 'ui.deny_note': "Rejette les futurs accès à cette URL (Deny URL prime sur Start URL). Le motif peut être ajusté dans la boîte de dialogue ; par défaut il cible le chemin indépendamment de l'hôte et de la query string.", 'ui.filter_all': 'Tous', 'ui.filter_blocked': 'Bloqués', 'ui.filter_not_blocked': 'Non bloqués', 'ui.add': 'Ajouter'}}
for _loc, _texts in _UI_TEXTS.items():
    TRANSLATIONS[_loc].update(_texts)
