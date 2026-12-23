# Changelog

## [0.118.2] - 2026-12-23
- Ajout : `interactive_only` sur un serveur ou un alias MCP, serveur coupé et signalé dans les runs sans terminal.

## [0.118.1] - 2026-12-23
- Ajout : `exec_review.api: decisions`, trois questions (modifie, secrets, utile) envoyées à une route de décision (`path`, défaut `/decisions`), décision par seuils `deny_above`, `allow_below`, `relevant_above`, probabilités dans l'audit et le motif.

## [0.118.0] - 2026-12-23
- Ajout : `exec_review`, modèle relecteur des commandes non reconnues en lecture seule (`allow` exécute, `deny` refuse avec le motif, `ask` garde la question ou la mise en attente), audit `exec_review` et `exec_decision` (`review`, `review_model`, `review_reason`), `exec_review: off` par client.
- Ajout : `providers[].web_off_headers` et `web_off_params`, envoyés quand la recherche web du run est coupée.
- Ajout : `providers[].injection_header` et `injection_reasoning`, détection d'un outil injecté par le fournisseur, audit `provider_tool_injection`, avertissement si le web est coupé.
- Modification : reasoning des réponses sans flux compté dans `llm_call` (`reasoning_chars`).

## [0.117.4] - 2026-12-21
- Correction : voix, `Puppet` dit « peu-pète » et non « pu-pète ».

## [0.117.3] - 2026-12-21
- Correction : voix, sigle court en casse mixte épelé (`IaC`, `IoT`, `QoS`, `PoC`) au lieu d'être lu comme un mot.
- Ajout : voix en français, prononciation de `IaC` et `VoIP` ; S et M alignés sur « èsse » et « ème » dans `IaaS`, `NoSQL`, `MySQL`, `SQL Server`, `MLOps`, `VMware`.

## [0.117.2] - 2026-12-21
- Correction : voix, lettres N, S et M épelées « ènne », « èsse », « ème » (`VPN` n'est plus entendu « VP1 », `SSL` plus « SSSL »).
- Correction : voix, mot à prononcer laissé tel quel quand il est employé comme verbe (`redis-moi`, `tu me redis`).
- Ajout : voix en français, prononciation de `Puppet`.

## [0.117.1] - 2026-12-21
- Correction : voix, élision en majuscule (`J'en`, `C'est`, `L'`, `D'`, `N'`) dite au lieu d'être épelée lettre par lettre.

## [0.117.0] - 2026-12-21
- Ajout : voix en français, prononciation par défaut d'acronymes dits comme des mots et d'anglicismes du cloud, de l'infrastructure, de la data et des outils (`cluster`, `backup`, `load balancer`, `Prometheus`, `Cloudera`, `Cloudera exporter`…), complétée ou remplacée par `voice.pronounce`.

## [0.116.1] - 2026-12-18
- Ajout : `clotr session --synthesize --json`, même document que `run --json` (résultats, rapport, CVE), et `--progress-json`.

## [0.116.0] - 2026-12-18
- Ajout : `sovereign: true` sur un connecteur `mcp` ou `http` d'un template, template de document (`--export`) ou de schéma (`--dat`, `--diagram`) utilisable en session confidentielle.
- Ajout : `clotr export --label`, type de document affiché sur la couverture à la place du libellé de `--mode`.

## [0.115.2] - 2026-12-16
- Correction : `ssh_exec` d'une instance en `sudo: true`, commande commençant par `sudo -n` relancée en `sudo -S` avec le mot de passe du compte quand l'hôte l'exige.
- Modification : description de `ssh_exec` en `sudo: true`, `sudo -n` en tête de la commande pour recevoir le mot de passe, pas dans un `sh -c`.

## [0.115.1] - 2026-12-16
- Correction : voix, sigles en majuscules épelés (`API`, `NVMe`, `VMs`, `RKE2`), sauf YARN, RAM, NAT, RAID, JSON, YAML, SAML.
- Correction : voix, noms d'hôtes et identifiants épelés par morceaux courts ou imprononçables, chiffres lus en nombres, par tranches de 3 au-delà de 6 chiffres.
- Correction : voix, noms de clients de la configuration épelés s'ils sont courts ou imprononçables, lus comme des mots sinon, même en majuscules.
- Ajout : voix en français, unités collées développées (`30s`, `200ms`, `5Go`, `2d`, `14h30`).

## [0.115.0] - 2026-12-15
- Modification : `cve_report` demande `entry_point` (active, inactive, unmeasured) et `access` (public, restricted) au lieu de `exposure` ; clotr en déduit l'exposition.
- Modification : libellés d'exposition décrivant le point d'entrée (inactif ; actif, accès restreint ; actif et joignable ; non mesuré, traité comme exposé).
- Modification : récapitulatif, une carte aux états différents cite les actifs de chaque état.
- Correction : récapitulatif, chaque actif rattaché à l'entrée du plan qui le décrit le mieux (chemin, nom et environnement, instance) ; plages et listes d'hôtes (`node3008-3016`, `node3003/3004`) dépliées.

## [0.114.8] - 2026-12-15
- Ajout : `ssh.exec(timeout="30s")`, commande arrêtée au bout du délai, erreur renvoyée à l'agent.
- Correction : driver shell, une commande déjà démarrée n'est plus relancée quand la session tombe pendant son exécution.

## [0.114.7] - 2026-12-15
- Ajout : lecture seule, `systemctl` avec un nom d'unité calculé (`$(…)` vérifié) après un verbe de consultation ; `kubectl config get-contexts|get-clusters|get-users|current-context|view` (sans `--raw`).
- Modification : un script shell à la syntaxe invalide est renvoyé à l'agent pour correction, sans question à l'utilisateur.
- Correction : un nom de programme sans lettre ni chiffre (ex. `,`) est refusé d'office.

## [0.114.6] - 2026-12-15
- Correction : `evidence_read` s'arrête à `tool_output_max_chars` et indique l'offset de la suite ; avec `pattern` ou `exclude`, `offset` s'applique aussi.
- Correction : arrêt par non-progression, seules les lignes de preuve réellement renvoyées comptent comme lues (une lecture page par page d'une longue sortie arrêtait la tâche).

## [0.114.5] - 2026-12-15
- Correction : `--cve`, fiche transmise aux tâches avec les paquets corrigés par distribution (version-release, correctif rétroporté).
- Correction : `cve_report` refuse une première fois un hôte `vulnerable` dont le paquet de distribution cité est au moins à la version corrigée de sa distribution (comparaison rpm et dpkg).
- Correction : `--cve`, instances ajoutées au plan limitées à celles que la demande désigne (nom, template, mot-clé, cible, `-t`), toutes celles proposées sinon.

## [0.114.4] - 2026-12-15
- Correction : `--cve`, chaque instance proposée dont les plateformes recoupent celles de la fiche reçoit une tâche ; tâche ajoutée au plan pour celle que le planificateur omet.
- Modification : `--cve`, un hôte porté par plusieurs instances est vérifié une fois pour son système et ses paquets, et dans chaque instance de produit pour le logiciel qu'elle y gère.
- Ajout : `voice.tts.idle_timeout` (défaut 1 min), arrêt du serveur de voix lancé par clotr après inactivité, relancé à la demande et préparé au début de chaque tour.

## [0.114.3] - 2026-12-15
- Correction : `--speak`, demande reformulée et pistes rédigées dans la langue du rapport (une demande en anglais était reformulée en français) ; en `--chat`, langue déterminée à chaque tour avant la phrase de début.

## [0.114.2] - 2026-12-15
- Ajout : `ui_language: auto` et `--ui-lang auto`, interface dans la langue de la demande (`run`, `plan`, chaque tour de `--chat`), sinon dans celle du système (`LC_ALL`, `LC_MESSAGES`, `LANG`).
- Modification : `--speak`, phrases courtes (demande reformulée, pistes) rédigées par le modèle le plus rapide du catalogue, outils non exigés, politique souveraine respectée ; nouvel essai sur 429 et erreurs passagères.

## [0.114.1] - 2026-12-15
- Ajout : `${CLOTR_CONFIG_DIR}`, répertoire de la configuration chargée, utilisable dans `voice.tts.command`.
- Ajout : lecteur audio par défaut sous Windows (PowerShell, `Media.SoundPlayer`) ; `{file}` remplacé aussi à l'intérieur d'un argument de `voice.output`.
- Correction : `clotr voice check` affiche l'adresse du serveur de voix de la langue du rapport.

## [0.114.0] - 2026-12-15
- Ajout : `run --speak` (`--parle`), réponses dites à voix haute : demande reformulée au démarrage avec salutation par le prénom au premier échange du jour (`voice.name`, sinon nom complet du compte), pistes d'incident reformulées, résumé de la réponse rédigé par le modèle (bloc `<oral>` retiré du rapport, `oral.txt` du tour), aussi dans `--chat` (`s` coupe la voix).
- Ajout : section `voice` de la configuration : serveur de voix (`tts` : `api` `pocket-tts` ou `openai`, `url`, `command` lancée si l'adresse ne répond pas, `voice`, `model`, `ready_timeout`), lecteur (`output`, `{file}` pour un fichier temporaire), prononciation (`pronounce`, `clotr` → « Clotair » par défaut), serveur et prononciation par langue du rapport (`languages.<fr|en>`) ; `voice.pronounce`, `voice.name`, `voice.tts.voice` et, par langue, `pronounce` et `tts.voice` autorisés dans la surcharge `local/` sous contrôle d'intégrité.
- Ajout : `clotr voice check [texte]`, serveur démarré si besoin, phrase dite, délai avant le premier son.
- Ajout : nombres, heures et pourcentages écrits en toutes lettres en français avant d'être dits.

## [0.113.0] - 2026-12-14
- Ajout : option `headers_vault` du connecteur `mcp` à `url` : en-têtes lus dans Vault ou une source de secrets à la connexion, sans développement des `$` ; vérifiés par `clotr secrets check`.

## [0.112.1] - 2026-12-11
- Correction : sessions du driver shell lancées par la même commande de passerelle (ex. `clara connect <rebond>`) ouvertes une à une jusqu'au shell de la passerelle ; le saut vers chaque hôte reste parallèle.

## [0.112.0] - 2026-12-11
- Ajout : driver de connecteur `browser` : Chrome, Chromium ou Edge du poste sans fenêtre, profil temporaire supprimé à la fin du run, téléchargements refusés ; pages rendues avec leur JavaScript ; `allow` (domaines autorisés, `*.domaine`, plusieurs par entrée séparés par des virgules) vérifié sur l'URL demandée et l'URL finale.
- Ajout : `browser.read(url, wait=, settle=)` : URL finale, statut HTTP, titre, texte, liens, `truncated`.
- Ajout : `login` du connecteur `browser` (url, sélecteurs CSS user, next, password, submit, done ; shadow DOM compris) avec le compte de `auth` (variable, Vault ou source de secrets), connexion au premier accès et de nouveau quand le formulaire réapparaît ; refus signalé avec le message de la page.
- Ajout : harnais de test des templates, simulateur `browser=`.
- Correction : paramètre entier passé par `template.instance(params=…)` du harnais refusé.

## [0.111.0] - 2026-12-11
- Ajout : driver de connecteur `winrm` (WS-Man) : requêtes envoyées par `curl -K -` sur l'hôte `via`, joint par le connecteur ssh, shell ou local ; URL, compte, mot de passe et corps sur l'entrée standard.
- Ajout : `auth_scheme` `negotiate` (ticket Kerberos de la session sur `via`, aucun mot de passe envoyé) ou `ntlm` (compte du label, `user_prefix`).
- Ajout : `winrm.powershell(host, script)` : script en clair sur l'entrée standard de `powershell.exe -Command -`, même analyse de lecture seule que `ssh.powershell`.
- Ajout : schémas d'authentification proposés par le serveur cités dans l'erreur HTTP 401 ; hôte qui refuse des identifiants acceptés ailleurs écarté pour le run.
- Ajout : harnais de test des templates, simulateur `winrm=`.

## [0.110.2] - 2026-12-10
- Ajout : légende de la fiche CVE, icônes de compromission (☠️ compromis, ☣️ compromission possible) et portée de la recherche des indicateurs.

## [0.110.1] - 2026-12-10
- Correction : `clotr cve`, preuves conservées en mémoire faute de répertoire de session : `evidence_read` échouait sur toutes les sources et pages lues, la fiche était rédigée sans leur détail.

## [0.110.0] - 2026-12-10
- Ajout : fiche CVE, pages citées par les références de l'enregistrement CVE et par les notes CISA KEV lues par clotr (texte extrait du HTML, preuve par page), seulement quand la fiche est rédigée ; sources dont clotr interroge déjà l'API exclues.
- Modification : `iocs` tirés aussi de ces analyses, chacun suivi de l'URL de la source qui le publie.
- Ajout : notes CISA KEV reprises en références de la fiche (BOD, Forensics Triage Requirements).
- Correction : référence sans nom affichée une seule fois, suivie de la preuve de sa page lue.

## [0.109.0] - 2026-12-10
- Ajout : fiche CVE, `ioc_commands` : commandes de lecture qui cherchent les indicateurs publiés (`iocs`), refusées sans indicateur, soumises à l'analyse de lecture seule.
- Ajout : `cve_report`, recherche des indicateurs de la fiche sur chaque actif vulnerable : `traces` (`none_found`, `suspected`, `not_searchable` ; `no_indicator` posé par clotr sans indicateur publié), `traces_detail`, `traces_evidence`.
- Ajout : compromission possible ☣️ (`traces: suspected`) dans le suivi, le verdict, les cartes d'actif et le récapitulatif.
- Ajout : `traces_excerpt`, élément trouvé recopié de la sortie, requis pour `suspected` et `compromised`, vérifié par clotr dans la preuve citée et affiché avec elle.
- Modification : `iocs` de la fiche limités aux indicateurs publiés par les sources.

## [0.108.0] - 2026-12-10
- Ajout : `platforms` d'une instance (linux, windows, macos, other), prioritaire sur celui du template dans `clotr clients --json` ; autorisé dans la surcharge `local/`.
- Modification : `cve_report` d'un actif vulnerable ou compromised après la mesure des prérequis d'exploitation ; `unmeasured` réservé à une mesure impossible ; rappel aligné.
- Modification : fiche CVE, `detection` nomme le service ou processus qui héberge le point d'entrée et `commands` lit son état.

## [0.107.0] - 2026-12-10
- Modification : fiche CVE, faits tirés des seules preuves, méthode de mesure (`detection`, `commands`) tirée de la connaissance technique du point d'entrée, sans l'attribuer à une source.
- Correction : verdict CVE, icône des vulnérables selon l'exposition la plus grave (🟠 si tous à exposition limitée) au lieu de 🚨 fixe.

## [0.106.0] - 2026-12-10
- Ajout : source CVE Microsoft MSRC pour les CVE dont Microsoft est la CNA : FAQ (conditions d'exploitation) en analyses de l'éditeur, contournements, KB et build corrigé par version de Windows dans le tableau des distributions.
- Ajout : références de l'enregistrement CVE (CNA et ADP) jointes aux faits et listées dans la fiche.
- Modification : exposition de la fiche = point d'entrée décrit par l'éditeur ou la CNA ; planification et `cve_report` mesurent ce point d'entrée, `neutralized` s'il est absent ou désactivé.

## [0.105.0] - 2026-12-10
- Ajout : `attrs` d'un hôte de cible SSH (`ssh_user`, `ssh_port`, `ssh_key_vault`, `ssh_key_field`, `password_vault`, `password_env`) prioritaires sur la cible et le connecteur ; mot de passe propre à l'hôte mis en cache sous son propre libellé.

## [0.104.0] - 2026-12-09
- Ajout : `platforms` des templates (linux, windows, macos, other), systèmes analysés ; `clotr clients --json` donne par client l'union des `platforms` de ses instances actives.
- Modification : `ssh_paths` exigé seulement avec un outil de fichiers (`ssh_list`, `ssh_read`, `ssh_tail`, `ssh_grep`, `ssh_disk`, `log_stats`) ou s'il est déclaré.
- Modification : clé SSH refusée sans mot de passe de repli : message « clé … refusée par le serveur » au lieu de « identifiants absents ».
- Ajout : primitive `ssh.powershell(host, script, target, prefix)`, script PowerShell envoyé en clair (sortie UTF-8, sans barre de progression), directement ou par une commande de rebond ; niveau `exec`.
- Ajout : analyse de lecture seule PowerShell : pipelines de cmdlets de consultation, `reg query`, `sc.exe` en consultation ; blocs, sous-expressions, variables, appels, redirections, autre ordinateur (`-ComputerName`, `-Credential`, chemin UNC), lecture de comptes, de secrets, de chemins sensibles et `Win32_Product` soumis à confirmation ; règles `commands` appliquées à chaque commande du pipeline.
- Ajout : `platforms` obligatoire dans `cve_advisory` (systèmes d'exploitation du composant touché : linux, windows, macos, other), affiché dans la fiche et exporté par `clotr cve --json` ; fiche en cache sans `platforms` rédigée de nouveau.

## [0.103.0] - 2026-12-09
- Ajout : `clotr export --mode <mode>`, type de document transmis au template (`document` par défaut, ou un mode de run comme `upgrade`, `change`, `incident`, `cve`, `minutes`) ; type inconnu refusé.

## [0.102.0] - 2026-12-08
- Ajout : `--suivi` attend Entrée une fois les sources prêtes avant de démarrer la capture (relevé de départ refait au démarrage, Ctrl-C abandonne la capture et conclut sur la préparation) ; démarrage immédiat sans terminal.

## [0.101.0] - 2026-12-03
- Ajout : primitive `notice(text)` des templates, ligne affichée pendant le run (tableau, `--plain`, conversation, `--progress-json`) et écrite dans l'audit, une fois par message ; `notices()` dans les tests de templates.
- Modification : compte rendu de réunion sans numérotation, un sujet par puce et ses points en sous-puces, tableaux de planning et de correspondance dans leur section.

## [0.100.0] - 2026-12-03
- Modification : compte rendu de réunion `--minutes`/`--cr` court et par sujet (800 mots visés), suivi d'un tableau d'actions et des points à confirmer ; sans horodatage (rétabli par `--with-evidence`), alias, section vide ni demande citée.
- Modification : ordre du jour et dernier compte rendu reçu avant la réunion toujours lus en entier, avec leur date, leur auteur et leur objet dans les constats, ou signalés introuvables.

## [0.99.0] - 2026-12-03
- Modification : mode incident (`--incident`, `--panic`, ou repris de la session) conservé quand le ticket est une demande de changement.
- Modification : rapports `--incident`/`--panic` et `--change` réduits à un verdict, l'existant, les étapes et les points à valider, limités à l'objet du ticket ; sans section, en-tête de ticket, demande citée ni tableau des tickets liés ; plan limité à ce qui manque pour répondre.
- Modification : aucune preuve dans les rapports de tous les modes (citations, colonnes, annexe), sauf avec `--with-evidence`.
- Modification : commentaire interne (`comment.txt`) repris du rapport en texte brut, sans appel au modèle ni affichage en double.
- Correction : commentaires du ticket vides dans la preuve archivée.

## [0.98.0] - 2026-11-30
- Ajout : `${VAR}` dans un champ `*_vault` de la configuration remplacé par la variable d'environnement (`<id>[#<champ>]`), référence ignorée si la variable est absente ; valeur invalide signalée au démarrage ; variables manquantes indiquées par `clotr secrets check`.

## [0.97.4] - 2026-11-29
- Ajout : `shell.auth` d'une instance surchargeable dans `local/` sous contrôle d'intégrité, limité à `user`, `user_env`, `user_vault`, `password_env`, `password_vault`.

## [0.97.3] - 2026-11-28
- Modification : limite de requêtes d'un fournisseur plafonnée par la plus basse des limites `x-ratelimit-*-limit-requests` de ses réponses, partagée entre les instances de clotr.

## [0.97.2] - 2026-11-28
- Correction : appels MCP d'un serveur hébergé sur l'hôte d'un fournisseur (gateway) soumis à sa limite `max_requests_per_minute` et à sa pause partagée ; réponse « Rate limit exceeded » attendue puis rejouée (3 essais), export de document compris.

## [0.97.1] - 2026-11-28
- Correction : récapitulatif CVE, icône et « En l'état » d'une entrée du plan d'action regroupant des actifs (segment du chemin ou nom court de l'hôte dans le titre).

## [0.97.0] - 2026-11-28
- Modification : avec le contrôle d'intégrité, surcharge `local/` de `max_requests_per_minute` d'un fournisseur (`providers` : `name`, `max_requests_per_minute`, sans `!remove`).

## [0.96.0] - 2026-11-28
- Ajout : `--progress-json` (`run`, `cve`), progression en JSON Lines sur stderr, un objet par événement (`kind`, `task`, `detail`, `status`, `plan`…).
- Ajout : `clotr clients [--json]`, clients de la configuration avec leurs projets et libellés.

## [0.95.0] - 2026-11-28
- Ajout : `clotr cve <CVE|GHSA>…`, fiche seule comme la première étape de `run --cve` (sources officielles, fiche du cache si inchangées, sinon rédaction par le modèle et mise en cache) ; `--force`, `--json` (`advisories`, `fiches`, `missing`).

## [0.94.1] - 2026-11-28
- Modification : contrôle d'intégrité sous macOS, exécutable modifiable sans root (Homebrew) signalé par un avertissement au lieu d'un arrêt ; templates et configuration toujours contrôlés.

## [0.94.0] - 2026-11-28
- Ajout : contrôle d'intégrité activé par `/etc/clotr/allowed_signers` (root) : templates, modules Starlark, ressources de document et configuration partagée identiques au HEAD signé (clé SSH matérielle) de leur clone, sinon arrêt ; exécutable clotr à root exigé.
- Ajout : avec le contrôle d'intégrité, surcharge `local/` limitée aux identités, paramètres, instances, sources de secrets et activation MCP.

## [0.93.0] - 2026-11-28
- Ajout : `clotr sessions commands [--all]`, commandes soumises à l'utilisateur dans les audits des sessions, rejouées avec l'analyse de lecture seule et les templates actuels.
- Ajout : sans terminal, commande non reconnue en lecture seule ou appel exigeant un niveau d'accès supérieur mis en attente (`pending.json` du tour, section « Commandes en attente de validation » du rapport) au lieu d'être refusé.
- Ajout : `run -s <session> --pending`, validation de chaque commande en attente, exécution des commandes validées, tâches d'origine relancées avec leurs sorties, rapport du tour mis à jour.
- Ajout : lecture seule de `sysctl`, `lsmod`, `swapon --show`, `vgs`/`pvs`/`lvs`, `getenforce`, `sestatus`, `hostnamectl`/`timedatectl`/`localectl` en consultation, `mount` sans montage, `showmount`, `rpcinfo`, `nfsstat`, `vmstat`/`iostat`/`mpstat`/`sar` avec nombre de mesures, `top -b -n`, `dmesg` sans effacement ni suivi, `nft list`, `iptables -L/-S`, `iptables-save`, `update-alternatives`/`alternatives` en consultation, `systemd-analyze` en consultation, `crictl`, `docker`, `podman`, `nerdctl` en consultation, `pcs status`, `crm_mon -1`, `corosync-cfgtool -s`, `datadog-agent version|status|health`, `unzip -l/-v/-p`, `zipinfo`, `tar -t`, `nginx -t/-T/-V`, `httpd`/`apachectl -S/-M/-t -D DUMP_*`, `sshd -T/-t/-G`, `sleep`, `ping -c`, `nc -z`, `dig`, `host`, `nslookup`, `fuser` sans signal, `curl` et `wget` en GET/HEAD sans écriture de fichier, `sed` sans écriture ni exécution, `awk` sans `system`, `getline`, tube ni fichier (parseur goawk), `find -exec` et `xargs` vers une commande de métadonnées, `python -m pip list`, `sudo -l`, `node -p` en concaténation et `JSON.stringify` de `process.version(s)` et des constantes des modules intégrés.
- Modification : filtre des chemins sensibles appliqué aux arguments qui désignent un fichier, plus aux motifs de `grep`, scripts `sed`/`awk`, valeurs `-o`/`-l` de `kubectl`, arguments de `ls`, `stat`, `echo` ; `environ` reconnu comme mot entier ; `passwd` remplacé par `htpasswd` et `opasswd`.
- Correction : lecture seule, `getent shadow` et `getent gshadow` refusés ; motifs glob pouvant désigner un fichier sensible (`/etc/sha?ow`, `/etc/*`, `.ssh/id_*`) refusés ; affectation de `PATH`, `LD_*`, `IFS`, `BASH_ENV`, `*PAGER` et voisines refusée, variables devant une commande limitées à `LANG`, `LC_*`, `TZ`, `TERM`, `COLUMNS`, `LINES`, `NO_COLOR` ; `ps` avec l'environnement des processus (`e`) refusé ; `tail -f` refusé.
- Modification : `curl`, `wget` et `ping` refusés vers les services de métadonnées cloud et les adresses lien-local ou numériques non standard.
- Modification : refus sans terminal, motif de l'analyse de lecture seule indiqué à l'agent.

## [0.92.0] - 2026-11-28
- Ajout : `clotr secrets check [cible…]`, identifiants de Vault, des sources, tunnels et instances résolus sans saisie, code retour 1 si une saisie serait nécessaire.
- Correction : en arrière-plan de son terminal, clotr ne demande plus rien (identifiants, questions) et échoue aussitôt au lieu de rester suspendu.
- Modification : sans terminal, pas de connexion Vault OIDC ni OAuth MCP par navigateur, erreur immédiate.
- Ajout : `key_field` sur les connecteurs `ssh` (attribut de cible `ssh_key_field`) et les tunnels, champ de la clé SSH lue par `key_vault` quand la référence n'a pas de `#champ`.
- Ajout : `--export` d'un tour CVE, récapitulatif exporté aussi au même format, document destiné au client (`doc.audience = "client"`, sans demande, ticket ni session), nommé par les labels de projet et de client `<LABELS>_CVE-…_RECAP_<AAAAMMJJ>`.
- Correction : récapitulatif CVE, plages et listes de preuves (`[E024-E031]`, `[E012, E013]`) retirées.
- Ajout : mode suivi, durée de capture lue dans la demande (outil `watch_duration`), `--watch-for` prioritaire.
- Ajout : mode suivi, minuteur sous le tableau pendant l'attente (écoulé, durée, restant), heure d'arrêt affichée en `--plain`, arrêt à la fin de la durée ou sur Ctrl-C.

## [0.91.0] - 2026-11-27
- Modification : noms de rapport `<PROJET>_<CLIENT>_CVE-…_<AAAAMMJJ>` (séparateur `_`, projets du périmètre en tête, plusieurs CVE jointes par `+`) ; projet(s) en tête du titre du document exporté.
- Modification : export ou resynthèse d'une session antérieure, projets déduits des instances proposées au tour.
- Ajout : `label` d'un client et d'un projet (nom lisible) ; `doc.projects` (code, label, client, label du client) transmis aux templates de document.
- Correction : template de document avec connecteurs, `mcp` et `http` acceptés à la validation du script.

## [0.90.2] - 2026-11-27
- Correction : surcharge personnelle invalide, mise à jour de la configuration faite avec la configuration partagée seule et signalée, puis surcharge revalidée.

## [0.90.1] - 2026-11-27
- Correction : référence vers une source de secrets désactivée signalée comme telle, plus envoyée à Vault.

## [0.90.0] - 2026-11-27
- Ajout : section `secrets` de la configuration, sources de secrets globales par templates `kind: secrets` (`read(ref)`), chargées à chaque démarrage.
- Ajout : références `<source>:<ref>` dans les champs `*_vault`, `vault:` explicite, sans préfixe toujours vers Vault.
- Ajout : `user_vault` sur les blocs `auth` et `proxy_auth`.
- Ajout : `proxy_auth` sur les connecteurs `http`.
- Ajout : `auth.oauth2` `grant: password` (`username`, `password_env`, `password_vault`, `form`).
- Ajout : commande `clotr secrets test <ref>`.
- Modification : compte déduit d'un secret aussi depuis le champ `user`.

## [0.89.1] - 2026-11-26
- Ajout : compte rendu de réunion, suivi du compte rendu précédent et écarts avec un compte rendu déjà diffusé.

## [0.89.0] - 2026-11-26
- Modification : compte rendu de réunion sans identifiants de preuve ni annexe, `--with-evidence` les rétablit.
- Ajout : compte rendu de réunion, ordre du jour et points non abordés.

## [0.88.1] - 2026-11-26
- Correction : serveurs MCP en OAuth, refus de rafraîchissement imbriqué dans `detail` reconnu.

## [0.88.0] - 2026-11-26
- Ajout : mode compte rendu de réunion `run --minutes` (alias `--cr`), modèle `minutes`, `modes.minutes` des templates.
- Correction : serveurs MCP en OAuth derrière une passerelle, en-têtes du serveur envoyés sur les requêtes OAuth.
- Correction : serveurs MCP en OAuth, méthode d'authentification du client prise dans les métadonnées.
- Correction : serveurs MCP en OAuth, rafraîchissement non pris en charge plus retenté.

## [0.87.0] - 2026-11-24
- Ajout : mode suivi, relevés système `kind: sample` (sondes `system`, `cpu`, `memory`, `disk`, `network`, `connections`).
- Ajout : mode suivi, attribution de l'iowait (threads bloqués, NFS par montage, E/S par processus, fichiers ouverts).
- Ajout : mode suivi, seuils d'alerte et chiffres clés du dernier relevé dans le tableau.

## [0.86.0] - 2026-11-24
- Ajout : `vault.credentials_cache`, identifiants saisis conservés dans Vault sous `cubbyhole/`.

## [0.85.1] - 2026-11-23
- Modification : clé SSH lue dans Vault acceptée en base64.

## [0.85.0] - 2026-11-23
- Ajout : surcharge personnelle `local/config.yaml` et `local/clients/<client>.yaml`.
- Ajout : compte Vault lu dans le champ déduit de celui du mot de passe (`admin_password` → `admin_username`).

## [0.84.0] - 2026-11-19
- Modification : `max_requests_per_minute` et pause après 429 partagés entre les instances de clotr du poste.
- Modification : mode CVE, récapitulatif et document exporté copiés dans le répertoire courant.

## [0.83.1] - 2026-11-19
- Correction : récapitulatif CVE, conditions de tous les positifs recopiées dans chaque ligne.
- Modification : récapitulatif CVE en fiches par positif, sans troncature.

## [0.83.0] - 2026-11-19
- Modification : nom de session `<client>-<mot>-<adjectif>-<nom>`.
- Modification : récapitulatif CVE en tableau Markdown au lieu d'un PDF.
- Ajout : mode CVE, exposition `neutralized` et icônes 🚨/🟠/🟡.
- Ajout : récapitulatif CVE, colonne « En l'état » et tableau des indéterminés.
- Modification : modèle CVE, plan d'action en « Pourquoi positif », « Mitigation immédiate », « Correctif définitif », « Vérification ».

## [0.82.1] - 2026-11-19
- Correction : titre de l'export d'un rapport portant sur plusieurs CVE.

## [0.82.0] - 2026-11-19
- Ajout : mode CVE, récapitulatif des positifs.
- Ajout : noms de rapport `<CLIENT>-CVE-…`, `<CLIENT>-DAT-…`, `<CLIENT>-DIAGRAM-…`.
- Modification : modèle CVE, plan d'action limité aux actifs positifs.

## [0.81.1] - 2026-11-19
- Correction : `host_key: accept-changed` avec un mot de passe de secours sur le connecteur SSH.

## [0.81.0] - 2026-11-18
- Ajout : mode suivi `run --watch` (alias `--suivi`), outil `watch_source`, `--watch-for`, `--watch-every`, modèle `watch`.
- Ajout : templates, `follow` sur un outil, `inst.follow` dans les tests, `modes.watch`.
- Modification : Ctrl-C réarmable (arrêt de l'attente, puis conclusion, puis interruption).

## [0.80.2] - 2026-11-18
- Correction : mode opératoire de mise à jour, durées et statut des variantes de procédure.

## [0.80.1] - 2026-11-18
- Correction : mode opératoire de mise à jour, variantes de procédure mêlées dans le document.
- Correction : version absente de la documentation traitée comme indisponible.

## [0.80.0] - 2026-11-18
- Ajout : mode opératoire de mise à jour `run --upgrade` (alias `--modop`), étape `procedure`, modèle `upgrade`.
- Ajout : templates, champ `modes` (`hints` et `checklist` par mode).
- Correction : affinage sans tâche planifiée en échec.

## [0.79.5] - 2026-11-18
- Correction : driver shell, question de connexion suivie d'un retour à la ligne non reconnue.

## [0.79.4] - 2026-11-18
- Correction : rebond shell, identifiants partagés effacés par un hôte qui les refuse.
- Correction : demande d'identifiants vide reposée à chaque connexion.

## [0.79.3] - 2026-11-18
- Modification : schéma, un lien par point d'entrée d'un acteur.
- Modification : schéma, libellé de lien placé sur un segment libre.

## [0.79.2] - 2026-11-18
- Modification : consignes du schéma (libellés, sens des liens, couleurs par flux, légende, groupes réseau).
- Modification : `--diagram clean`, « Hors périmètre » réduit aux composants non représentés.
- Correction : schéma, liens sans libellé.

## [0.79.1] - 2026-11-18
- Modification : `--dat clean`, demande retirée du rapport et du document.

## [0.79.0] - 2026-11-18
- Modification : identifiants demandés avant le lancement des tâches.
- Modification : schéma, regroupement `(×N)` limité aux éléments interchangeables.
- Ajout : `checklist` dans les templates.

## [0.78.5] - 2026-11-17
- Modification : `--dat clean`, « Hors périmètre » limité aux composants non décrits.
- Ajout : modèles de rapport, section pour plusieurs variantes.
- Correction : contrôle de l'export, texte entre chevrons signalé à tort.

## [0.78.4] - 2026-11-17
- Modification : `--dat clean`, introduction limitée à l'objet et au périmètre.

## [0.78.3] - 2026-11-17
- Correction : schéma, acteur relié à son point d'entrée.
- Correction : schéma, liens entre éléments plutôt qu'entre groupes.

## [0.78.2] - 2026-11-17
- Correction : rendu PNG, épaisseur des liens.

## [0.78.1] - 2026-11-17
- Correction : plan fixe, ligne du planner et durée affichées.

## [0.78.0] - 2026-11-17
- Modification : `--dat` et `--diagram`, plan construit par clotr sans planner.
- Ajout : `describes` sur une instance.
- Ajout : `architecture: false` dans un template.

## [0.77.1] - 2026-11-17
- Correction : mot de passe refusé redemandé aussitôt (SSH, tunnel, sudo, shell).

## [0.77.0] - 2026-11-17
- Ajout : module `drawio` (`drawio.route`, `drawio.png`).
- Ajout : `notes` dans le rendu d'un template de schéma.

## [0.76.0] - 2026-11-17
- Ajout : `clotr export <fichier.md|->`.
- Correction : `markdown.blocks`, ordre d'un paragraphe après une sous-liste.

## [0.75.0] - 2026-11-17
- Ajout : `max_requests_per_minute` par provider.
- Modification : un 429 met en pause toutes les requêtes du provider.

## [0.74.4] - 2026-11-17
- Modification : schéma, consommateur d'un service partagé dans son propre réseau.
- Correction : même commande à confirmer demandée une fois par hôte.

## [0.74.3] - 2026-11-17
- Modification : chaînes opaques raccourcies dans les extraits de réponse HTTP des erreurs.

## [0.74.2] - 2026-11-17
- Modification : stockage partagé, adresses de montage rattachées à leur service.

## [0.74.1] - 2026-11-17
- Modification : schéma d'un service partagé, un lien par couple consommateur → serveur.
- Modification : type des nœuds selon le service principal.

## [0.74.0] - 2026-11-16
- Modification : sortie épuisée en raisonnant, relance avec un niveau de raisonnement plus bas.

## [0.73.1] - 2026-11-16
- Correction : `inst.render(images=…)` accepte des `bytes`.

## [0.73.0] - 2026-11-16
- Ajout : `run --dat iac|drift|clean`.
- Ajout : `run --diagram iac|drift|clean`.
- Ajout : étape de schéma et templates `kind: diagram`.
- Ajout : modèles de rapport `dat` et `diagram`.
- Ajout : `--export-template`.
- Ajout : templates `kind: document`, connecteurs facultatifs et `doc.images`.
- Modification : `run -s` et `session --synthesize` reprennent le mode DAT ou schéma.
- Modification : template de document ou de schéma avec connecteur refusé en session confidentielle.

## [0.72.0] - 2026-11-16
- Ajout : `min_version` et `update_hint`.
- Ajout : entrée `mcp` de passerelle avec `servers`.
- Ajout : outils de template `kind: mcp`.
- Ajout : connecteur `mcp` de template avec `url`.
- Ajout : `clotr tools` liste les outils MCP écartés.
- Correction : démarrage retardé par le flux SSE des serveurs MCP HTTP.

## [0.71.1] - 2026-11-15
- Correction : `run -s` reprend le mode incident ou demande de changement et son ticket.

## [0.71.0] - 2026-11-14
- Modification : `--export` construit le document sur le poste avec un template `kind: document`.
- Modification : PDF converti par LibreOffice.
- Modification : langue du document.
- Ajout : templates `kind: document` et modules `asset`, `zip`, `xml`, `markdown`.

## [0.70.2] - 2026-11-14
- Correction : `idle_timeout` remis à zéro par les lignes de maintien de connexion.
- Correction : premier Ctrl-C sans effet pendant un appel en cours.
- Correction : `session --synthesize` refusé sur un tour incident ou demande de changement.
- Correction : `session --synthesize` sans mise en forme.
- Correction : commentaire interne absent après Ctrl-C ou `--synthesize`.
- Correction : mode et ticket d'un tour enregistrés dès son début.

## [0.70.1] - 2026-11-14
- Modification : progression, attente du modèle affichée après les appels d'outils.
- Modification : demande de changement, plan limité à la ressource modifiée et à son IaC.

## [0.70.0] - 2026-11-14
- Ajout : mode demande de changement `run --change` (alias `--demande`), modèle `change`.
- Ajout : modèle de rapport `incident`.
- Ajout : templates `kind: tickets`.
- Ajout : `run --ticket [id]`.
- Ajout : périmètre déduit du ticket.
- Ajout : tickets liés.
- Ajout : commentaire interne pour le ticket.
- Ajout : `session --synthesize` reprend le mode et les tickets.
- Modification : `--incident` et `--panic` utilisent le modèle `incident`.
- Modification : serveurs MCP des templates sans avertissement sur leurs outils non exposés.

## [0.69.1] - 2026-11-14
- Correction : Windows, fins de ligne CRLF des modèles de rapport.

## [0.69.0] - 2026-11-14
- Ajout : modèles de rapport par mode et `report_models`.
- Ajout : mode CVE, fiches établies depuis les sources officielles.
- Ajout : mode CVE, cache des fiches.
- Ajout : `cve.sources` et `cve_sources`.
- Ajout : modèle de rapport CVE.
- Ajout : indicateurs CVE calculés et expliqués.
- Modification : champs de `cve_advisory` et `cve_report`.
- Modification : consigne de style des prompts.
- Modification : une ligne d'état par template de démarrage.
- Modification : recherche web en session confidentielle selon `web_search.policy`.
- Modification : rapport CVE en fiches par actif.
- Modification : langue `auto` appliquée aux textes fixes de clotr.
- Modification : noms de clients en majuscules à l'affichage.
- Modification : `session --synthesize` limité aux connecteurs du tour.
- Modification : mode CVE, tri sans appel au modèle quand les fiches viennent du cache.

## [0.68.1] - 2026-11-14
- Modification : `clotr models` affiche le niveau de raisonnement.

## [0.68.0] - 2026-11-14
- Ajout : templates de démarrage `kind: startup` et `git.sync`.
- Ajout : `ca_vault` sur les connecteurs `http`.
- Ajout : `clotr sync`, `--no-startup`, `CLOTR_NO_STARTUP`.
- Correction : driver shell, rebond en échec non détecté.

## [0.67.0] - 2026-11-13
- Ajout : questions d'identifiants SSH et shell détaillées.
- Ajout : `auth.hint`.

## [0.66.0] - 2026-11-13
- Ajout : `host_key: accept-changed`.
- Correction : tunnel fermé par une cible injoignable.

## [0.65.0] - 2026-11-13
- Ajout : `web_search` par client.

## [0.64.0] - 2026-11-11
- Ajout : primitives `vault.secret` et `vault.read`.

## [0.63.0] - 2026-11-11
- Ajout : `auth.oauth2` sur un connecteur `http`.

## [0.62.0] - 2026-11-11
- Ajout : `params` dans le fichier principal.

## [0.61.0] - 2026-11-11
- Ajout : `tunnel` sur un client ou un projet.

## [0.60.0] - 2026-11-10
- Modification : noms de session en français avec l'interface en français.
- Correction : page de retour OAuth et Vault coupée.

## [0.59.0] - 2026-11-10
- Ajout : `auth: oauth` sur une entrée `mcp`.
- Ajout : connecteur de template `mcp` et `mcp.call`.
- Ajout : `vault.login`.
- Correction : terminal fermé pendant une lecture à l'expiration d'une question.

## [0.58.0] - 2026-11-09
- Ajout : demande citée en tête du rapport.
- Ajout : niveau de raisonnement affiché après le modèle.

## [0.57.0] - 2026-11-05
- Ajout : `limits.confirm_timeout`.
- Modification : réponse « toujours » valable pour toutes les instances.
- Modification : tâche reprise limitée à son périmètre.
- Modification : analyse de lecture seule, `rke2`, `k3s`, `rpm -V`, `dnf`/`yum` en consultation.
- Modification : analyse de lecture seule, historiques de commandes soumis à question.
- Correction : question en attente bloquant la lecture des identifiants.

## [0.56.0] - 2026-11-05
- Modification : premier Ctrl-C conclut dans tous les modes avec plan.

## [0.55.0] - 2026-11-05
- Modification : analyse de lecture seule, `namei` et `date` en lecture.
- Correction : analyse de lecture seule, réglage de l'heure par `date` non détecté.

## [0.54.0] - 2026-11-05
- Ajout : mode CVE, `score` obligatoire dans `cve_advisory`.
- Modification : mode CVE, fiche affichée en colonnes.
- Modification : mode CVE, outils réduits pour la tâche des fiches.
- Modification : mode CVE, rappel d'enregistrer les fiches.

## [0.53.0] - 2026-11-04
- Ajout : `profiles[].reasoning_effort`.

## [0.52.0] - 2026-11-03
- Modification : analyse de lecture seule, `kubectl` et `oc` en consultation.

## [0.51.0] - 2026-11-03
- Modification : analyse de lecture seule, `sudo` transparent.
- Modification : motifs `commands` appliqués derrière `sudo` et dans `sh -c`.

## [0.50.0] - 2026-11-03
- Modification : mode CVE, `host_component` dans `cve_advisory`.
- Modification : mode CVE, statut d'un workload repris de ses hôtes pour un composant de l'hôte.
- Modification : mode CVE, ordre de signalement hôtes puis workloads exposés.
- Correction : mode CVE, conteneur déclaré sain pour une faille du noyau.

## [0.49.0] - 2026-11-03
- Ajout : `run --incident`, constats affichés à la fin de chaque tâche.
- Ajout : `results.json` écrit à la fin de chaque tâche.
- Modification : `evidence_read` compté comme progrès seulement sur des lignes nouvelles.
- Modification : `run --incident`, plan limité aux instances du tri.
- Modification : jeton HTTP saisi partagé par libellé et hôte.
- Modification : argument inconnu d'un outil refusé.
- Correction : `ssh_grep` sur un répertoire sans `recursive`.

## [0.48.0] - 2026-10-29
- Ajout : `exec_sudo` sur les connecteurs `ssh` et `shell`.
- Ajout : analyse de lecture seule, `findmnt` et `lsblk`.

## [0.47.2] - 2026-10-29
- Correction : tableau de progression, cadenas affiché par certains terminaux.

## [0.47.1] - 2026-10-29
- Correction : tableau de progression, copie laissée après une réponse.

## [0.47.0] - 2026-10-29
- Modification : `-t`, un seul avertissement pour les instances écartées.
- Correction : tableau de progression, écho des frappes.

## [0.46.1] - 2026-10-29
- Correction : tableau de progression limité à la hauteur du terminal.
- Correction : `session --synthesize` sur un tour CVE.

## [0.46.0] - 2026-10-27
- Ajout : `auth` sur la clé `shell` d'une instance.
- Modification : `label` du driver `shell` partagé entre instances.

## [0.45.0] - 2026-10-27
- Ajout : types de plateforme `compliance`.

## [0.44.0] - 2026-10-27
- Ajout : driver `shell`, option `then`.
- Ajout : driver `shell`, option `auth`.

## [0.43.1] - 2026-10-27
- Correction : tableau de progression, saisie affichée dans un cadre sous le tableau.

## [0.43.0] - 2026-10-27
- Modification : commande à autoriser affichée en jaune.

## [0.42.0] - 2026-10-27
- Modification : nom de session surligné.

## [0.41.2] - 2026-10-26
- Correction : connecteur `http`, séquences `%XX` réencodées dans le chemin.

## [0.41.1] - 2026-10-26
- Correction : `via`, chemin non encodé dans `%u`.
- Correction : aide de `-t` pour les projets.

## [0.41.0] - 2026-10-26
- Ajout : projets d'un client.

## [0.40.0] - 2026-10-26
- Ajout : `via`, option `headers: stdin`.
- Ajout : driver `shell`, `%s` dans `command`.

## [0.39.0] - 2026-10-26
- Ajout : analyse de lecture seule, `node -p` et `node -e` sur `process.versions`.
- Modification : couleurs de la fiche CVE et de l'activation d'une instance.

## [0.38.0] - 2026-10-26
- Ajout : `ssh.exec(prefix=[…])`.

## [0.37.0] - 2026-10-26
- Ajout : clé `shell` d'une instance.
- Ajout : option `via` du connecteur `http`.

## [0.36.0] - 2026-10-26
- Ajout : driver de connecteur `local`.
- Ajout : driver de connecteur `shell`.
- Ajout : analyse de lecture seule, `snap`, `flatpak`, `ldd`.
- Correction : mode CVE, commande de la fiche sans guillemets non reconnue.

## [0.35.0] - 2026-10-22
- Ajout : mode CVE, identifiants GHSA et compromissions sans identifiant.
- Ajout : analyse de lecture seule, `ss`, `netstat`, `lsof`, `systemctl`, `journalctl`, `ip` et autres.

## [0.34.0] - 2026-10-22
- Modification : historique raccourci selon le remplissage du contexte.
- Modification : mode CVE, tableau du rapport compact.

## [0.33.0] - 2026-10-22
- Modification : mode CVE, rappel de signaler les actifs.
- Modification : mode CVE, `commands` obligatoire dans `cve_advisory`.

## [0.32.0] - 2026-10-22
- Ajout : analyse de lecture seule des commandes au niveau `exec`.
- Ajout : mode CVE, commandes de détection de la fiche exécutées sans confirmation.
- Modification : mode CVE, ressource éphémère avant de conclure « indéterminé ».

## [0.31.0] - 2026-10-22
- Ajout : `run --cve`.
- Ajout : mode CVE, élévation d'accès sur autorisation.

## [0.30.0] - 2026-10-22
- Ajout : `access` dans le fichier d'un client.

## [0.29.0] - 2026-10-22
- Ajout : `run --access read|exec|create`.
- Ajout : templates, `commands`.
- Ajout : templates, outils `access = "exec"|"create"`, `ssh_exec`, `ssh.exec`.
- Ajout : templates, `levels` d'un connecteur `http` et `http.stream`.
- Ajout : templates, `sleep`.
- Ajout : `clotr templates test`, `access`, `confirm`, `questions`, `tracked`, `cleanup`.

## [0.28.0] - 2026-10-20
- Ajout : `ssh_paths` sur une instance.

## [0.27.0] - 2026-10-19
- Ajout : `auth.header` et `auth.scheme` sur un connecteur `http`.
- Ajout : `when` sur un connecteur.
- Ajout : `files` avec `/**` et `file.list`.

## [0.26.0] - 2026-10-19
- Ajout : `run --panic`.

## [0.25.0] - 2026-10-19
- Ajout : `--export docx|pdf` par serveur MCP.
- Ajout : `session -q` et `--plain`.

## [0.24.0] - 2026-10-16
- Ajout : `ui_language` et `--ui-lang`.
- Modification : `language` et `--lang` limités aux réponses et rapports.
- Modification : messages du moteur de templates en anglais par défaut.

## [0.23.0] - 2026-10-16
- Ajout : `cause_report` avec `status: clue`.

## [0.22.0] - 2026-10-16
- Ajout : audit, `queue_ms`, `headers_ms`, `first_chunk_ms`.
- Correction : relances non affichées.

## [0.21.1] - 2026-10-15
- Correction : premier Ctrl-C pendant la vérification des constats.

## [0.21.0] - 2026-10-15
- Ajout : `cause_report` avec `replaces`.

## [0.20.0] - 2026-10-14
- Ajout : `providers[].persistent_retry`.

## [0.19.0] - 2026-10-14
- Modification : sortie épuisée, pas de rappel du même modèle.
- Modification : audit, `max_tokens` dans `llm_call`.
- Correction : double point dans la ligne « Client ».

## [0.18.0] - 2026-10-14
- Ajout : `key_vault` sur le connecteur SSH.

## [0.17.0] - 2026-10-14
- Ajout : utilisateur lu dans le champ `username` du secret Vault.

## [0.16.0] - 2026-10-14
- Ajout : `vars` des clients.
- Ajout : section `vault` (`addr`, `namespace`).

## [0.15.1] - 2026-10-14
- Correction : `-t <client>` forçait les instances désactivées.

## [0.15.0] - 2026-10-14
- Ajout : fichiers `clients/<client>.yaml`.
- Modification : instances d'un autre client non proposées sur le seul nom du template.

## [0.14.0] - 2026-10-13
- Ajout : `ssh_paths` rendus avec les paramètres.
- Ajout : lecture des fichiers `.gz` par les outils SSH.

## [0.13.0] - 2026-10-13
- Ajout : outil `dns_resolve`.
- Ajout : outil de template `ssh_resolve`.
- Modification : `dns` nom d'instance réservé.
- Modification : SSH, hôte joint par son IP.

## [0.12.0] - 2026-10-13
- Ajout : avertissement quand `-t` écarte une instance citée.

## [0.11.0] - 2026-10-13
- Ajout : `run --incident` et `cause_report`.
- Modification : planner, découpage par périmètre disjoint.
- Modification : sous-agents, message d'erreur exact lu en premier.
- Modification : `cause` nom d'instance réservé.
- Correction : preuve tronquée comme la sortie envoyée au modèle.

## [0.10.0] - 2026-10-12
- Ajout : recherche web native `web_search.model` et `web_search.api`.
- Modification : `web` nom d'instance réservé.

## [0.9.1] - 2026-10-12
- Modification : bottles Homebrew.

## [0.9.0] - 2026-10-11
- Ajout : `when` sur les outils de template.
- Modification : constat sans preuve renvoyé à l'agent.
- Modification : appels d'outils au format harmony exécutés.
- Modification : dépendances entre tâches du même rôle retirées.
- Modification : mise en page imposée du rapport.
- Modification : rendu du rapport dans le terminal.

## [0.8.0] - 2026-10-11
- Ajout : `-x, --exclude`.
- Ajout : `--with-evidence`.
- Modification : `-t` et `-x` refusent un nom inconnu.
- Modification : `-t` active un serveur ou une instance `enabled: false`.

## [0.7.0] - 2026-10-11
- Ajout : `auth.password_vault` sur les connecteurs `http` et `ssh`.
- Ajout : `http.request` avec `tls` et `proxy`, module `yaml`.
- Ajout : `deny` sur le connecteur `http`.
- Ajout : `inst.requests()` avec `proxy` et `tls`.
- Suppression : outils Kubernetes intégrés et section `k8s`.

## [0.6.0] - 2026-10-11
- Ajout : `networks` sur une cible.
- Ajout : `auth` sur le connecteur `ssh`.
- Modification : `discover` exécuté hors ligne sans cache.
- Modification : instance forcée par `-t` reprise par `run -s`.

## [0.5.2] - 2026-10-11
- Modification : contextes k8s testés au premier appel.
- Correction : SSH, commande sans code de sortie relancée.
- Correction : sortie épuisée relancée à l'identique.

## [0.5.1] - 2026-10-11
- Modification : planner, pas de dépendance sur les cibles déjà listées.
- Correction : tableau de progression décalé en bas du terminal.

## [0.5.0] - 2026-10-11
- Ajout : `ssh_grep` avec `count`.
- Correction : terminal effacé au démarrage du tableau.

## [0.4.0] - 2026-10-10
- Ajout : `run --direct`.
- Ajout : `run --chat`.
- Ajout : `--max-agents`, `--max-tasks`, `--max-steps`.
- Ajout : rapport mis en forme dans le terminal.
- Modification : préparation en échec sans tour enregistré.
- Modification : `inventory` lu en cache sans activation.
- Modification : instance proposée seulement si la demande la mentionne, `keywords`.

## [0.3.0] - 2026-10-10
- Ajout : `evidence_read` avec `exclude`.
- Modification : instance activée au premier appel de ses outils.
- Modification : saisie des identifiants sur l'écran alternatif.
- Correction : nom d'outil suivi d'un jeton de format.
- Correction : Ctrl-C pendant la saisie des identifiants.

## [0.2.0] - 2026-10-10
- Ajout : Windows (amd64, arm64).

## [0.1.0] - 2026-10-10
- Ajout : agent CLI en lecture seule (planner, sous-agents, synthèse).
- Ajout : découverte des modèles, routage par rôle, politique souveraine, budget.
- Ajout : outils fichiers locaux, MCP, recherche web.
- Ajout : moteur de templates Starlark et `clotr templates test`.
- Ajout : sessions, mémoire partagée, preuves, vérification des constats.
- Ajout : binaires, paquets `.deb`/`.rpm`, formule Homebrew.
