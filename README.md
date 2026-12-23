# clotr

Agent CLI d'analyse d'infrastructure, en lecture seule par défaut, multi-modèles sur endpoints OpenAI-compatibles. Binaire Go statique.

## Installation

```sh
brew install agardenat/clotr/clotr
```

```sh
sudo apt install ./clotr_<version>_amd64.deb
```

```sh
sudo dnf install ./clotr-<version>-1.x86_64.rpm
```

Windows : `clotr.exe` de `clotr_<version>_windows_amd64.zip` dans le `PATH`.

Releases : `.deb`, `.rpm`, archives linux/darwin/windows (amd64, arm64), `SHA256SUMS`.

## Build

Go ≥ 1.27.

```sh
make build
```

```sh
make test
```

```sh
make cross
```

```sh
make dist
```

## Release

1. Ajouter la section `## [X.Y.Z] - AAAA-MM-JJ` dans [CHANGELOG.md](CHANGELOG.md).
2. Committer, tagger, pousser :

```sh
git tag vX.Y.Z
```

```sh
git push origin main vX.Y.Z
```

Le workflow `release` publie la release GitHub (notes = section du CHANGELOG) et met à jour le tap Homebrew (`HOMEBREW_TAP_TOKEN`).

## Configuration

`--config`, puis `$CLOTR_CONFIG`, puis `~/.config/clotr/config.yaml` (`%AppData%\clotr\config.yaml` sous Windows). Référence : [clotr.example.yaml](clotr.example.yaml).

- `providers`, `profiles`, `roles`, `routing` : endpoints, capacités des modèles, rôles, politique souveraine.
- `limits`, `catalog`, `audit`, `sessions` : limites d'exécution, cache, répertoires.
- `language`, `ui_language` : langue des rapports, langue de l'interface (`auto` : langue de la demande).
- `instances`, `params`, `templates` : cibles et paramètres par défaut.
- `clients/<client>.yaml` : instances d'un client, projets, `vars`, `params`, `tunnel`, `access`, `compliance`.
- `local/` : surcharge personnelle non versionnée ; invalide, ignorée et signalée pour la mise à jour de la configuration.
- `vault` : adresse, connexion OIDC, cache d'identifiants.
- `secrets` : sources de secrets globales, instances de templates `kind: secrets` chargées à chaque démarrage.
- `mcp` : serveurs MCP (stdio, HTTP, SSE, OAuth, passerelle `servers`) ; `interactive_only` : serveur coupé dans les runs sans terminal.
- `voice` : serveur de voix (`tts` : `api`, `url`, `command`, `voice`, `model`, `ready_timeout`, `idle_timeout` : arrêt du serveur lancé par clotr après inactivité, défaut 1 min), lecteur audio (`output`), prononciation (`pronounce`), serveur et prononciation par langue (`languages.<fr|en>`), prénom dit dans la salutation (`name`, sinon premier mot du nom complet du compte).
- `providers[].web_off_headers`, `web_off_params` : en-têtes et paramètres envoyés quand la recherche web du run est coupée ; `injection_header`, `injection_reasoning` : marqueur d'outil injecté par le fournisseur, audité (`provider_tool_injection`), signalé si le web est coupé.
- `exec_review` : modèle relecteur des commandes non reconnues (`model`, `timeout`, `api` : `chat` réponse JSON rédigée, `decisions` probabilités par question sur `path`, défaut `/decisions`, seuils `deny_above` 0.9, `allow_below` 0.1, `relevant_above` 0.5) ; `exec_review: off` par client.
- `web_search`, `report_export`, `diagram`, `report_models`, `tickets`, `cve`, `compliance`, `startup`, `min_version`.

## Commandes

| Commande | Effet |
|---|---|
| `clotr models` | catalogue et routage par rôle |
| `clotr tools` | outils disponibles |
| `clotr templates [nom]` | templates et instances chargés |
| `clotr templates test <nom>` | tests Starlark d'un template |
| `clotr plan "<demande>"` | plan sans exécution |
| `clotr run "<demande>"` | plan, sous-agents, rapport |
| `clotr run -s <session\|last> "<demande>"` | nouveau tour d'une session |
| `clotr cve <CVE\|GHSA>… [--force] [--json]` | fiche CVE seule, sources officielles et cache partagé avec `run --cve`, `--force` la rédige de nouveau |
| `clotr sessions` | liste des sessions |
| `clotr sessions commands [--all]` | commandes soumises à l'utilisateur dans les audits, rejouées avec l'analyse de lecture seule et les templates actuels |
| `clotr session <nom\|last>` | rapport d'un tour, `--evidence`, `--synthesize`, `--export`, `--json` et `--progress-json` avec `--synthesize` |
| `clotr export <fichier.md\|->` | Markdown vers `.docx` ou `.pdf`, `--mode` pour le type de document (libellé et couverture du template), `--label` pour un autre libellé |
| `clotr sync` | exécution des templates de démarrage |
| `clotr secrets test <ref>` | lecture d'une référence de secret, longueur et compte déduit, jamais la valeur |
| `clotr clients [--json]` | clients de la configuration avec leurs projets et libellés |
| `clotr voice check [texte]` | démarrage du serveur de voix si besoin, phrase dite, délai avant le premier son |
| `clotr secrets check [cible…]` | résolution sans saisie des identifiants de Vault, des sources, tunnels et instances des cibles, code retour 1 si une saisie serait nécessaire |

## Options de `run`

| Option | Effet |
|---|---|
| `-t`, `-x` | inclusion, exclusion de groupes d'outils, instances, clients, projets |
| `-m role=provider/model` | modèle forcé pour un rôle |
| `--sovereign any\|prefer\|require`, `--confidential` | politique souveraine |
| `--access read\|exec\|create` | niveau d'accès |
| `--pending` | avec `-s`, validation et exécution des commandes mises en attente par un run sans terminal, rapport mis à jour |
| `--lang`, `--ui-lang` | langue du rapport, de l'interface (`auto` : langue de la demande) |
| `--web yes\|no` | recherche web |
| `-o`, `--json`, `--raw`, `-q`, `--plain` | sortie et progression |
| `--progress-json` | progression en JSON Lines sur stderr, un objet par événement |
| `--with-evidence` | preuves citées dans le rapport et annexées en entier (aucune preuve par défaut) |
| `--export docx\|pdf`, `--export-template` | export du rapport |
| `--direct[=<rôle>]` | réponse par un seul agent |
| `--chat` | conversation plein écran |
| `--speak` (`--parle`) | annonce de la demande, pistes d'incident et résumé de la réponse dits à voix haute |
| `--incident`, `--panic` | investigation d'incident, journal en direct |
| `--change` (`--demande`) | demande de changement |
| `--upgrade` (`--modop`) | mode opératoire de mise à jour |
| `--watch` (`--suivi`), `--watch-for`, `--watch-every` | suivi en direct, minuté par `--watch-for` ou par une durée dans la demande |
| `--minutes` (`--cr`) | compte rendu de réunion |
| `--cve[="<sujet>"]` | exposition à des CVE, GHSA ou compromissions ; chaque instance désignée par la demande, sinon proposée, dont les plateformes recoupent celles de la fiche est vérifiée ; paquet de distribution comparé à la version corrigée de sa distribution ; exposition déduite du point d'entrée (actif, inactif, non mesuré) et de son accès (public, restreint) |
| `--dat iac\|drift\|clean` | document d'architecture technique |
| `--diagram iac\|drift\|clean` | schéma d'architecture |
| `--ticket [id]` | ticket de la demande |
| `--max-agents`, `--max-tasks`, `--max-steps` | limites du run |

## Fonctions

### Exécution

- Catalogue des modèles par `GET /models`, capacités par profils ou `/model/info` LiteLLM, cache.
- Routage par rôle (`tier`, outils, contexte), poids et priorité, chaîne de fallback.
- Politique souveraine `any`, `prefer`, `require`.
- Planner en tâches JSON avec dépendances, sous-agents concurrents, synthèse Markdown.
- Arrêt d'une tâche sur absence de progression (`stall_steps`), `max_steps` en plafond.
- Contrôle des preuves dans les réponses, vérification des constats CRITIQUE et MAJEUR.
- Relances sur 408/425/429/5xx, `persistent_retry`, `max_requests_per_minute` partagé sur le poste, plafonné par la plus basse des limites `x-ratelimit-*-limit-requests` renvoyées par le fournisseur ; serveurs MCP hébergés sur l'hôte d'un fournisseur soumis à la même limite.
- `reasoning_effort` par rôle et par modèle, abaissé si la sortie est épuisée.
- Streaming SSE, `idle_timeout`, `request_timeout`.
- Budget par provider (`/key/info` LiteLLM), coût par run.
- Historique des agents raccourci selon le contexte.
- Premier Ctrl-C : conclusion ; second : interruption.

### Sessions et preuves

- Session par `run` avec tours, mémoire, rapport, plan, résultats, audit.
- Nom de session `<client>-<mot>-<adjectif>-<nom>`.
- Sortie complète de chaque outil archivée en preuve (`E001`…), citée dans le rapport.
- `evidence_read`, `evidence_search` sur les preuves de tous les tours.
- Mémoire partagée `memory_write`, `memory_search`.
- Rapports nommés `<PROJET>_<CLIENT>_CVE-…_<AAAAMMJJ>` (idem `DAT`, `DIAGRAM`, `CR`), projet(s) du périmètre en tête du titre du document.
- Audit JSONL par tour.

### Modes

- Incident : tri `t0`, `cause_report` en direct, modèle `incident`.
- Panique : incident avec journal des preuves et constats.
- Demande de changement : état actuel, source IaC, modèle `change`.
- Mise à jour : documentation de l'éditeur, prérequis mesurés, modèle `upgrade`.
- Suivi : sources déclarées par `watch_source`, capture lancée sur Entrée une fois les sources prêtes (immédiate sans terminal), capture sans modèle, modèle `watch`.
- Relevés système : sondes `system`, `cpu`, `memory`, `disk`, `network`, `connections`, attribution de l'iowait.
- Compte rendu de réunion : court, par sujet, suivi des actions (responsable, échéance), modèle `minutes`.
- CVE : fiches depuis les sources officielles (CVE.org, NVD, CISA KEV, EPSS, GitHub, distributions, Microsoft MSRC pour les CVE de CNA Microsoft) et analyses citées par leurs références, lues pour les indicateurs de compromission, cache des fiches (établi aussi par `clotr cve` sur les distributions de tous les clients), `cve_report` par actif, récapitulatif des positifs (.md, et document client au format de `--export`).
- DAT et schéma : plan fixe par instance, variantes `iac`, `drift`, `clean`, rendu drawio et PNG.
- Réponse directe : un agent, sans planner.
- Conversation : écran plein terminal, un tour par échange.
- Tickets : ticket de la demande, tickets liés, commentaire interne.

### Voix

- `--speak` : demande reformulée au démarrage par le modèle le plus rapide du catalogue (salutation par le prénom au premier échange du jour), pistes d'incident reformulées, résumé de la réponse en fin de run ou dès sa rédaction, à la deuxième personne du singulier.
- Résumé oral rédigé par le modèle en tête de sa réponse (bloc `<oral>`), retiré du rapport, enregistré dans `oral.txt` du tour ; à défaut, premier paragraphe du rapport.
- Phrases dites l'une après l'autre ; pistes non encore dites abandonnées à l'arrivée du résumé ; `s` coupe la voix dans `--chat`.
- Serveur de voix choisi selon la langue du rapport (`languages.<langue>`, sinon `tts`) ; Pocket TTS ou API `/v1/audio/speech`, démarré par `voice.tts.command` (`${CLOTR_CONFIG_DIR}` : répertoire de la configuration) quand son adresse ne répond pas, relancé s'il s'arrête, arrêté en fin de run ; audio lu en flux par `aplay` ou `paplay`, sur fichier par `pw-play`, `afplay` (macOS) ou PowerShell (Windows), ou par `voice.output`.
- Texte dit sans Markdown, preuves, liens ni listes ; nombres, heures et pourcentages écrits en toutes lettres en français ; prononciation par `voice.pronounce` (`clotr` → « Clotair » par défaut) ; en français, liste fournie d'acronymes dits comme des mots et d'anglicismes du cloud, de l'infrastructure, de la data et des outils (RAM, JSON, SaaS, cluster, backup, load balancer, Prometheus, Cloudera…), complétée ou remplacée par `voice.pronounce`.
- Sigles en majuscules (jusqu'à 5 lettres, sauf YARN, RAM, NAT, RAID, JSON, YAML, SAML) épelés ; noms d'hôtes et identifiants : morceaux courts ou imprononçables épelés, chiffres lus en nombres (au-delà de 6 chiffres, par tranches de 3) ; noms de clients courts ou imprononçables épelés, les autres lus comme des mots ; unités collées développées en français (`30s`, `200ms`, `5Go`, `14h30`) ; `voice.pronounce` appliqué avant.
- Session confidentielle : serveur de voix sur le poste exigé.

### Templates

- Cible décrite en YAML et Starlark, chargée depuis `templates.dir`.
- Connecteurs `http`, `ssh`, `local`, `shell`, `mcp`, `winrm`, `browser`.
- `sovereign: true` sur un connecteur `mcp` ou `http` : template de document ou de schéma utilisable en session confidentielle.
- Primitives `http`, `ssh`, `mcp`, `jq`, `vault`, `crypto`, `file`, `drawio`, `parallel`, `sleep`, `notice` (ligne affichée pendant le run).
- Outils génériques `ssh_list`, `ssh_read`, `ssh_tail`, `ssh_grep`, `ssh_disk`, `ssh_resolve`, `log_stats`, `ssh_exec`.
- `ssh.powershell(host, script, prefix=[…])` : script PowerShell en clair sur un hôte Windows (OpenSSH, shell PowerShell par défaut) ou par une commande de rebond (`prefix`) ; analyse de lecture seule des pipelines de consultation (`Get-*` hors comptes et secrets, `Select-Object`, `Where-Object` sans bloc, `reg query`, `sc.exe query`…), le reste confirmé.
- `winrm.powershell(host, script)` : même script par WinRM (connecteur `winrm`, curl sur un hôte de rebond, Kerberos ou NTLM).
- `browser.read(url)` : page rendue par Chrome sans fenêtre (connecteur `browser`, domaines `allow`, connexion par formulaire avec le compte de `auth`).
- Outils `kind: mcp` publiés depuis un serveur MCP.
- Activation d'une instance au premier appel, proposée seulement si la demande la cite.
- Identifiants par variable, Vault ou saisie, demandés avant les tâches.
- Hôte SSH d'une cible : `attrs` `ssh_user`, `ssh_port`, `ssh_key_vault`, `ssh_key_field`, `password_vault`, `password_env` à la place de ceux de la cible et du connecteur.
- `checklist`, `modes`, `keywords`, `companions`, `hints`, `min_version`, `architecture`.
- Kinds `startup` (`git.sync`), `tickets`, `secrets`, `document`, `diagram`.
- `platforms` : systèmes analysés par le template, repris par client dans `clotr clients --json` ; `platforms` d'une instance prioritaire sur celui du template.
- Tests sans réseau par `clotr templates test`.

### Accès

- Niveaux `read`, `exec`, `create` par client ou par `--access`.
- `exec` : motifs `commands`, analyse de lecture seule, confirmation sur le terminal.
- `exec_review` : après l'analyse de lecture seule, avis du modèle relecteur (`allow` exécute, `deny` refuse, `ask` garde la question ou la mise en attente) ; `commands.deny` et niveau d'accès inchangés, repli sur la question en cas d'erreur, fournisseur souverain exigé pour les données confidentielles.
- Sans terminal : commande non reconnue mise en attente (`pending.json`, section du rapport), reprise par `run -s <session> --pending`.
- `create` : ressources éphémères suivies et supprimées en fin de tour.
- `ssh_paths` autorisés et interdits, valeurs sensibles masquées.
- `known_hosts` propre à clotr, `accept-new`, `accept-changed`, `strict`, `insecure`.
- Tunnel SSH par client ou projet avec proxy SOCKS5 local.

### Intégrité

- Activée par `/etc/clotr/allowed_signers` (format `ssh-keygen` allowed signers), fichier et répertoires parents à root, non modifiables par le groupe ni les autres ; binaires de release, Linux et macOS.
- Clés matérielles seulement (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`), présence exigée, options `namespaces` et `verify-required`.
- Templates, modules Starlark, ressources de document, tests de template et configuration partagée lus seulement s'ils sont identiques au HEAD de leur clone, commit signé par une clé de `allowed_signers` ; sinon arrêt.
- Signature et objets git vérifiés par clotr, sans `git verify-commit` ni configuration git de l'utilisateur.
- Exécutable clotr et répertoires parents à root exigés sous Linux ; sous macOS (Homebrew), avertissement, templates et configuration contrôlés, exécutable non contrôlé.
- Surcharge `local/` limitée à `language`, `ui_language`, `params`, `secrets`, `instances` (`name`, `template`, `enabled`, `params`, `describes`, `platforms`, `shell.auth` : `user`, `user_env`, `user_vault`, `password_env`, `password_vault`), `mcp` (`name`, `enabled`, `servers` : `alias`, `name`, `enabled`, `auth`), `providers` (`name`, `max_requests_per_minute`, sans `!remove`), `voice` (`pronounce`, `name`, `tts.voice`, `languages.<langue>` : `pronounce`, `tts.voice`) ; client : `label`, `aliases`, `context`, `vars`, `params`, `cve_sources`, `instances`, `projects`.
- `clotr templates test --dir` exempté (réseau, Vault, environnement et fichiers simulés).

### Secrets et authentification

- Vault KV v1/v2 avec la configuration du poste, connexion OIDC au démarrage.
- Identifiants saisis conservés dans `cubbyhole/`.
- Références `<source>:<ref>` vers une source de la section `secrets` dans tout champ `*_vault`.
- `user_vault` : compte lu dans une référence, à côté de `password_vault`.
- `${VAR}` dans un champ `*_vault` : remplacé par la variable d'environnement, valeur `<id>[#<champ>]` ; variable absente ou valeur invalide : référence ignorée (variable `*_env` puis saisie), variable manquante indiquée par `clotr secrets check`.
- Clé SSH `key_vault` : champ `#champ` de la référence, sinon `key_field` du connecteur ou du tunnel, sinon `private_key`.
- `auth.oauth2` client credentials ou password sur les connecteurs `http`.
- `proxy_auth` : proxy authentifié sur les connecteurs `http`.
- OAuth des serveurs MCP avec enregistrement dynamique.
- Sans terminal ou en arrière-plan : aucune saisie ni connexion par navigateur, échec immédiat.

### Autres

- Recherche web par serveur MCP ou modèle à recherche native, politique par client.
- `dns_resolve` depuis le poste.
- Export `.docx`/`.pdf` par template `kind: document` et LibreOffice.
- Types de plateforme confidentiels (`compliance`).
- Interface en français ou en anglais, ou dans la langue de la demande (`internal/i18n`).
- Rapport mis en forme dans le terminal (glamour).

## Limites

- Pas d'anonymisation avant envoi à un modèle non souverain (`Boundary` = `Passthrough`).
- Mémoire partagée limitée à une session.
- Tâches non relancées après un échec.
- SSH : clés avec passphrase et agent SSH non supportés.
- Intégrité : pas de contrôle sous Windows ; retour à un commit signé plus ancien non détecté ; alias ou `PATH` du shell vers un autre exécutable hors de portée.
