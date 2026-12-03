# Log Splicer — découpe logique des logs SquashTM

Une **application** (fenêtre dédiée, rien à installer) dans laquelle on charge un ou plusieurs fichiers de logs
d'instance SquashTM ; chaque analyse produit un **rapport** interactif (exportable en **HTML autonome** : un seul
fichier, aucune dépendance réseau, à joindre à un ticket si besoin) qui :

- **regroupe les erreurs par cause** (exception racine ou message normalisé) et par **catégorie** (Synchro Jira,
  Bugtracker Azure DevOps, OAuth2, base de données…) ;
- reconstitue les **chaînes d'erreurs d'un même thread** (ex. 3 `ERROR` successifs pour la même exception =
  1 incident), avec le **contexte** du thread juste avant/après, l'URI / utilisateur / IP de la requête (MDC) et la
  **pile d'appels dédupliquée** ;
- **isole le bruit** (INFO, warnings connus, tâches périodiques, logs de démarrage) dans un onglet à part, agrégé par
  modèle de message — sans jamais le mélanger aux erreurs ;
- repère les **démarrages** de l'application (durée, version Java, profils) et dit si une erreur a eu lieu pendant le
  démarrage ;
- détecte les erreurs **périodiques** (« toutes les ~48 s » : une tâche planifiée qui échoue en boucle).

Python 3.8+ suffit, **aucune bibliothèque à installer**.

## Utilisation

### Application (recommandé)

Double-clic sur **`LogSplicer.bat`** (ou `python splice.py` sans argument) : l'application s'ouvre dans une fenêtre
dédiée (Edge/Chrome en mode « app », sinon le navigateur par défaut).

1. **Déposez** vos fichiers de logs dans la fenêtre — ou **Choisir des fichiers…** (fenêtre Windows : le fichier est lu
   sur place, sans copie, pratique pour les gros logs). `.log`, `.txt`, `.gz`, `.zip` ; plusieurs fichiers possibles
   (logs en rotation) : ils sont classés par date de modification, réordonnables avec ↑ ↓.
2. *Options d'analyse* (facultatif) : nom de l'analyse, **mots-clés à suivre** et **suivi automatique des loggers**
   (voir plus bas), écart max d'une chaîne d'erreurs, historique du thread, période *depuis / jusqu'à*… Elles sont
   mémorisées (sauf les mots-clés, propres à chaque analyse).
3. **Analyser** : barre de progression avec bouton *Annuler*, puis le rapport s'affiche.
4. **Analyses récentes** : chaque analyse est conservée (compressée) et se rouvre en un clic, sans relire le log ;
   **Renommer** (dans la liste, ou dans la barre du rapport) change son nom sans toucher à l'analyse ni au log ;
   **Exporter…** produit le rapport HTML autonome à joindre à un ticket, avec une option
   **Anonymiser le contenu avant l'export** (voir plus bas).
   Le **nom du fichier** d'export est modifiable dans la fenêtre ; il est proposé à partir du nom de l'analyse
   (sans l'extension `.log`, avec `-anonymise` en plus si l'anonymisation est cochée). Dans Edge et Chrome, une fenêtre
   **« Enregistrer sous »** s'ouvre ensuite pour choisir **le dossier** (le dernier utilisé est retenu) et ajuster encore le nom ;
   annuler cette fenêtre n'exporte rien. Les autres navigateurs téléchargent directement dans leur dossier habituel. Pour un
   dossier pour IA, le dossier racine du zip reprend le nom retenu.
5. **Règles…** (en haut) : éditeur des règles personnalisées (catégories, bruit, évènements notables), avec un
   exemple et la consultation des règles par défaut. Elles s'appliquent aux **prochaines** analyses.
6. **Quitter** arrête le serveur local ; fermer la fenêtre l'arrête aussi au bout de quelques secondes.

Glisser-déposer un fichier de logs **sur `LogSplicer.bat`** ouvre l'application et lance l'analyse immédiatement
(`python splice.py --gui fichier.log` fait pareil). Si l'application est déjà ouverte, une nouvelle fenêtre s'ouvre
sur la même instance.

**Où sont les données ?** `%LOCALAPPDATA%\LogSplicer\` : `analyses\` (résultats), `rules.json` (vos règles),
`muted.json` (groupes marqués comme bruit), `anon.json` (dernières options d'anonymisation, termes compris),
`app.log` (erreurs internes). Les fichiers envoyés par glisser-déposer
sont copiés dans `uploads\` le temps de l'analyse puis supprimés ; vos fichiers d'origine ne sont jamais modifiés.
Supprimer une analyse dans l'application ne touche pas au log d'origine.

**Sécurité** : le serveur n'écoute que sur `127.0.0.1` (jamais sur le réseau), refuse tout en-tête `Host`
inattendu (anti DNS-rebinding) et exige un jeton aléatoire, régénéré à chaque lancement, sur toutes les routes d'API.
Les logs clients restent sur le poste : aucune donnée n'est envoyée à l'extérieur.

### Ligne de commande (scripts, automatisation)

```powershell
python splice.py squash-tm.log                 # génère squash-tm.splice.html et l'ouvre dans le navigateur
python splice.py squash-tm.log --no-open -o rapport.html
python splice.py logs\squash-tm.log* --since "2026-12-02 10:00" --until "2026-12-02 11:30"
python splice.py archive.zip                   # .gz et .zip acceptés ; plusieurs fichiers = lus dans l'ordre (jokers : par date)
python splice.py --gui                         # ouvre l'application (idem sans argument) ; --port N, --data-dir DOSSIER
python splice.py squash-tm.log --anonymize --anon-term "Acme" --anon-term "Projet Phoenix" --anon-map table.json
                                               # rapport anonymisé : squash-tm.anonymise.splice.html (+ table de correspondance)
python splice.py squash-tm.log --anonymize --tree arbo.zip --ticket ticket.txt --no-open
                                               # + « dossier pour IA » (zip arborescent, voir plus bas) avec le ticket anonymisé
python splice.py squash-tm.log --track ai-test-case-generation --track "re:timeout|timed out" --tree arbo.zip
                                               # suit un mot-clé (ou une regex « re:… ») à tous les niveaux, avec son thread et ses dates
```

Avec des fichiers et sans `--gui`, c'est le mode ligne de commande (rapport HTML autonome à côté du log).

Options utiles : `--gap SEC` (écart max entre deux erreurs d'un thread pour former une chaîne, 2 s),
`--history MIN` / `--history-events N` (jusqu'où remonter dans l'historique du thread avant une erreur : 15 min /
30 évènements), `--context SEC` (contexte après l'erreur, 3 s), `--max-incidents N` (occurrences détaillées par
groupe, 20 + les 5 dernières), `--rules fichier.json`, `--json brut.json`, `--format`/`--encoding` pour forcer la
détection, `--no-auto-track` (pas de suivi automatique des loggers : le fichier n'est lu qu'une fois).

Le fichier est lu **en flux** : pas de limite de taille en mémoire (≈ 7 Mo/s ; 45 Mo en ~7 s).

## Lire le rapport

| Zone | Rôle |
|---|---|
| Chronologie | Erreurs et warnings dans le temps, démarrages (`↻n`). **Glisser** pour limiter tout le rapport à une période, un clic réinitialise. |
| Filtres (gauche) | Recherche (`mot`, `-exclu`), niveau, catégorie, type de cause (DNS, timeout, auth, SSL, BDD…), démarrage. Raccourci `/` pour chercher. |
| Onglet **Problèmes** | Groupes triés par gravité/fréquence, rangés par catégorie. Un clic déplie : chaîne d'exceptions, « se manifeste par », threads, URI, utilisateurs, IP, puis les incidents (contexte + piles). Boutons *Copier le résumé (Markdown)* et *Copier cet incident* pour un ticket. |
| Onglet **Bruit** | Démarrage / tâches périodiques / autres, + les groupes que vous avez masqués. |
| Onglet **Démarrages & évènements** | Tableau des redémarrages (cliquer = filtrer) et évènements INFO notables (échecs d'authentification, arrêts…), plus les lignes des **mots-clés suivis** (type `Suivi : …`). |

**Marquer comme bruit** : sur un groupe, le déplace dans l'onglet Bruit. C'est mémorisé et réappliqué aux analyses
suivantes, d'un client à l'autre (dans l'application : `muted.json` ; dans un rapport HTML exporté ouvert seul :
`localStorage` du navigateur).

Les numéros `L1234` renvoient à la ligne du fichier d'origine (`grep`/éditeur).

### Remonter à l'appel qui a déclenché une erreur (timeouts…)

Dans un incident, **« Historique du thread avant l'erreur »** liste les évènements précédents du même thread (tous
niveaux, avec le décalage `−60 s`), les 6 derniers d'abord, puis *Remonter plus loin*. En plus :

- **Requête d'origine** : si le MDC porte l'URI/session de la requête, le rapport retrouve le **début de son activité**
  dans le log et affiche le délai jusqu'à l'erreur (`⏱ 60 s depuis la requête`). Un même thread enchaîne souvent
  plusieurs appels avec la même URI et la même session (l'utilisateur relance la même action) : le délai est donc
  compté depuis la **dernière série de traces** (sans silence de plus de 30 s entre deux traces ; les erreurs précédentes
  de la même requête sont ignorées). Si la même URI/session se retrouve plus haut dans le thread, c'est indiqué à part
  (« probablement un appel précédent »), sans fausser le délai principal. Au niveau du groupe, « Délai requête →
  erreur » : un délai constant d'une occurrence à l'autre évoque un timeout.
- **Timeout annoncé** : quand le message donne la durée (`20,000 milliseconds timeout`), l'heure probable de l'appel
  est calculée (heure de l'erreur − timeout).
- Si la requête n'a rien logué à son démarrage, seule la fin du fil est visible : l'historique indique alors de quand
  date le dernier évènement du thread avant l'erreur (borne haute de l'appel).

## Anonymiser avant d'exporter

Dans l'application : **Exporter…** → case *Anonymiser le contenu avant l'export*. En ligne de commande :
`--anonymize` (+ `--anon-categories ips,users`, `--anon-term TERME`, `--anon-terms-file FICHIER`, `--anon-map FICHIER`).
Seule la **copie exportée** est anonymisée : le rapport affiché dans l'application reste intact. Le fichier exporté
porte un bandeau « Rapport anonymisé ». **Attention au nom du fichier** : l'application le propose à partir du nom de
l'analyse, qui n'est pas anonymisé (c'est vous qui l'avez saisi) ; un avertissement s'affiche quand l'anonymisation est
cochée, à vous de le modifier s'il cite le client. Sans nom fourni (appel direct à l'API), le nom reste neutre
(`rapport-anonymise-AAAAMMJJ.splice.html`, jamais le titre de l'analyse).

| Catégorie (cochable) | Ce qui est masqué | Remplacé par |
|---|---|---|
| Secrets | `password=`, `token=`, clés d'API, JWT, `Authorization: Bearer …`, `session=` / `JSESSIONID`, `user:mdp@` dans une URL | `***` |
| Adresses e-mail | toutes ; le `prenom.nom@…` révèle aussi le nom « Prénom Nom » écrit en clair ailleurs | `email-1@anonyme.invalid` |
| Adresses IP | IPv4 / IPv6 (sauf `127.0.0.1`, `0.0.0.0`, `::1` ; `Java 25.0.5.1`, `tm-1.2.0.34-1`… ne sont pas des IP) | `IP-1` |
| Noms d'hôtes et domaines | hôtes d'URL, `UnknownHostException: x`, `Connect to x`, `*.atlassian.net`… ; sites publics conservés (atlassian.com, github.com, jooq.org, azure.com…) | `HOST-1` |
| Utilisateurs et chemins | `user=`, `User: x`, « for user 'x' », `C:\Users\x`, `/home/x`, auteurs Liquibase (`admin`, `anonymous`, `system`… conservés) | `USER-1` |
| Noms d'instances, serveurs, projets | valeur entre quotes après `server`, `instance`, `project`, `organization`…, organisation Azure DevOps | `NOM-1` |
| Paramètres d'URL | la valeur de chaque `?clé=valeur` (la clé reste) | `?id=…` |
| Noms de fichiers de logs | `client-prod.log` | `log-1.log` |
| **Termes supplémentaires** | ce que vous saisissez (client, instance, projets…), insensible à la casse, même à l'intérieur d'un mot | `TERME-1` |

Les remplacements sont **cohérents** : un même original donne partout le même pseudonyme, donc les regroupements, les
chaînes d'erreurs et les statistiques du rapport restent exacts. Une entité repérée par son contexte (un utilisateur dans
`user=bob`, un serveur entre quotes…) est ensuite remplacée **partout** où elle apparaît. *Aperçu des remplacements* montre
les comptes par catégorie avant d'exporter ; *Table de correspondance…* télécharge le JSON « original → pseudonyme » pour
retrouver qui est `USER-3` quand le client répond — **à garder en interne, il contient les valeurs d'origine**.

**Limites — relisez toujours le rapport avant de l'envoyer.** L'anonymisation est automatique : elle ne devine pas un nom
propre au milieu d'une phrase (sauf via l'e-mail ou un terme saisi), ni les clés de projet Jira (`PROJ-123`), ni les noms de
packages ou de classes propres au client, ni les identifiants métier dans les messages ; ajoutez-les dans *Termes
supplémentaires*. Les mots génériques (`admin`, `system`…) ne sont pas masqués.

### Boutons « Copier » (résumé de groupe, incident)

Dans l'application, l'interrupteur **Copie anonymisée** (barre du haut du rapport, **coché par défaut**) fait passer le
texte copié par le même moteur que l'export, avec **les mêmes pseudonymes** : ce que vous collez dans un ticket ou un message
(`USER-1`, `HOST-2`…) correspond au rapport exporté et à la table de correspondance. Il utilise les catégories et les termes
mémorisés (via *Aperçu*, *Exporter* ou *Enregistrer les réglages* dans « Exporter… »). Le bouton affiche « Copié (anonymisé) ✓ » ;
si l'anonymisation échoue, **rien n'est copié** (jamais le texte d'origine par défaut). Décocher l'interrupteur copie le texte
brut, avec un avertissement. Un texte **sélectionné à la souris** puis copié (Ctrl+C) n'est pas concerné : il reste tel qu'affiché.

## Dossier pour IA (zip arborescent)

Au lieu du rapport HTML, **Exporter…** → *Dossier pour IA (zip)* produit une arborescence de petits fichiers Markdown
qu'une IA (ou une personne) parcourt pour retrouver elle-même les éléments utiles à un ticket **sans lire tout le log** :
elle lit `INDEX.md`, n'ouvre que le dossier du groupe qui correspond au symptôme, puis un ou deux incidents. En ligne de
commande : `--tree dossier.zip` (+ `--ticket ticket.txt`, et les options d'anonymisation).

```
INDEX.md                       point d'entrée : mode d'emploi pour l'IA, conventions, une ligne par groupe d'erreurs
TICKET.md                      (facultatif) le texte du ticket, anonymisé avec les mêmes pseudonymes que les logs
runs.md                        démarrages/arrêts, versions Java, profils, groupes observés par démarrage
timeline.md                    pics d'ERROR et de WARN dans le temps, groupes actifs à chaque créneau
threads.md                     familles de threads + chronologie des incidents thread par thread
entities.md                    URL, utilisateurs, clients → groupes où ils apparaissent
noise.md                       ce qui a été écarté comme bruit (garde-fou : « ça n'existe pas » → vérifier ici)
noise-rare.md                  messages de bruit rares (≤ 20 occurrences) avec leurs dates, thread et ligne
notable.md                     évènements INFO notables (échecs d'authentification, arrêts…) datés, s'il y en a
tracked/<NN-mot-clé>.md        un fichier par mot-clé suivi (voir plus bas), s'il y en a
errors/<NN-catégorie>/<gN-cause>/summary.md          fiche du groupe : période, périodicité, threads, URL, chaîne d'exceptions…
errors/<NN-catégorie>/<gN-cause>/incident-<n>.md     un incident : historique du thread AVANT l'erreur, évènements, piles
stacks/<id>.txt                piles d'appels (une seule fois chacune) ; les longues suites de frames de framework y sont repliées
stacks-full/<id>.txt           la même pile en version complète, quand un repli a eu lieu
```

Dans `stacks/`, l'infrastructure est repliée : tout ce qui se trouve **sous la première frame de contrôleur**
(`…Controller`, donc filtres web, Spring MVC, Tomcat, y compris les filtres de l'application) devient une ligne
(`… 168 frames sous le contrôleur repliées`), et ailleurs les suites d'au moins 4 frames Spring, JDK, Hibernate… aussi
(`… 18 frames de framework repliées (Spring, JDK)`). Sont toujours gardés : l'en-tête de l'exception, chaque `Caused by`,
les frames applicatives au-dessus du contrôleur et les 3 premières frames de chaque exception (là où elle est levée,
souvent dans le JDK ou une bibliothèque HTTP). Si l'exception naît dans un filtre, il n'y a pas de contrôleur dans la pile
et seuls les repliements de frames de framework s'appliquent. Sur un vrai log, les piles passent de 22 % à 11 % du poids
du zip.

Chaque `incident-<n>.md` se termine par **« Voir aussi »** : les autres incidents du même thread dans les ± 5 s, avec
l'écart signé et le chemin du fichier. Une même panne qui sort sous deux causes (par exemple un incident d'appel
distant et celui du client HTTP qui l'a subi) se retrouve ainsi sans parcourir `threads.md`.

Chaque fichier est court et autonome (la médiane fait ~1 Ko), les chemins sont ASCII et courts (limite Windows de 260
caractères), les heures et numéros de ligne (`L13172`) sont ceux du log d'origine pour que les conclusions restent
vérifiables. Le texte du ticket, s'il est fourni, passe par **le même anonymiseur** que les logs : un utilisateur ou une IP
cités dans le ticket gardent le même pseudonyme dans les fichiers. La **table de correspondance n'est jamais incluse** dans
le zip. Le nom du zip et du dossier racine suivent le nom choisi dans la fenêtre d'export (voir l'avertissement ci-dessus pour
un export anonymisé) ; sans nom fourni, ils sont neutres quand l'export est anonymisé (`log-splicer-anonymise-AAAAMMJJ`).

Utilisation avec un agent qui a accès aux fichiers (Claude Code, Cowork…) : décompresser, ouvrir le dossier, lui donner le
ticket et lui demander de **commencer par `INDEX.md`**. Sans accès aux fichiers (simple chat), `INDEX.md` suffit déjà pour
un premier tri, et on peut coller un `summary.md` ou un `incident-<n>.md` à la demande.

Limites : comme pour le rapport, seuls les premiers et derniers incidents d'un groupe ont leur fichier (les autres sont
comptés, avec leurs pics horaires) ; une pile de plus de 100 000 caractères est tronquée ; l'IA ne voit pas le log brut,
donc une trace classée « bruit » n'est visible que dans `noise.md` / `noise-rare.md` (qui ne gardent que les 20
premières occurrences datées de chaque message) ou, si vous l'avez demandée, dans `tracked/`. **Envoyer ces fichiers à
un service d'IA externe reste une décision à prendre au regard des règles du client** : l'export non anonymisé est
signalé par un avertissement.

### Suivre des mots-clés (durées d'appel, timeouts)

Les lignes INFO d'un appel et de sa réponse sont du bruit pour le découpage : elles n'apparaissent donc pas dans les
incidents, et une durée d'appel est introuvable. Pour la retrouver, indiquez des **mots-clés à suivre** à l'analyse
(zone *Options d'analyse* de l'application, un par ligne ; ou `--track MOT`, répétable). Texte simple sans tenir compte de
la casse, ou `re:motif` pour une expression régulière (20 mots-clés max). Le mot-clé est cherché dans le logger, le
message et le contexte (MDC) de **toutes les lignes, tous niveaux**. Pour chacun :

- les lignes datées (heure, niveau, thread, ligne du fichier, message) rejoignent l'onglet *Démarrages & évènements* du
  rapport (type `Suivi : …`) et, dans le dossier pour IA, `tracked/<NN-mot-clé>.md` ; quand le message est suivi de
  quelques lignes d'en-tête (méthode, URL et en-têtes d'une requête HTTP), elles sont gardées aussi (« détail ») ;
- chaque ligne porte le **Δ thread** : le temps écoulé depuis l'évènement précédent du même thread. Entre une requête et
  sa réponse, c'est la durée de l'appel (affichée en gras dès 1 s) ;
- `tracked/…` signale les **écarts identiques répétés** (à 0,1 s près, entre 1 s et 30 min) : trois fois 120,0 s sur des
  threads différents, c'est typiquement un timeout fixé quelque part ; et liste les plus longs écarts ;
- au-delà de 400 occurrences, seules les 200 premières et les 200 dernières sont gardées (le nombre omis est indiqué).

Les mots-clés suivis sont anonymisés comme le reste (un utilisateur cité devient `USER-n`, y compris dans le nom du
fichier). Seule la **première ligne** de chaque message est conservée (600 caractères max), plus au plus 6 lignes de
détail : on s'arrête avant le corps, une ligne vide ou une pile d'appels. Les **corps de requêtes et de réponses HTTP ne
sont volontairement pas repris**, car ils contiennent des données métier du client (prompts, exigences) que
l'anonymiseur ne peut pas nettoyer. Les valeurs d'en-têtes secrets (`Authorization`, `Cookie`, `*token*`, `api-key`…)
sont masquées dans tous les cas, anonymisation ou non.

#### Suivi automatique des loggers

Deviner le bon mot-clé avant d'avoir lu les logs n'est pas réaliste. Après l'analyse, Log Splicer regarde donc quels
**loggers apparaissent dans l'historique du thread** (hors ERROR) d'**au moins 2 incidents**, avec 2 à 500 messages
classés en bruit (au-delà, c'est une tâche bavarde sans intérêt), jusqu'à **8 loggers**. Ce sont typiquement l'appel
qui précède l'erreur (`LoggingHttpClient` : requête et réponse HTTP). Le fichier est alors **relu une seconde fois**,
sans refaire l'analyse (quelques dixièmes de secondes de plus sur un log de 14 000 lignes ; environ le double de lecture
pour un très gros fichier), pour suivre ces loggers sur **tout le log** : leurs appels réussis, qui n'ont aucun incident,
sont ainsi datés et chronométrés (Δ thread). Les entrées s'appellent `logger:Nom`, sont marquées « automatique » dans
l'`INDEX.md` et ne gardent que les niveaux INFO et en dessous (les WARN/ERROR du logger sont déjà dans `errors/`). Un
logger déjà couvert par un mot-clé saisi n'est pas ajouté une seconde fois. Désactivable : case à cocher des options
d'analyse, ou `--no-auto-track` en ligne de commande.

Sans aucun suivi (rien de saisi, aucun logger retenu, ou suivi automatique désactivé), l'`INDEX.md` du zip le dit
explicitement : les lignes INFO courantes (requêtes et réponses d'un appel externe) sont du bruit, et la durée d'un appel
réussi n'est pas mesurable. Il faut alors refaire l'export après une analyse avec des mots-clés (par exemple le nom du
logger de l'appel). `noise.md` et `noise-rare.md` peuvent être longs : l'index invite à les parcourir avec `grep`.

L'historique du thread de chaque incident garde aussi, quand le message en a, les lignes de détail d'un appel (méthode,
URL, en-têtes, statut de la réponse : `HTTP response: — détail : status code: 200`), sans les corps.

### Groupes à origines mélangées

Un groupe rassemble les incidents de même exception racine. Il arrive qu'ils viennent d'origines différentes : une tâche
planifiée (`ThreadPoolTaskScheduler`) et la requête d'un utilisateur (`http-nio-exec`) peuvent échouer sur la même
`HttpTimeoutException`. Quand une **seconde famille de threads compte au moins 2 incidents**, le groupe est signalé
`⚠ origines mélangées` (rapport, résumé du groupe, tableau de l'`INDEX.md`) avec la répartition par famille ; la
**périodicité** est alors calculée sur la famille dominante seulement (« toutes les 30,1 s, sur les 8 incidents du thread
planifié »), et le délai requête → erreur ne porte que sur les incidents d'une requête HTTP. Les groupes ne sont pas
scindés : une même panne vue par un thread isolé ne produit pas un groupe à un seul incident.

## Comment ça découpe

1. **Évènement** = ligne d'en-tête (`[date] SquashTM - PID NIVEAU [thread] [mdc] --- logger: message`) + lignes de
   continuation (stack trace). Formats Spring Boot / Logback / Log4j courants reconnus automatiquement
   (`parser.py`, `PATTERNS`) ; encodage UTF-8 ou cp1252 détecté.
2. **Évènement-problème** = `ERROR`, ou `WARN` qui n'est pas du bruit connu. Le reste est du bruit.
3. **Incident** = évènements-problèmes du même thread, à moins de 2 s, de même cause connue (un `WARN` n'est jamais
   « avalé » dans la chaîne d'une erreur : il reste un incident à part et apparaît dans le contexte « après »).
4. **Groupe** = incidents de même **clé de cause** : `exception racine + message normalisé` (identifiants, nombres,
   UUID, IP remplacés ; `UnknownHostException: hôte: Try again` = `hôte`), sinon `logger + message normalisé`. L'exception
   est aussi lue dans le texte du message quand il n'y a pas de pile (`Sync failed … Error: java.net.UnknownHostException: x`).
5. **Catégorie** et **type de cause** : règles dans `logsplicer/rules.default.json`.

## Adapter aux cas clients : bouton **Règles…** (ou `--rules mes_regles.json` en ligne de commande)

Mêmes clés que `rules.default.json` (`categories`, `tags`, `noise`, `notable`, `markers`) ; vos règles passent
**avant** celles par défaut. Regex Python ; `(?i:…)` pour ignorer la casse sur un morceau. Une règle `noise` ne
concerne que les `WARN` (ou les niveaux listés dans `levels`, p. ex. `["WARN", "ERROR"]`) : les `INFO` sont déjà du bruit.
L'éditeur de l'application valide le JSON et les regex avant d'enregistrer.

```json
{
  "noise": [ {"reason": "Healthcheck du load balancer", "logger": "RequestLoggingFilter", "message": "/squash/ping", "levels": ["WARN"]} ],
  "categories": [ {"name": "Plugin Xray", "logger": "plugin\\.xray"} ],
  "notable": [ {"label": "Mise à jour de plugin", "message": "Installing plugin"} ]
}
```

## Structure

```
LogSplicer.bat / splice.py  lanceurs (application ; ligne de commande si des fichiers sont passés)
logsplicer/parser.py        lecture en flux, détection de format et d'encodage, .gz/.zip, progression/annulation
logsplicer/analyzer.py      incidents, groupes par cause, bruit, périodicité, démarrages
logsplicer/service.py       fichiers -> résultat d'analyse (partagé par l'application et la ligne de commande)
logsplicer/anonymize.py     anonymisation du résultat avant export (pseudonymes cohérents, table de correspondance)
logsplicer/export_tree.py   export « dossier pour IA » : résultat -> arborescence Markdown dans un zip
logsplicer/store.py         analyses sauvegardées, groupes masqués, règles personnalisées (%LOCALAPPDATA%\LogSplicer)
logsplicer/server.py        serveur local 127.0.0.1 (envoi, tâches d'analyse, API), ouverture de la fenêtre
logsplicer/app.html         l'interface de l'application (accueil, progression, analyses récentes, règles)
logsplicer/rules.default.json   catégories, causes, bruit connu, évènements notables
logsplicer/report.py        injecte le résultat JSON dans template.html
logsplicer/template.html    le rapport (HTML/CSS/JS sans dépendance), autonome ou intégré à l'application
tests/                      python -m unittest discover -s tests -v   (analyse + serveur HTTP de bout en bout)
```

## Limites connues

- Les formats de logs autres que celui de l'exemple fourni (anciennes versions de SquashTM en Log4j, etc.) sont
  reconnus « au mieux » : à valider sur de vrais fichiers, `--format` permet de forcer.
- Les horodatages sont lus tels quels (pas de conversion de fuseau).
- Deux pannes identiques mais signalées différemment (avec pile / sans pile et sans nom d'exception dans le message)
  restent deux groupes ; le champ de recherche permet de les retrouver ensemble.
- Seules les premières et dernières occurrences d'un groupe sont détaillées (le compteur et l'histogramme portent
  sur toutes).
- Application : un log déposé par glisser-déposer est d'abord copié sur le disque (rapide en local, supprimé après
  l'analyse) ; *Choisir des fichiers…* évite cette copie. La fenêtre de sélection native nécessite `tkinter`
  (inclus avec Python pour Windows) ; sinon le sélecteur du navigateur prend le relais.
- Le port 47821 est utilisé par défaut (un port libre est choisi s'il est occupé) ; une seule instance tourne à la fois.
