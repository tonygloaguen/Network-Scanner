# HardScanner 1.1.0 — guide pratique

HardScanner est une application Python avec interface graphique pour explorer les réseaux IPv4 depuis votre poste. Nmap réalise les sondes ; HardScanner présente les équipements, les services et leurs versions, les systèmes estimés, les contrôles de configuration et une carte logique exportable.

Le lancement de l'application ne déclenche aucun scan. Les interfaces et les routes locales servent à proposer des réseaux ; vous choisissez les cibles de l'analyse.

## Installation et premier lancement

Prérequis : Python **3.10 ou plus récent**, **Nmap** pour les scans et **Tkinter** pour l'interface graphique. Le paquet HardScanner ne demande pas de dépendance Python externe. Le mode CLI et les exports fonctionnent sans Tkinter. La démonstration utilise uniquement des données fictives et ne nécessite pas Nmap.

Sous Debian/Ubuntu :

```bash
sudo apt update
sudo apt install python3 python3-venv python3-tk nmap
python3 install-hardscanner.py --check
python3 install-hardscanner.py
./launch-hardscanner.sh
```

`--check` vérifie les prérequis sans écrire de fichier. L'installation crée `.venv` **sans pip ni téléchargement**, à partir d'un Python compatible avec Tkinter. Elle conserve un environnement déjà utilisable ; si `.venv` existe mais est incompatible, elle s'arrête avec une explication sans le remplacer. L'installation des prérequis système avec `apt` est une étape distincte.

Sous Linux, l'installateur crée `HardScanner.desktop` dans le projet. Pour ajouter également l'application au menu de votre session :

```bash
python3 install-hardscanner.py --desktop
```

Le raccourci pointe vers le dossier du projet ; relancer l'installateur si vous déplacez ce dossier. Le lanceur `.sh` essaie `.venv/bin/python`, `/usr/bin/python3`, puis `python3`. Il exige Tkinter uniquement pour la GUI. Les diagnostics, scans CLI et exports fonctionnent aussi avec un Python sans Tkinter. L'interface elle-même demande une session graphique.

Sous Windows, installer [Python](https://www.python.org/downloads/windows/) avec Tcl/Tk, puis [Nmap et Npcap](https://nmap.org/download.html). Npcap fournit les fonctions de capture utilisées par Nmap. Ouvrir un nouveau terminal après l'installation, puis :

```powershell
python install-hardscanner.py --check
python install-hardscanner.py
.\launch-hardscanner.bat
```

Sous macOS, utiliser une distribution Python disposant de Tcl/Tk et installer Nmap, puis exécuter `python3 install-hardscanner.py` et `./launch-hardscanner.sh`. La détection des réseaux s'appuie sur les sorties locales de `ifconfig` et `netstat`, y compris les interfaces point-à-point ; les cibles restent saisissables manuellement si ces informations sont incomplètes.

Vous pouvez aussi lancer directement `python -m hardscanner` depuis la racine du projet. Si Nmap n'est pas dans le `PATH`, son chemin peut être indiqué dans **Réglages et diagnostic**, ou via `--nmap-path` en CLI.

## Essayer sans analyser le réseau

```bash
python -m hardscanner --demo
python -m hardscanner --demo --export examples/demo.html
```

La première commande ouvre l'interface avec un jeu de données fictif. La seconde produit un rapport HTML autonome contenant l'inventaire, les détails et la carte. La mention de démonstration distingue ces données d'un scan réel.

Charger la démonstration ne remplace jamais les cibles déjà saisies. Une session démarrée avec `--demo` ne remplace pas non plus vos préférences enregistrées. Les résultats fictifs ne sont pas ajoutés à l'historique automatique ; un export manuel reste possible.

## Faire une première analyse

1. Cliquer sur **Ajouter un réseau détecté…**, ou saisir une cible comme `192.168.1.0/24`.
2. Choisir **Inventaire · services et versions**.
3. Cliquer sur **Voir la commande** pour examiner les options Nmap, puis sur **Lancer l'analyse**.
4. Explorer les onglets **Équipements**, **Carte des réseaux**, **Contrôles** et **Journal & limites**.
5. Double-cliquer sur un équipement pour lire ses ports, versions, CPE, résultats NSE et preuves de présence.
6. Exporter le rapport HTML ou Markdown, la carte SVG ou les données JSON/CSV depuis la barre latérale.

Les équipements apparaissent au fur et à mesure que Nmap produit leurs fiches XML complètes. Ce n'est pas un affichage de chaque port en temps réel : un appareil encore en cours d'identification peut apparaître plus tard. Les compteurs restent **provisoires pendant l'analyse** ; ils ne décrivent pas encore tous les appareils du réseau. Cliquer sur un en-tête du tableau pour trier les lignes ; sélectionner une ligne puis appuyer sur **Ctrl+C** pour copier son adresse IP. La recherche filtre les équipements affichés.

Utiliser des réseaux que vous possédez ou administrez, ou un périmètre explicitement autorisé. Un scan interroge réellement les équipements. Sur un réseau industriel, une imprimante ancienne ou un autre matériel sensible, commencer par un petit périmètre et des ports ciblés.

Plusieurs cibles peuvent être séparées par une virgule, un espace, un point-virgule ou un retour à la ligne :

```text
192.168.1.0/24, 172.16.50.0/24, 192.168.10.42
```

Cette version accepte les **adresses IPv4 et préfixes CIDR**, pas les noms DNS, les plages avec tiret ni IPv6. Elle normalise les CIDR et fusionne les périmètres qui se recouvrent. La limite est de **4 096 adresses au total**, soit un `/20` au maximum pour un réseau unique. Elle s'applique aussi aux réseaux proposés automatiquement.

## Choisir le profil

| Profil | Travail effectué | Usage |
|---|---|---|
| **Découverte** (`discovery`) | Recherche de réponses réseau sans inventaire des ports ni identification du système | Premier aperçu rapide des équipements qui répondent aux sondes de découverte |
| **Inventaire** (`inventory`) | Découverte puis scan des 1 000 ports TCP les plus courants, identification des services et versions à l'intensité standard 7, indices d'identité SMB/RDP | Analyse courante |
| **Approfondi** (`thorough`) | Scan des ports sans exiger une réponse à la découverte préalable, avec `-Pn` | Rechercher des appareils ignorés par le ping ; plus lent sur les adresses silencieuses |

Le profil Approfondi conserve les mêmes ports que l'Inventaire. Pour tester tous les ports TCP, saisir `1-65535` dans **Ports TCP**. C'est une analyse beaucoup plus longue, particulièrement sur un sous-réseau entier.

Combiner Approfondi, OS, UDP, sauts et contrôles NSE augmente le travail et la durée. L'étape UDP peut ne pas avoir commencé lorsque les premiers résultats TCP apparaissent. La limite globale couvre toutes les étapes : si elle est atteinte, les résultats conservés sont partiels. Pour comparer une identification, commencer par Inventaire avec OS sur quelques IP connues, puis élargir le périmètre et les options si nécessaire.

En mode privilégié, Nmap peut utiliser ARP sur le segment local et des sondes ICMP/TCP. Sans privilèges, HardScanner emploie la découverte TCP. Le bouton **Tester même sans ping** ajoute le comportement `-Pn` au profil Inventaire. Le profil Découverte accepte uniquement les cibles ; choisir Inventaire ou Approfondi pour les autres options.

## Options avancées

| Option GUI / CLI | Effet | Privilèges administrateur |
|---|---|---|
| Ports TCP / `--ports 22,80,443,8000-8100` | Remplace les 1 000 ports TCP courants par la liste indiquée | Non |
| Tester même sans ping / `--no-ping` | Analyse chaque cible sans la filtrer par découverte préalable | Non |
| OS / `--os` | Ajoute l'empreinte TCP/IP avec `-O`, sans exclure d'avance les hôtes dont les ports répondent peu | Oui |
| UDP / `--udp` | Ajoute une étape sur une sélection fixe de ports UDP courants | Oui |
| Sauts / `--traceroute` | Collecte des sauts de routage visibles ; utilise un scan TCP SYN compatible | Oui |
| Contrôles NSE / `--audit` | Lance les six scripts ciblés décrits ci-dessous | Non dans HardScanner ; visibilité selon les accès permis par la cible |
| Durée maximale / `--timeout 900` | Limite globale en secondes pour l'ensemble du scan, étapes TCP et UDP comprises ; 900 s par défaut | Non |
| Limite par équipement / `--host-timeout 0` | Limite propre à un appareil ; 0 par défaut signifie aucune limite par hôte, la limite globale reste active | Non |
| Intensité des versions / `--version-intensity 7` | Intensité des sondes Nmap de 0 à 9 ; 7 par défaut | Non |
| Exécutable Nmap / `--nmap-path CHEMIN` | Choisit le moteur installé, notamment s'il est hors du `PATH` | Non |

Sous Linux, cocher une option **admin** propose de **relancer l'application en administrateur**. L'authentification passe par la boîte de dialogue système `pkexec`, ou par `sudo` dans un terminal lorsque `pkexec` est absent : HardScanner ne demande, ne lit et n'enregistre aucun mot de passe. Dans **Réglages et diagnostic**, **Redémarrer via sudo…** permet aussi de choisir explicitement le terminal, notamment si `pkexec` est installé mais ne dispose pas d'agent d'authentification graphique. Le relancement conserve les réglages du formulaire et le résultat affiché. Il ne lance pas d'analyse automatiquement ; cliquer ensuite sur **Lancer l'analyse**.

La fenêtre initiale reste ouverte tant que la nouvelle interface n'est pas prête. Annuler l'authentification conserve donc la session courante. L'historique de la session administrateur est distinct de celui de l'utilisateur ; les nouveaux fichiers et les exports créés dans cette session appartiennent à root. Sous Windows et macOS, lancer l'application avec les droits nécessaires selon les mécanismes du système. La CLI refuse toujours les options privilégiées lorsqu'elle n'a pas les droits requis.

Le scan UDP porte sur : `53,67,68,69,123,137,138,161,162,500,514,520,631,1434,1900,4500,5353,5355,5683,11211`. **Ports TCP** ne modifie pas cette liste. UDP peut être lent ; un résultat `open|filtered` reste ambigu et n'est pas compté comme port ouvert.

Ouvrir **Réglages et diagnostic** pour choisir Nmap, régler l'intensité de recherche des versions et la limite par équipement. L'intensité 7 est celle utilisée par défaut ; une valeur plus basse réduit le nombre de sondes et peut manquer des identifications. Une valeur élevée peut allonger l'analyse. Le délai par équipement est désactivé par défaut (`0`), pour ne pas abandonner arbitrairement un appareil lent. Vous pouvez imposer, par exemple, `--host-timeout 180`, mais les hôtes concernés seront alors signalés comme partiellement inventoriés.

Le diagnostic affiche le chemin et la version de Nmap, les privilèges et les réseaux locaux. **Actualiser le diagnostic** ne lance aucun scan. Le moteur conserve une limite de 30 secondes par script NSE. Les limites de temps peuvent réduire la couverture : lire le journal et les avertissements avec les résultats.

Une analyse privilégiée en CLI reste possible, avec ouverture du JSON dans l'interface habituelle :

```bash
sudo /usr/bin/python3 -m hardscanner --scan --targets 192.168.1.10 --os --audit --export rapport-admin.json
python -m hardscanner
```

Dans l'interface, choisir **Ouvrir un rapport JSON / XML**. Un export créé via `sudo` appartient généralement à root. Sous Windows, les options OS/UDP/Sauts demandent un terminal élevé et une installation Nmap/Npcap opérationnelle.

## Comprendre les résultats

| Présence affichée | Interprétation |
|---|---|
| **Confirmé** | Nmap a observé une réponse utilisable comme preuve de présence, par exemple ARP, réponse TCP ou port ouvert |
| **Sans preuve / Non confirmé** | La cible a été considérée par le scan, mais aucune réponse ne permet de confirmer sa présence |
| **Cache voisin** | L'adresse figure dans le cache ARP/voisins du poste ; cela ne prouve pas qu'elle soit active au moment de l'analyse |

L'option `-Pn` demande à Nmap de supposer les cibles disponibles afin de les tester. HardScanner ne transforme pas cette supposition en équipement confirmé. Les entrées du cache restent également séparées des équipements confirmés.

Le profil **Découverte** recherche la présence des appareils, pas leur OS : « Non recherché » dans ce profil est normal. Choisir **Inventaire** pour examiner les services et recueillir des indices d'identité. Le système d'exploitation reste une **estimation**, avec une source explicite : empreinte Nmap, système annoncé par SMB ou RDP, ou indices des services. Le pourcentage mesure une **correspondance d'empreinte Nmap**, pas la probabilité que la version affichée soit réellement installée. Même 100 % ne garantit pas une version exacte : une pile réseau ou un équipement intermédiaire peut présenter une empreinte similaire. Les déductions à partir des services ne reçoivent pas de pourcentage artificiel.

L'inventaire interroge les services d'identité avec `smb-os-discovery`, `rdp-ntlm-info` et `nbstat`, indépendamment de la case **Contrôles NSE**. Lorsque l'étape UDP est activée, elle ajoute également `snmp-info` et `snmp-sysdescr` sur les services concernés. Ces scripts ne nécessitent pas de compte fourni par l'utilisateur. Ils peuvent révéler un nom de machine ou un système lorsque le service autorise cette réponse. Des ports SMB ou RDP ouverts ne suffisent jamais à conclure « Windows » : Samba et xrdp peuvent fonctionner sous Linux. Une version NTLM commune à plusieurs éditions de Windows ne permet pas de choisir arbitrairement entre Windows client et Windows Server.

Cocher **OS (admin)** ajoute la comparaison des empreintes TCP/IP. HardScanner ne limite plus cette tentative aux seuls hôtes ayant déjà répondu sur un port ouvert et un port fermé. Ces conditions restent néanmoins favorables à Nmap : une empreinte peut manquer ou rester ambiguë malgré les droits administrateur. Une déclaration explicite du système par SMB peut remplacer une empreinte de correspondance inférieure à 90 % ; l'empreinte initiale et son pourcentage restent dans les observations. Les indices contradictoires sont conservés dans les détails de l'équipement.

Lorsque les familles de systèmes se contredisent — par exemple une empreinte Linux et un service NetBIOS identifié comme Windows — la synthèse affiche **OS à confirmer**, avec les familles en désaccord et la mention **indices divergents**, même si l'empreinte Nmap affiche 100 %. Les observations originales et leur pourcentage restent disponibles dans les détails et les exports. Une implémentation de protocole compatible Windows ne prouve pas qu'un PC Windows se trouve à cette adresse.

Le matériel peut néanmoins être mieux décrit par des indices indépendants : une description SNMP HP accompagnée d'un service d'impression identifié peut indiquer un équipement d'impression HP probable. Cela ne détermine ni son modèle précis ni son système embarqué. Un numéro de port ou un nom d'hôte seul ne suffit pas à ce classement.

Le **matériel** est distingué du **système**. Un fabricant MAC Raspberry Pi constitue un indice matériel ; un nom `raspberrypi` seul reste une indication probable. Aucun de ces indices ne prouve l'installation de Raspberry Pi OS : l'appareil peut utiliser Debian, Ubuntu ou une autre distribution. Une interface réseau remplacée, une MAC masquée ou un routeur entre les deux machines peut rendre cet indice indisponible. Les rapports conservent séparément l'estimation matérielle et sa source.

La colonne **Constructeur MAC observé** décrit l'adresse MAC visible depuis le poste de scan, pas nécessairement le fabricant de l'appareil correspondant à l'IP. Un répéteur Wi-Fi ou un proxy ARP peut masquer les adresses des appareils derrière lui ; une interface peut aussi porter plusieurs IP. Les interfaces virtuelles peuvent afficher le nom d'un constructeur de plateforme de virtualisation sans identifier le système invité.

Quand la même MAC est observée pour plusieurs IP, HardScanner affiche **MAC partagée**, conserve chaque IP comme une entrée distincte et ne déduit plus le matériel de ces appareils à partir de cette seule MAC. Les détails et exports donnent le nombre total d'IP concernées et jusqu'à 32 autres adresses. Une entrée du cache voisin reste une observation, pas une présence actuelle confirmée. Par exemple, `192.0.2.7` et `192.0.2.9` peuvent partager une MAC visible tout en désignant des équipements distincts. Ce rapprochement ne prouve ni le trajet à travers un répéteur précis ni un conflit d'adresses IP ; aucun lien physique n'est ajouté à la carte sur cette seule base.

Les produits et versions sont ceux que les services exposent. Une bannière peut être masquée ou modifiée, et un éditeur peut avoir rétroporté des correctifs sans changer la version apparente. Une version seule ne démontre donc pas une vulnérabilité.

## Réseaux voisins et VLAN

HardScanner lit les interfaces et les routes locales en conservant leurs vrais préfixes, y compris les réseaux `172.16.0.0/12`. Il n'invente pas de `/24` à partir d'une adresse de passerelle. Il ne lance pas non plus de recherche automatique dans toutes les plages privées.

Les adresses locales automatiques APIPA (`169.254.0.0/16`) sont également proposées, ce qui aide à repérer du matériel sans configuration DHCP. Leur `/16` dépasse la limite de scan : sélectionner explicitement quelques adresses ou un périmètre plus petit, par exemple `169.254.10.0/24`. La proposition d'un réseau ne contourne jamais la limite de 4 096 adresses.

Une route proposée constitue un **indice de périmètre accessible**, pas une preuve que les équipements répondent. Pour analyser un autre VLAN, il faut une route aller, une route retour et des règles de filtrage permettant les sondes. ARP reste limité au segment local ; une adresse MAC distante n'est généralement pas visible à travers un routeur.

Une route par défaut n'énumère pas les réseaux internes derrière le routeur. Si le réseau voisin n'est pas proposé, saisir son CIDR exact, par exemple `172.16.50.0/24`, après vérification de son accès. HardScanner ne modifie aucune route ni règle de pare-feu.

## Contrôles de sécurité disponibles

L'option **Contrôles NSE** utilise une liste explicite de scripts Nmap :

| Script | Information collectée |
|---|---|
| `smb-protocols` | Versions SMB acceptées ; signalement de SMBv1 lorsqu'il est effectivement annoncé |
| `smb2-security-mode` | Exigence de signature SMB ; signalement lorsqu'elle n'est pas obligatoire |
| `ssl-cert` | Certificat présenté par le service TLS |
| `http-security-headers` | En-têtes HTTP de sécurité visibles |
| `ssh2-enum-algos` | Algorithmes SSH proposés |
| `smb-vuln-ms17-010` | Test ciblé de l'exposition SMBv1 à MS17-010, sans exploitation ; résultat à confirmer |

Les sorties brutes restent consultables dans la fiche équipement et le rapport. Tous les résultats de scripts ne deviennent pas automatiquement des alertes : les règles actuelles signalent notamment SMBv1 et la signature SMB non obligatoire. L'inventaire peut aussi relever Telnet et FTP dont le chiffrement doit être vérifié.

HardScanner n'embarque **pas de base CVE ni de synchronisation avec un flux de vulnérabilités**. Il ne lance pas toute la catégorie NSE `vuln`. Le test ciblé MS17-010 utilise le [script officiel Nmap](https://nmap.org/nsedoc/scripts/smb-vuln-ms17-010.html), classé `safe` et `vuln`, sans exécuter de charge d'exploitation. Un état explicite `VULNERABLE`, produit par ce test ou importé dans un XML, est présenté comme un signal à confirmer ; `NOT VULNERABLE`, une simple référence CVE ou une phrase explicative ne suffisent pas à générer ce signal.

L'absence de point signalé signifie uniquement qu'aucune règle disponible n'a relevé d'observation dans les données reçues. Ce n'est pas un audit exhaustif ni une certification de sécurité.

## Cartes et exports

| Format | Contenu et utilisation |
|---|---|
| HTML | Rapport autonome : résumé, carte, inventaire, détails, preuves, contrôles et commandes ; lisible hors ligne |
| Markdown (`.md`, `.markdown`) | Rapport texte : inventaire, services et versions, constats, preuves, confiance, recommandations et limites ; à joindre à un ticket ou à un dossier technique |
| SVG | Carte nette et redimensionnable, facile à intégrer à un document |
| JSON | Résultat structuré complet, réouvrable dans HardScanner |
| CSV | Inventaire par équipement/service, séparateur `;`, UTF-8 avec BOM pour les tableurs |

### Export Markdown (version 1.1)

Dans la barre latérale, cliquer sur **Exporter un rapport Markdown**, puis choisir où enregistrer le fichier `.md`. L'export utilise les résultats affichés, y compris une analyse rouverte depuis l'historique ou un rapport importé ; il ne lance aucun scan.

Le document conserve les états des ports et les présences non confirmées, les sources d'identification, les contradictions OS, les MAC partagées et les avertissements de couverture. Les constats gardent leur sévérité, leur niveau de confiance, leurs preuves et leurs recommandations. Une analyse interrompue, incomplète ou encore en cours reste signalée comme partielle. Les données de démonstration sont identifiées comme fictives.

Les textes reçus du réseau sont échappés et les preuves multilignes sont présentées comme du code, pour éviter qu'une bannière ne devienne du contenu Markdown actif. Le fichier se lit directement dans un éditeur texte ou un lecteur Markdown compatible avec les tableaux GitHub. Utiliser l'export HTML ou SVG pour la carte graphique, et le JSON pour rouvrir le résultat dans HardScanner : le Markdown est un format de rapport, pas un format d'import.

```bash
# Tester le format sans Nmap ni interface graphique
python -m hardscanner --demo --export rapport-demo.md

# Réutiliser un rapport JSON existant, sans sonde réseau
python -m hardscanner --import-json rapport.json --export rapport.md
```

La carte regroupe les équipements par préfixe connu. Elle représente une **appartenance logique**, pas les câbles, les ports de switch ou l'association à une borne Wi-Fi. Les sauts traceroute restent des observations de routage et ne prouvent pas ces liens physiques. Sans masque connu, un équipement est regroupé sous « Réseau indéterminé ».

L'arrêt d'une analyse termine Nmap et **conserve les équipements dont la fiche XML a été entièrement reçue**, y compris pendant une étape interrompue. Une fiche tronquée n'est pas transformée en résultat. Les délais dépassés et analyses interrompues sont marqués comme partiels. Les dates des rapports sont en UTC. Les exports contiennent des informations sur votre réseau : conserver et partager ces fichiers en conséquence.

## Réglages mémorisés et historique

La GUI mémorise vos cibles, le profil, les ports, les options et les réglages du moteur. Les scans réels lancés dans l'interface sont enregistrés automatiquement, y compris les résultats partiels conservés après un arrêt. **Historique des analyses** permet de rouvrir l'une des **30 dernières analyses** sans envoyer de sonde. Les scans CLI restent exportés à l'emplacement demandé avec `--export` ; ils n'alimentent pas automatiquement cet historique GUI.

Les données sont enregistrées localement en JSON :

| Système | Emplacement par défaut |
|---|---|
| Linux/macOS | `$XDG_STATE_HOME/hardscanner`, ou `~/.local/state/hardscanner` |
| Windows | `%LOCALAPPDATA%\HardScanner` |
| Tous | La variable `HARDSCANNER_STATE_DIR` permet de choisir un autre dossier |

`settings.json` contient les préférences et `scans/` les rapports. Les écritures sont atomiques. Sur POSIX, les nouveaux fichiers sont créés en `0600` et les dossiers d'état en `0700`. Les JSON ne sont pas chiffrés. L'historique ignore les fichiers corrompus et les démonstrations ; sa rétention ne supprime que les fichiers portant le nom automatique de l'application. Un problème d'enregistrement est indiqué dans le journal et n'empêche pas l'export manuel.

## Utilisation en ligne de commande

Lancer les commandes depuis la racine du projet :

```bash
# Interface graphique
python -m hardscanner

# Diagnostic local ; aucune analyse réseau
python -m hardscanner --diagnose
python -m hardscanner --list-networks

# Inventaire courant
python -m hardscanner --scan --targets 192.168.1.0/24 --export rapport.html

# Hôtes silencieux à la découverte initiale
python -m hardscanner --scan --targets 192.168.1.0/24 --profile thorough --export rapport-approfondi.html

# Plusieurs réseaux et ports ciblés
python -m hardscanner --scan --targets "192.168.1.0/24,172.16.50.0/24" --ports 22,80,443,445,3389 --audit --export rapport.json

# Découverte uniquement
python -m hardscanner --scan --targets 192.168.1.0/24 --profile discovery --export decouverte.csv

# Analyse TCP complète d'une seule machine
python -m hardscanner --scan --targets 192.168.1.10 --ports 1-65535 --no-ping --timeout 1800 --export serveur.html

# Ajuster l'effort d'identification et les limites de temps
python -m hardscanner --scan --targets 192.168.1.10 --version-intensity 9 --host-timeout 300 --timeout 1200 --export detail.html

# Transformer un JSON existant en HTML, sans nouveau scan
python -m hardscanner --import-json rapport.json --export rapport.html

# Toutes les options reconnues
python -m hardscanner --help
```

Remplacer `python` par `python3` ou par le chemin du Python choisi si nécessaire. L'extension d'export détermine le format : `.html`, `.svg`, `.json`, `.csv`, `.md` ou `.markdown` (Markdown).

En CLI, `--nmap-path` permet de préciser un exécutable Nmap hors du `PATH`. Sans `--export`, une commande `--scan` écrit le résultat JSON sur la sortie standard et le journal sur la sortie d'erreur. `Ctrl+C` demande un arrêt du processus Nmap.

## Dépannage

**Nmap introuvable.** Vérifier `nmap --version` dans le même terminal ou choisir l'exécutable dans **Réglages et diagnostic**. Sous Windows, rouvrir le terminal après l'installation. La démonstration reste accessible sans Nmap.

**Erreur `_tkinter` ou `tkinter`.** Vérifier `/usr/bin/python3 -c "import tkinter"` sous Linux. `python3-tk` concerne le Python fourni par la distribution ; il ne répare pas forcément une installation Python personnalisée dans `/usr/local`. Utiliser le lanceur ou le Python système.

**Environnement existant incompatible.** `python3 install-hardscanner.py --check` indique si `.venv` est utilisable. L'installateur ne le remplace pas. Après vérification de son contenu, le renommer pour le conserver, puis relancer l'installation ; un nouveau `.venv` sera créé sans pip.

**Erreur d'affichage / aucune fenêtre.** L'interface a besoin d'une session graphique. Sur un serveur sans écran ou en SSH sans affichage, utiliser `--scan` avec `--export`, puis ouvrir le rapport sur le poste de travail.

**Aucun réseau proposé.** Saisir une cible manuellement et consulter `--diagnose`. La lecture des interfaces et routes peut être restreinte dans un conteneur, une session distante ou un environnement isolé.

**Des équipements manquent.** Vérifier d'abord le CIDR et la route, puis tester le profil Approfondi sur quelques IP connues. Comparer les résultats depuis le VLAN concerné. Le pare-feu, le Wi-Fi avec isolation clients, les équipements en veille et les services filtrés restent des causes possibles d'absence.

**OS inconnu / Windows absent.** Vérifier d'abord que le profil choisi est **Inventaire** ou **Approfondi**, et que le scan a réellement démarré. Un refus de droits administrateur laisse l'ancien résultat à l'écran. Pour une IP Windows connue, tester les ports `135,139,445,3389` avec le profil Approfondi, puis ajouter **OS (admin)** si nécessaire. Les pare-feu peuvent bloquer les sondes ou les informations SMB/RDP ; aucun de ces ports n'est garanti ouvert. Une identité certaine peut nécessiter un inventaire authentifié sur les systèmes eux-mêmes.

**Raspberry Pi non reconnu.** Examiner séparément le système, le matériel et leurs sources. Une détection Linux n'identifie pas le modèle matériel. Les noms et fabricants MAC sont des indices, particulièrement sur le même segment réseau ; ils peuvent manquer derrière un routeur ou avec une autre interface réseau.

**Relancement administrateur impossible.** Vérifier la présence de `pkexec` et d'un agent d'authentification graphique, ou d'un terminal compatible avec `sudo`. Si `pkexec` est présent mais échoue faute d'agent graphique, utiliser **Réglages et diagnostic → Redémarrer via sudo…**. Une session graphique accessible est nécessaire. Le refus ou l'annulation conserve la fenêtre d'origine ; il reste possible d'utiliser la commande CLI privilégiée décrite plus haut.

**Analyse trop longue.** Réduire les adresses et ports, désactiver UDP et les contrôles dont vous n'avez pas besoin, ou augmenter `--timeout` pour un périmètre précis. Une intensité réduite peut accélérer la recherche des versions au prix d'une identification moins complète. Une limite par équipement évite qu'un hôte monopolise trop longtemps l'analyse, mais peut tronquer son inventaire. L'option sans ping doit réellement tester les IP silencieuses ; elle est donc coûteuse sur les grands réseaux.

## Développement et historique

Les tests unitaires de la nouvelle application utilisent des données contrôlées ; le test d'intégration Nmap est désactivé par défaut :

```bash
python -m unittest discover -s tests -p 'test_hardscanner*.py' -v
python -m compileall hardscanner
```

La CI définit aussi des contrôles GUI sous Linux/Windows et un test avec le **vrai Nmap limité à `127.0.0.1`**, sur un serveur HTTP temporaire et un port fermé. Pour exécuter volontairement ce test local avec Nmap installé :

```bash
HARDSCANNER_RUN_INTEGRATION=1 python -m unittest discover -s tests -p test_hardscanner_integration.py -v
```

Ces contrôles vérifient le fonctionnement logiciel et la lecture progressive du XML ; ils ne constituent pas une validation complète sur un LAN réel, des VLAN ou des équipements industriels. Une recette sur vos équipements représentatifs reste nécessaire.

`network_mapper.py` reste le CLI historique, avec ses propres options et comportements. Les améliorations documentées ici concernent le paquet `hardscanner` ; elles ne signifient pas que tous les problèmes de l'ancien script ont été corrigés. Voir [la revue technique](hardscanner-review.md) pour les différences d'architecture et les défauts constatés dans le code d'origine.

Références : [découverte Nmap](https://nmap.org/book/man-host-discovery.html), [services et versions](https://nmap.org/book/man-version-detection.html), [identification OS](https://nmap.org/book/man-os-detection.html), [SMB et identité](https://nmap.org/nsedoc/scripts/smb-os-discovery.html), [RDP et identité NTLM](https://nmap.org/nsedoc/scripts/rdp-ntlm-info.html), [documentation des scripts NSE](https://nmap.org/nsedoc/).
