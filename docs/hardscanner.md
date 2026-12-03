# HardScanner — guide pratique

HardScanner est une application Python avec interface graphique pour explorer les réseaux IPv4 depuis votre poste. Nmap réalise les sondes ; HardScanner présente les équipements, les services et leurs versions, les systèmes estimés, les contrôles de configuration et une carte logique exportable.

Le lancement de l'application ne déclenche aucun scan. Les interfaces et les routes locales servent à proposer des réseaux ; vous choisissez les cibles de l'analyse.

## Installation et premier lancement

Prérequis : Python **3.10 ou plus récent**, **Nmap** dans le `PATH` et **Tkinter** pour l'interface graphique. Le nouveau paquet HardScanner ne demande pas de dépendance Python externe. Le mode CLI et les exports fonctionnent sans Tkinter. La démonstration utilise uniquement des données fictives et ne nécessite pas Nmap.

Sous Debian/Ubuntu :

```bash
sudo apt update
sudo apt install python3 python3-venv python3-tk nmap
./launch-hardscanner.sh
```

Le lanceur cherche un Python avec Tkinter : `.venv/bin/python`, puis `/usr/bin/python3`, puis `python3`. Cela évite d'utiliser par erreur un Python personnalisé qui n'a pas été compilé avec Tk. L'application doit être lancée dans une session graphique.

Un environnement virtuel est facultatif pour HardScanner. Pour en créer un avec le Python système :

```bash
/usr/bin/python3 -m venv .venv
.venv/bin/python -m hardscanner
```

Sous Windows, installer [Python](https://www.python.org/downloads/windows/) avec Tcl/Tk, puis [Nmap et Npcap](https://nmap.org/download.html). Npcap fournit les fonctions de capture utilisées par Nmap. Ouvrir un nouveau terminal après l'installation pour actualiser le `PATH`, puis lancer `launch-hardscanner.bat`, ou :

```powershell
python -m hardscanner
```

Sous macOS, utiliser une distribution Python disposant de Tcl/Tk et installer Nmap. La détection des réseaux s'appuie sur les sorties locales de `ifconfig` et `netstat` ; les cibles restent saisissables manuellement si ces informations sont incomplètes.

## Essayer sans analyser le réseau

```bash
python -m hardscanner --demo
python -m hardscanner --demo --export examples/demo.html
```

La première commande ouvre l'interface avec un jeu de données fictif. La seconde produit un rapport HTML autonome contenant l'inventaire, les détails et la carte. La mention de démonstration distingue ces données d'un scan réel.

## Faire une première analyse

1. Cliquer sur **Ajouter un réseau détecté…**, ou saisir une cible comme `192.168.1.0/24`.
2. Choisir **Inventaire · services et versions**.
3. Cliquer sur **Voir la commande** pour examiner les options Nmap, puis sur **Lancer l'analyse**.
4. Explorer les onglets **Équipements**, **Carte des réseaux**, **Contrôles** et **Journal & limites**.
5. Double-cliquer sur un équipement pour lire ses ports, versions, CPE, résultats NSE et preuves de présence.
6. Exporter le rapport HTML, la carte SVG ou les données JSON/CSV depuis la barre latérale.

Utiliser des réseaux que vous possédez ou administrez, ou un périmètre explicitement autorisé. Un scan interroge réellement les équipements. Sur un réseau industriel, une imprimante ancienne ou un autre matériel sensible, commencer par un petit périmètre et des ports ciblés.

Plusieurs cibles peuvent être séparées par une virgule, un espace, un point-virgule ou un retour à la ligne :

```text
192.168.1.0/24, 172.16.50.0/24, 192.168.10.42
```

Cette version accepte les **adresses IPv4 et préfixes CIDR**, pas les noms DNS, les plages avec tiret ni IPv6. Elle normalise les CIDR et fusionne les périmètres qui se recouvrent. La limite est de **4 096 adresses au total**, soit un `/20` au maximum pour un réseau unique. Elle s'applique aussi aux réseaux proposés automatiquement.

## Choisir le profil

| Profil | Travail effectué | Usage |
|---|---|---|
| **Découverte** (`discovery`) | Recherche de réponses réseau sans inventaire des ports | Premier aperçu rapide des équipements qui répondent aux sondes de découverte |
| **Inventaire** (`inventory`) | Découverte puis scan des 1 000 ports TCP les plus courants, avec identification légère des services et versions | Analyse courante |
| **Approfondi** (`thorough`) | Scan des ports sans exiger une réponse à la découverte préalable, avec `-Pn` | Rechercher des appareils ignorés par le ping ; plus lent sur les adresses silencieuses |

Le profil Approfondi conserve les mêmes ports que l'Inventaire. Pour tester tous les ports TCP, saisir `1-65535` dans **Ports TCP**. C'est une analyse beaucoup plus longue, particulièrement sur un sous-réseau entier.

En mode privilégié, Nmap peut utiliser ARP sur le segment local et des sondes ICMP/TCP. Sans privilèges, HardScanner emploie la découverte TCP. Le bouton **Tester même sans ping** ajoute le comportement `-Pn` au profil Inventaire. Le profil Découverte accepte uniquement les cibles ; choisir Inventaire ou Approfondi pour les autres options.

## Options avancées

| Option GUI / CLI | Effet | Privilèges administrateur |
|---|---|---|
| Ports TCP / `--ports 22,80,443,8000-8100` | Remplace les 1 000 ports TCP courants par la liste indiquée | Non |
| Tester même sans ping / `--no-ping` | Analyse chaque cible sans la filtrer par découverte préalable | Non |
| OS / `--os` | Tente l'identification du système avec `-O --osscan-limit` | Oui |
| UDP / `--udp` | Ajoute une étape sur une sélection fixe de ports UDP courants | Oui |
| Sauts / `--traceroute` | Collecte des sauts de routage visibles ; utilise un scan TCP SYN compatible | Oui |
| Contrôles NSE / `--audit` | Lance les cinq scripts de configuration décrits ci-dessous | Non dans HardScanner ; visibilité selon les accès permis par la cible |
| Durée maximale / `--timeout 900` | Limite globale en secondes pour l'ensemble du scan, étapes TCP et UDP comprises | Non |

Les options privilégiées sont refusées avec un message explicite si les droits nécessaires ne sont pas présents. L'application n'élève jamais ses privilèges automatiquement.

Le scan UDP porte sur : `53,67,68,69,123,137,138,161,162,500,514,520,631,1434,1900,4500,5353,5355,5683,11211`. **Ports TCP** ne modifie pas cette liste. UDP peut être lent ; un résultat `open|filtered` reste ambigu et n'est pas compté comme port ouvert.

Le moteur limite également le temps Nmap par hôte à 180 secondes et celui d'un script NSE à 30 secondes. Ces limites peuvent réduire la couverture. Le journal et les avertissements sont à lire avec les résultats.

Sous Linux, préférer une analyse privilégiée en CLI puis ouvrir le JSON dans l'interface normale, plutôt que lancer toute l'interface avec `sudo` :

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

Le système d'exploitation est une **estimation**. Le pourcentage affiché exprime la correspondance avec une empreinte Nmap, pas une probabilité statistique certaine. Sans conditions favorables, notamment des réponses de ports ouverts et fermés, l'OS peut rester indéterminé.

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
| SVG | Carte nette et redimensionnable, facile à intégrer à un document |
| JSON | Résultat structuré complet, réouvrable dans HardScanner |
| CSV | Inventaire par équipement/service, séparateur `;`, UTF-8 avec BOM pour les tableurs |

La carte regroupe les équipements par préfixe connu. Elle représente une **appartenance logique**, pas les câbles, les ports de switch ou l'association à une borne Wi-Fi. Les sauts traceroute restent des observations de routage et ne prouvent pas ces liens physiques. Sans masque connu, un équipement est regroupé sous « Réseau indéterminé ».

L'arrêt d'une analyse termine Nmap et conserve seulement les étapes déjà terminées ; il ne récupère pas nécessairement les résultats de l'étape interrompue. Un délai dépassé est indiqué dans les avertissements. Les dates des rapports sont en UTC. Les exports contiennent des informations sur votre réseau : conserver et partager ces fichiers en conséquence.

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

# Transformer un JSON existant en HTML, sans nouveau scan
python -m hardscanner --import-json rapport.json --export rapport.html

# Toutes les options reconnues
python -m hardscanner --help
```

Remplacer `python` par `python3` ou par le chemin du Python choisi si nécessaire. L'extension d'export détermine le format : `.html`, `.svg`, `.json` ou `.csv`.

En CLI, `--nmap-path` permet de préciser un exécutable Nmap hors du `PATH`. Sans `--export`, une commande `--scan` écrit le résultat JSON sur la sortie standard et le journal sur la sortie d'erreur. `Ctrl+C` demande un arrêt du processus Nmap.

## Dépannage

**Nmap introuvable.** Vérifier `nmap --version` dans le même terminal. Sous Windows, rouvrir le terminal après l'installation. La démonstration reste accessible sans Nmap.

**Erreur `_tkinter` ou `tkinter`.** Vérifier `/usr/bin/python3 -c "import tkinter"` sous Linux. `python3-tk` concerne le Python fourni par la distribution ; il ne répare pas forcément une installation Python personnalisée dans `/usr/local`. Utiliser le lanceur ou le Python système.

**Erreur d'affichage / aucune fenêtre.** L'interface a besoin d'une session graphique. Sur un serveur sans écran ou en SSH sans affichage, utiliser `--scan` avec `--export`, puis ouvrir le rapport sur le poste de travail.

**Aucun réseau proposé.** Saisir une cible manuellement et consulter `--diagnose`. La lecture des interfaces et routes peut être restreinte dans un conteneur, une session distante ou un environnement isolé.

**Des équipements manquent.** Vérifier d'abord le CIDR et la route, puis tester le profil Approfondi sur quelques IP connues. Comparer les résultats depuis le VLAN concerné. Le pare-feu, le Wi-Fi avec isolation clients, les équipements en veille et les services filtrés restent des causes possibles d'absence.

**OS inconnu.** Vérifier les droits pour `--os`. L'empreinte peut rester insuffisante même avec ces droits. Une identité fiable nécessite parfois un inventaire authentifié sur les systèmes eux-mêmes.

**Analyse trop longue.** Réduire les adresses et ports, désactiver UDP et les contrôles dont vous n'avez pas besoin, ou augmenter `--timeout` pour un périmètre précis. L'option sans ping doit réellement tester les IP silencieuses ; elle est donc coûteuse sur les grands réseaux.

## Développement et historique

Les tests de la nouvelle application s'exécutent sans scan réseau :

```bash
python -m unittest discover -s tests -p 'test_hardscanner*.py' -v
python -m compileall hardscanner
```

`network_mapper.py` reste le CLI historique, avec ses propres options et comportements. Les améliorations documentées ici concernent le paquet `hardscanner` ; elles ne signifient pas que tous les problèmes de l'ancien script ont été corrigés. Voir [la revue technique](hardscanner-review.md) pour les différences d'architecture et les défauts constatés dans le code d'origine.

Références : [découverte Nmap](https://nmap.org/book/man-host-discovery.html), [services et versions](https://nmap.org/book/man-version-detection.html), [identification OS](https://nmap.org/book/man-os-detection.html), [documentation des scripts NSE](https://nmap.org/nsedoc/).
