# Revue technique — Network Mapper vers HardScanner 1.0.0

Cette note distingue le code historique `network_mapper.py` du nouveau paquet `hardscanner`. L'ancien CLI est conservé. Les constats ci-dessous décrivent sa version examinée, pas des corrections appliquées rétroactivement à toutes ses fonctions.

## Constats dans le code historique

| Fonction ou donnée | Constat | Conséquence |
|---|---|---|
| `build_discovery_command`, `build_services_command` | Découverte `-sn`, puis services sans option `-Pn` | Les appareils rejetés par la découverte peuvent rester absents de l'inventaire |
| `private_network_to_24`, `parse_route_table_candidate_subnets` | Conversion des routes en `/24` | Un vrai `/23` est tronqué ; un `/28` peut être élargi sans justification |
| `DEFAULT_VIRTUAL_SUBNETS`, `is_default_virtual_subnet` | Toute la plage `172.16.0.0/12` est traitée comme virtuelle à exclure par défaut | Des réseaux de lab valides peuvent disparaître des propositions |
| `nmap_script_finding` | Recherche du mot `vulnerable` avant `not vulnerable` | Une sortie négative peut être signalée à tort comme une vulnérabilité élevée |
| `nmap_script_finding`, `parse_nmap_vulnerability_xml` | Une référence CVE suffit à relever le niveau ; toutes les sorties de scripts deviennent des constats de vulnérabilité | Confusion entre inventaire, résultat négatif et signal positif |
| `passive_vulnerability_findings` | SMB ouvert est systématiquement classé `high` | Une exposition normale sur un LAN peut être présentée comme une faille grave |
| `parse_nmap_xml` | XML absent ou invalide renvoie un inventaire vide | Un échec de collecte peut ressembler à un réseau vide |
| `parse_ports`, `build_service_label` | Ports ouverts uniquement et services convertis en chaînes | Perte de CPE, d'états ambigus et d'informations structurées utiles |
| `run_command` | Exécution bloquante via `subprocess.run` | Intégration directe peu adaptée à une GUI avec progression et annulation |
| `build_mermaid` | Associations logiques et passerelles parfois reliées deux fois | Le dessin demande une interprétation prudente et ne prouve pas le câblage |

Le projet historique apporte néanmoins des éléments utiles : normalisation MAC, lecture ARP multi-plateforme, regroupement des appareils, topologie connue YAML, exports français et séparation déjà amorcée entre observations et limites de découverte.

## Architecture de la nouvelle application

| Module | Responsabilité |
|---|---|
| `models.py` | Objets structurés `Network`, `Host`, `Service`, `Finding`, `ScanOptions`, `ScanResult` et sérialisation |
| `discovery.py` | Lecture locale des interfaces, routes et voisins ; aucun scan implicite ; préfixes conservés |
| `scanner.py` | Validation des cibles et ports, commandes Nmap explicites, processus annulable, lecture progressive du XML et preuves de présence |
| `identity.py` | Estimation du système à partir des empreintes et services, matériel distinct, corrélation des MAC partagées, provenance et contradictions conservées |
| `elevation.py` / `_elevated.py` | Relancement Linux proposé à l'utilisateur, authentification système, transfert privé des réglages et résultats, confirmation de démarrage |
| `audit.py` | Interprétation prudente des services et scripts ; distinction des états NSE positifs et négatifs |
| `reporting.py` | Rapports HTML autonomes, carte SVG, exports JSON et CSV ; échappement des données reçues |
| `gui.py` | Interface Tk/ttk, réglages/diagnostic, résultats progressifs, historique, tri et copie d'IP ; tâches longues dans un thread |
| `storage.py` | Préférences filtrées, JSON atomiques privés, historique limité à 30 scans et validation à la relecture |
| `workflow.py` | Enrichissement partagé GUI/CLI : contrôles et cache voisin conservé comme observation |
| `demo.py` | Jeu de données fictif pour découvrir et vérifier la présentation sans analyser un réseau |
| `__main__.py` | Point d'entrée GUI/CLI, diagnostic et exports |
| `install-hardscanner.py` | Vérification locale, création de `.venv` sans pip ni réseau, raccourcis Linux |
| `launch-hardscanner.sh` / `.bat` | Choix d'un interpréteur compatible ; Tkinter exigé uniquement pour la GUI |

Les processus Nmap reçoivent une liste d'arguments, sans shell. Les cibles sont limitées à des IPv4/CIDR et à 4 096 adresses uniques. Les scripts d'audit viennent d'une liste explicite, pas de l'ensemble de la catégorie `vuln`. Le relancement privilégié Linux demande une décision explicite et une authentification système ; le mot de passe n'est jamais traité par HardScanner.

Les statuts séparent la réponse observée (`up`), l'adresse sans preuve (`unconfirmed`) et le cache voisin (`observed`). Cette séparation évite de compter toutes les cibles `-Pn` comme actives. Les cartes utilisent les préfixes connus, sans fabriquer de masque `/24` à partir d'une adresse isolée.

## Changements d'utilisation de la version 0.2.0

Le moteur lit le XML Nmap pendant son écriture avec un parseur incrémental. Seuls les éléments `<host>` entièrement reçus deviennent des observations. Des instantanés indépendants alimentent la GUI ; le thread graphique ne manipule pas directement le processus Nmap. Un arrêt ou une erreur après réception d'équipements conserve ces observations et marque le rapport comme partiel, même pendant la première étape.

L'intensité de recherche des versions est configurable de 0 à 9, avec **7 par défaut**. La limite par hôte est configurable et désactivée par défaut (**0**). La limite globale reste de **900 secondes** par défaut. Les paramètres sont validés avant lancement et exposés dans la GUI comme dans la CLI. Le choix du chemin Nmap et le diagnostic local facilitent les installations où l'exécutable n'est pas dans le `PATH`.

Les préférences et l'historique GUI sont distincts des exports demandés par l'utilisateur. Les rapports automatiques utilisent des noms générés en interne, passent la validation du modèle et sont écrits par remplacement atomique. La rétention vise uniquement ces noms et conserve 30 analyses. Les démonstrations ne sont pas archivées automatiquement et ne remplacent pas les cibles de travail. Sous POSIX, les nouveaux fichiers sont privés (`0600`) ; il ne s'agit pas d'un stockage chiffré.

L'installateur vérifie Python/Tk sans ouvrir de fenêtre. Il prépare un environnement avec `venv --without-pip`, sans téléchargement. Un `.venv` existant incompatible n'est jamais écrasé implicitement. Sous Linux, il génère un fichier `.desktop` dans le projet ; l'option `--desktop` installe également ce raccourci dans le menu utilisateur. Le lanceur permet les commandes CLI et les exports même si Tkinter est absent.

## Identification et droits dans la version 0.3.0

L'inventaire ajoute des requêtes d'identité SMB/RDP/NetBIOS à la détection des services, indépendamment des contrôles de sécurité. Le XML conserve désormais le type de système annoncé par chaque service. L'estimation finale précise sa source ; `os_accuracy` reste réservé au pourcentage d'une empreinte Nmap. Une déduction à partir d'une bannière ne reçoit pas de pourcentage inventé. Un port ouvert seul ne constitue jamais une identité Windows, et les versions NTLM communes à plusieurs éditions ne sont pas transformées en édition précise.

L'option `-O` n'ajoute plus `--osscan-limit`, qui excluait certains hôtes avant même la tentative d'empreinte. Une empreinte insuffisante reste possible. Une déclaration SMB explicite prend le relais d'une empreinte inférieure à 90 % ; le nom initial et son véritable pourcentage restent dans les preuves, tandis que le système retenu ne reprend pas ce pourcentage. Les observations contradictoires restent visibles et les exports ne présentent pas une absence d'identification comme une certitude sur le système. Le profil Découverte reste limité à la présence réseau.

Les champs `hardware` et `hardware_source` sont indépendants du système estimé et de sa source. Un indice Raspberry Pi dans le fabricant de l'interface ou le nom d'hôte ne devient pas une affirmation de distribution Linux. Les anciens JSON, dépourvus de ces nouveaux champs facultatifs, restent lisibles. Les sorties HTML/SVG échappent ces données distantes ; les nouvelles colonnes CSV reçoivent la même protection contre les formules que le reste de l'inventaire.

La GUI propose un relancement administrateur sous Linux lorsque l'utilisateur sélectionne une option qui l'exige. Le système assure l'authentification avec `pkexec` ou `sudo` dans un terminal ; les arguments sont transmis sans shell. Le choix automatique du terminal intervient si `pkexec` est absent ; le bouton **Redémarrer via sudo…** permet de le choisir explicitement, même si `pkexec` est installé mais inutilisable dans la session. Un transfert temporaire privé conserve les réglages et le résultat courant. La fenêtre initiale n'est fermée qu'après le démarrage effectif de la nouvelle interface. La session administrateur utilise son propre historique et ne reprend pas le dossier d'état utilisateur. Aucun scan ne démarre simplement en cochant une option ou en acceptant le relancement.

Les tests automatisés du relancement simulent l'authentification et le démarrage : ils n'accordent aucun privilège et ne valident pas tous les agents Polkit, bureaux Linux ou configurations d'affichage. Une vérification interactive dans la session de l'utilisateur reste nécessaire.

## Attribution des MAC dans la version 0.3.1

Les champs `mac_shared_with` et `mac_shared_count` signalent plusieurs IP associées à la même adresse MAC normalisée. Le compteur concerne les **autres IP**, la liste est plafonnée à 32 adresses pour éviter une croissance quadratique des rapports. Les anciennes données sans ces champs restent lisibles. La corrélation conserve les adresses IP séparées, ainsi que leur statut de présence et leurs services ; une entrée du cache voisin ne confirme pas une machine supplémentaire.

Le constructeur décrit la MAC observée, qui peut appartenir à un intermédiaire réseau. Une MAC partagée empêche d'attribuer automatiquement ce constructeur au matériel de chaque IP, notamment Raspberry Pi. Répéteur, proxy ARP, interface virtuelle et interface portant plusieurs IP sont des explications possibles ; aucun lien physique ni conflit d'IP n'est déduit. Les rapports HTML/SVG/CSV affichent l'ambiguïté, les IP associées et les sources, avec échappement des données distantes. Les exports corrèlent aussi les anciens rapports sur une copie, sans modifier les observations affichées ni recalculer leur système d'exploitation.

Les pourcentages Nmap sont présentés comme des correspondances d'empreintes et non comme une probabilité ni une garantie de version précise. Pendant l'analyse, les compteurs restent provisoires ; seules les fiches XML complètes reçues sont disponibles. La sélection de toutes les options sur un sous-réseau peut épuiser la limite globale avant les étapes suivantes.

Une contradiction entre familles d'OS est signalée dans la synthèse plutôt que masquée par un fort pourcentage d'empreinte. Les observations et leur pourcentage sont conservés séparément. Les noms de services compatibles Windows, notamment NetBIOS, ne deviennent pas une preuve de PC Windows. Une description SNMP HP corroborée par un service d'impression identifié peut renseigner le matériel probable, sans inventer de modèle ni de version d'OS embarqué.

## Portée et suites possibles

La version 1.0.0 est un outil IPv4 de découverte, d'inventaire et de contrôle de configuration, avec un test ciblé MS17-010 dans sa liste NSE. Elle n'assure pas une détection exhaustive, une topologie physique ni un audit complet des vulnérabilités. Il n'y a pas de corrélation automatique avec une base CVE ni d'inventaire authentifié.

Les extensions utiles seraient l'import de baux DHCP et de tables ARP des routeurs, puis SNMP/LLDP pour les liens physiques, l'historique comparatif des scans, IPv6 et une corrélation CVE fondée sur des identifiants fiables et des avis éditeur. Chacune doit conserver la provenance et le niveau de confiance des informations.

Les tests du paquet sont dans `tests/test_hardscanner*.py`. Ils couvrent les erreurs de saisie, les profils Nmap, les réponses supposées par `-Pn`, les préfixes réseau, les caches ARP, l'interprétation NSE, les exports, les écritures atomiques, la rétention et l'installation. La lecture XML progressive est exercée avec des flux contrôlés. Un test d'intégration activé explicitement lance le vrai Nmap contre un serveur HTTP temporaire et un port fermé sur `127.0.0.1`, avec DNS désactivé ; il vérifie notamment l'identification du service et la publication d'un instantané. La CI définit ce scénario Linux ainsi que des vérifications GUI Linux/Windows. Leur existence ne constitue pas un compte rendu de réussite d'une exécution particulière.

Aucune validation générale sur un LAN réel, des VLAN ou des appareils fragiles n'est revendiquée par cette documentation. Les fixtures et le test loopback ne remplacent pas une recette sur les réseaux et équipements réellement administrés.
