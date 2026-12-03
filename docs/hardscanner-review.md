# Revue technique — Network Mapper vers HardScanner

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
| `scanner.py` | Validation des cibles et ports, commandes Nmap explicites, processus annulable, décodage XML et preuves de présence |
| `audit.py` | Interprétation prudente des services et scripts ; distinction des états NSE positifs et négatifs |
| `reporting.py` | Rapports HTML autonomes, carte SVG, exports JSON et CSV ; échappement des données reçues |
| `gui.py` | Interface Tk/ttk ; tâches longues dans un thread, événements relayés au thread Tk |
| `demo.py` | Jeu de données fictif pour découvrir et vérifier la présentation sans analyser un réseau |
| `__main__.py` | Point d'entrée GUI/CLI, diagnostic et exports |

Les processus Nmap reçoivent une liste d'arguments, sans shell. Les cibles sont limitées à des IPv4/CIDR et à 4 096 adresses uniques. Les scripts d'audit viennent d'une liste explicite, pas de l'ensemble de la catégorie `vuln`. Les privilèges supplémentaires restent une décision de lancement, sans élévation automatique.

Les statuts séparent la réponse observée (`up`), l'adresse sans preuve (`unconfirmed`) et le cache voisin (`observed`). Cette séparation évite de compter toutes les cibles `-Pn` comme actives. Les cartes utilisent les préfixes connus, sans fabriquer de masque `/24` à partir d'une adresse isolée.

## Portée et suites possibles

La première version est un outil IPv4 de découverte, d'inventaire et de contrôle de configuration. Elle n'assure pas une détection exhaustive, une topologie physique ni un audit complet des vulnérabilités. Il n'y a pas de corrélation automatique avec une base CVE ni d'inventaire authentifié.

Les extensions utiles seraient l'import de baux DHCP et de tables ARP des routeurs, puis SNMP/LLDP pour les liens physiques, l'historique comparatif des scans, IPv6 et une corrélation CVE fondée sur des identifiants fiables et des avis éditeur. Chacune doit conserver la provenance et le niveau de confiance des informations.

Les tests du paquet sont dans `tests/test_hardscanner*.py`. Ils couvrent les erreurs de saisie, les profils Nmap, les réponses supposées par `-Pn`, les préfixes réseau, les caches ARP, l'interprétation NSE et les exports. Les validations réalisées sur des fixtures ne remplacent pas une recette sur les réseaux et équipements réels à administrer.
