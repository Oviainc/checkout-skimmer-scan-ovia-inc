# Checkout Skimmer Scan, un original OVIA

## OVIA Inc Studio Lab

OVIA est un studio et un laboratoire qui conçoit, construit et exploite la technologie pour tout le monde, dans tout domaine : des systèmes qui répondent, apprennent, créent, immergent, sécurisent et durent, le tout géré de bout en bout.

Ce dépôt contient le balayage d'écumeurs de paiement, construit par OVIA : un vérificateur de détection défensif, local et hors ligne, pour l'écumeur de paiement publié par InfoHawk le 27 novembre 2026. L'opérateur de la boutique l'exécute sur le HTML de pages de paiement enregistrées et des fichiers de scripts locaux, et il signale les chaînes indicatrices et les formes de code du cas publié. Côté détection uniquement, sur les fichiers propres à l'opérateur.

Ce vérificateur est la porte d'entrée gratuite. La couverture de parc sous licence, avec des versions mises à jour et un triage sur un parc complet, est la couche payante qui se trouve derrière.

## Histoire

L'écumeur du Black Friday 2026 s'est caché dans la seule page qu'une boutique peut le moins se permettre de perdre, exfiltrant par WebRTC là où les surveillants de pages regardent rarement. Les faits du cas ont été vérifiés au complet contre le rapport InfoHawk avant qu'un seul motif soit encodé, et le vérificateur a été construit pour le côté de l'opérateur du comptoir : fichiers locaux, analyse statique, aucune récupération de pages en direct.

# Balayage d'écumeurs de paiement, le cas de l'écumeur WebRTC du Black Friday 2026

Un vérificateur de détection défensif, local et hors ligne, pour l'écumeur de
paiement publié par InfoHawk le 27 novembre 2026. Le vérificateur exécute une
analyse de motifs statique sur des fichiers fournis par l'opérateur de la
boutique : du HTML de pages de paiement enregistrées et des fichiers de
scripts locaux, ou un répertoire de ceux-ci, et signale les chaînes
indicatrices et les formes de code du cas publié. Python 3, bibliothèque
standard uniquement.

**Local uniquement par conception.** Les outils cyber s'exécutent sur le parc
de l'opérateur, et le vérificateur ne fait aucun appel réseau d'aucune sorte :
aucune récupération de pages en direct, aucun sondage, aucun processus
externe. Côté détection uniquement, exécuté par l'opérateur de la boutique
sur les fichiers propres à l'opérateur. Rien de ce qui est fourni au
vérificateur ne quitte la machine.

## Le cas

Source : rapport InfoHawk, 27 novembre 2026, la seule source primaire pour
les faits du cas encodés dans le vérificateur, vérifiés au complet avant
l'encodage :
https://www.infohawk.com/news/2026-11-27-black-friday-webrtc-skimmer

- Un écumeur de cartes a été planté la semaine précédant le Black Friday
  2026 sur les paiements de **Lascana, Samsonite, American Tourister, Revolve
  et FWRD**, et retiré les 24 et 25 novembre 2026 après notification.
- L'écumeur récoltait le numéro de carte, l'expiration et le CVV, plus le
  nom, l'adresse, le téléphone et le courriel, **au fur et à mesure de la
  saisie, avant la validation du paiement**.
- Sur sept étapes reconstruites, une seule était une requête web ordinaire :
  un appel de configuration de relais vers un hôte northbridgeads. Le code de
  l'écumeur arrivait en **morceaux vérifiés par SHA-256, assemblés avec
  eval**, et les données de cartes partaient par un **canal de données WebRTC
  relayé par Cloudflare TURN**, plaçant l'exfiltration hors du `connect-src`
  de la CSP et de la plupart des surveillances.
- Le ciblage ne couvrait que les **pages de paiement mobiles et tactiles**,
  donc les balayages sur ordinateur de bureau ont manqué l'écumeur.
- Trois voies de livraison : un pixel de marketing tiers modifié ; une
  configuration de bannière de consentement aux témoins portant une image
  cachée dont le gestionnaire `onerror` chargeait le script ; et un fichier
  altéré sur le CDN propre au détaillant.
- Indicateurs publiés : un motif de compartiment S3 servant des fichiers
  nommés **Insds.js** et **gtage.js** ; des hôtes northbridgeads avec les
  chemins `/_cf/ice` et `/_cf/rel` ; les chaînes **KghRtc**,
  **rtc-signal-v1** et **quickfetch**.
- Contrôle préventif nommé par la source : un **`connect-src` CSP strict sur
  les pages de paiement** bloque les deux requêtes de configuration de la
  chaîne.

**Limites de la source, portées au complet :** l'exfiltration en direct a été
capturée sur **un seul des cinq sites**, et la question de savoir si de
vraies données d'acheteurs ont été prises est **inconnue**. Aucune sortie du
vérificateur ne prétend le contraire, et aucune sortie ne relève les faits du
cas au-delà de la source.

## Vérifications

Chaque constatation porte une classe de motif, une gravité, et un extrait de
preuve (numéro de ligne plus la ligne source, rognée).

1. **Indicateurs connus (critique).** Les chaînes, hôtes, chemins et noms de
   fichiers publiés : `KghRtc`, `rtc-signal-v1`, `quickfetch`,
   `northbridgeads`, `/_cf/ice`, `/_cf/rel`, `Insds.js`, `gtage.js`, appariés
   sans égard à la casse, n'importe où dans un fichier fourni. Une URL de
   script ou de ressource sur un motif de compartiment S3 sans nom de fichier
   d'écumeur est cotée **élevée** : le cas servait des fichiers d'écumeur
   depuis un tel motif, et un script hébergé sur S3 sur une page de paiement
   a besoin d'un propriétaire nommé.
2. **Forme d'exfiltration WebRTC (critique / élevée).**
   `RTCPeerConnection` plus `createDataChannel` dans un script de paiement
   est coté **critique** ; une connexion de pair seule est cotée **élevée**.
   Un relais TURN configuré dans `iceServers` est coté **élevé**. Un `send`
   de canal de données combiné à des références de champs de paiement dans le
   même script est coté **critique** : la forme d'exfiltration complète du
   cas.
3. **Forme de récolte de champs de carte (élevée).** Des références de
   champs de paiement (au moins deux parmi numéro de carte / expiration /
   CVV) ou une capture d'entrées sur tout le formulaire, combinées à un canal
   sortant quelconque dans le même script (fetch, XMLHttpRequest,
   sendBeacon, balise image, WebSocket, canal de données WebRTC), sont cotées
   **élevées**. Des références de champs plus une capture sur tout le
   formulaire, sans canal sortant dans les fichiers fournis, sont cotées
   **moyennes** : la moitié capture de la forme, la moitié sortante se
   trouvant possiblement dans un fichier non fourni.
4. **Forme de livraison de code (élevée).** `eval` ou le constructeur
   `Function` sur du code tenu en chaînes ; un condensé SHA-256
   (`subtle.digest`) dans un script qui assemble aussi du code : un
   assemblage de morceaux vérifié par intégrité, la forme de livraison du
   cas ; et des éléments de script créés et insérés depuis le code, qui
   chargent ce que l'extrémité distante sert au moment de l'exécution.
5. **Forme de voie de livraison (moyenne / élevée).** Une balise image avec
   un gestionnaire `onerror` est cotée **élevée**, cachée ou visible : la
   voie de la bannière de consentement du cas. Chaque src de script externe
   sur une page fournie est inventorié dans le rapport ; chaque src distant
   (tiers) est aussi coté **moyen**, parce que le cas a voyagé sur des tiers
   légitimes et que chaque script distant sur une page de paiement s'exécute
   avec un accès complet au formulaire. La troisième voie, un fichier altéré
   sur le CDN propre à la boutique, est couverte en fournissant le fichier du
   CDN lui-même comme entrée : les vérifications de forme jugent le contenu
   des fichiers de première partie sans aucun passe propre pour un chemin de
   première partie, et le rapport imprime la note de voie à chaque exécution.
6. **Posture CSP (moyenne).** Le vérificateur analyse une CSP depuis une
   balise meta dans une page fournie, ou depuis une chaîne `--csp` pour les
   pages dont la politique arrive comme en-tête HTTP. Aucune CSP du tout sur
   une page de paiement est cotée **moyenne** ; une CSP sans `connect-src`
   est cotée **moyenne** ; un `connect-src` générique est coté **moyen**. Un
   `connect-src` présent et exact ne gagne aucune constatation : la posture
   que la source nomme comme le contrôle préventif.

## Utilisation

```bash
python3 skimmer_scan.py checkout.html
python3 skimmer_scan.py checkout.html checkout.js vendor.js
python3 skimmer_scan.py ./saved-checkout-files/
python3 skimmer_scan.py checkout.html --csp "default-src 'self'; connect-src 'self'"
python3 skimmer_scan.py ./saved-checkout-files/ --json
```

Arguments : un ou plusieurs fichiers ou répertoires (les répertoires sont
parcourus à la recherche de fichiers `.html`, `.htm`, `.js`, `.mjs` et
`.txt`), `--csp` (un en-tête ou une valeur meta CSP à juger), `--json`
(sortie lisible par machine).

Exemple d'exécution contre les exemples empoisonnés :

```bash
python3 skimmer_scan.py samples/poisoned-checkout.html samples/poisoned-skimmer.js
# VERDICT: INDICATORS FOUND, exit code 1
python3 skimmer_scan.py samples/clean-checkout.html
# VERDICT: NO PATTERNS FOUND ON SUPPLIED FILES, exit code 0
```

Codes de sortie : `1` sur INDICATORS FOUND, `0` sinon (y compris SUSPICIOUS
PATTERNS), `2` en cas d'erreur d'utilisation ou d'entrée.

## Verdicts

- **INDICATORS FOUND** : au moins une constatation critique : une chaîne
  indicatrice publiée, ou la forme d'exfiltration WebRTC complète. Traiter la
  page comme compromise jusqu'à ce que le code correspondant soit expliqué :
  retirer la page et chaque script de l'inventaire du flux de paiement,
  préserver les fichiers fournis et les originaux côté serveur pour
  l'enquête, et faire tourner tout ce que la page a pu toucher.
- **SUSPICIOUS PATTERNS** : constatations élevées ou moyennes uniquement :
  des formes qui correspondent à un comportement d'écumeur sans indicateur
  publié. Chaque constatation nomme la forme et la preuve ; chaque script
  signalé a besoin d'un propriétaire nommé et d'une raison d'affaires écrite,
  ou d'un retrait de la page de paiement.
- **NO PATTERNS FOUND ON SUPPLIED FILES** : aucun motif encodé n'a
  correspondu, avec la réserve permanente imprimée sur chaque rapport : un
  balayage statique des fichiers fournis uniquement. Un fichier de CDN
  altéré, un changement de gestionnaire de balises après la capture, ou du
  code livré uniquement aux sessions mobiles et tactiles peuvent ne pas
  apparaître dans les fichiers fournis. Un verdict propre n'est jamais une
  promesse qu'un paiement est libre d'écumeurs.

## Limites

- **Fichiers fournis uniquement.** Le vérificateur ne récupère jamais une
  page en direct. Un verdict couvre exactement les fichiers fournis, dans
  l'état capturé. Enregistrer les pages de paiement et les scripts depuis le
  rendu mobile et tactile aussi bien que celui de bureau : le cas ne ciblait
  que le mobile et le tactile, et une capture de bureau aurait manqué le code
  de l'écumeur au complet.
- **Motifs statiques, pas comportement.** Le vérificateur lit la forme du
  code, pas le comportement à l'exécution. L'obscurcissement au-delà des
  formes encodées, l'écumage côté serveur, et la compromission du processeur
  de paiement se situent hors de la portée des vérifications.
- **Les indicateurs sont liés au cas.** Les chaînes critiques proviennent
  d'un seul cas publié. Une famille d'écumeurs différente, avec des chaînes
  différentes, ne gagne des constatations que par les formes génériques
  (vérifications 2 à 5), à gravité élevée ou moyenne.
- **Le motif S3 est une invite, pas un verdict.** Des boutiques légitimes
  hébergent des ressources sur S3. La constatation élevée demande un
  propriétaire nommé et une raison d'affaires ; les constatations critiques
  commencent aux noms de fichiers et aux chaînes publiés.
- **CSP jugée telle que fournie.** Une politique livrée comme en-tête HTTP
  n'apparaît jamais dans les fichiers de pages enregistrées ; fournir la
  valeur de l'en-tête avec `--csp`. Un `connect-src` strict bloque les
  requêtes de configuration de la chaîne publiée, selon la source : le canal
  de données lui-même voyage par WebRTC, donc la CSP est une couche, pas
  toute la défense.
- **Les limites de la source tiennent.** L'exfiltration en direct a été
  capturée sur un seul des cinq sites du cas, et la question de savoir si de
  vraies données d'acheteurs ont été prises est inconnue. Les constatations
  décrivent du code trouvé dans les fichiers fournis, jamais un tort causé
  aux acheteurs.

## Tests

Les tests unitaires hors ligne couvrent chaque classe de vérification
(indicateurs, y compris chaque chaîne publiée et le motif S3, formes WebRTC,
combinaisons de récolte, formes de livraison de code, voies de livraison,
analyse et posture CSP), l'inventaire des scripts externes, les fichiers
d'exemple de bout en bout, les verdicts et les codes de sortie de l'interface
en ligne de commande, l'analysabilité de la sortie JSON, et un test de garde
confirmant qu'aucun module réseau ou de génération de processus n'apparaît
dans le code source du vérificateur :

```bash
python3 -m unittest test_skimmer_scan -v
```

53 tests, tous réussis à la livraison.

## Sources

- InfoHawk, rapport sur l'écumeur WebRTC du Black Friday, 27 novembre 2026 : https://www.infohawk.com/news/2026-11-27-black-friday-webrtc-skimmer

Des questions ?

Licence : gratuit à exécuter et à lire. Toute personne peut télécharger, exécuter et lire cet outil, y compris au sein d'une entreprise, sans frais. La redistribution, la revente, l'hébergement en tant que service et l'intégration dans un produit payant requièrent une licence écrite d'OVIA. La couverture de parc sous licence, les versions mises à jour et le triage sur l'ensemble d'un parc sont payants. Copyright OVIA. Tous les autres droits réservés.
