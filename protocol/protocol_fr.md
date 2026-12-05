# Protocole figé (23 novembre 2026, avant l'étude principale)

Titre de travail : « Complete Yet Blind: How Firmware SBOMs Miss Known Vulnerabilities, Measured against Build-Time Ground Truth ».

Ce document fixe le protocole avant toute mesure sur le corpus principal. Les résultats du pilote (20 images, `pilot/`) ont servi à le concevoir ; ils ne font pas partie du corpus principal. Toute modification ultérieure sera ajoutée en fin de document, datée et justifiée.

## 1. Corpus

- **Versions :** 21.02.7, 22.03.7, 23.05.6, 24.10.0, 24.10.8 et 25.12.6.
  - Les deux points de la branche 24.10 permettent de suivre une même branche dans le temps.
  - La 25.12.6 est la première version dont la base de paquets est au format apk.
- **Plateformes (10, présentes dans les six versions) :**
  - ath79/generic, lantiq/xrx200 (MIPS gros-boutiste) ;
  - ramips/mt7621, ramips/mt76x8 (MIPS petit-boutiste) ;
  - ipq40xx/generic, mvebu/cortexa9 (ARMv7) ;
  - mediatek/mt7622, rockchip/armv8, bcm27xx/bcm2711 (ARMv8) ;
  - x86/64.
- **Appareils :** pour chaque version et plateforme, 3 profils tirés au hasard (graine fixe « release|target ») parmi ceux qui ont une image SquashFS de type sysupgrade ou combined ; tous les profils s'il y en a moins de 3. Corpus attendu : environ 156 images.
- **Intégrité :** chaque image est vérifiée par l'empreinte SHA-256 publiée dans `profiles.json`. Une image dont l'empreinte ne correspond pas, ou dont le système de fichiers racine ne peut pas être extrait, est exclue et comptée.

## 2. Vérité terrain

- **Inventaire :** la base de paquets écrite dans l'image à la compilation (opkg : `/usr/lib/opkg/status` ; apk : `/lib/apk/db/installed`), recoupée avec le manifeste publié.
- **Fichiers de chaque paquet :** listes `info/*.list` (opkg) ou entrées de la base apk.
- **Identité amont de chaque paquet :** le CPE déclaré par OpenWrt lui-même. On prend le champ `CPE-ID` de l'index officiel des paquets pour 21.02 à 24.10, et la variable `PKG_CPE_ID` du Makefile au commit de la version pour 25.12. L'analyseur des Makefiles est validé contre les index sur les versions où les deux existent.

## 3. Conditions et chaînes mesurées

| Code | SBOM | Scanner |
|---|---|---|
| A | Syft sur l'image publiée | Grype |
| B | Syft sur l'image dont la base de paquets est supprimée (cas des fabricants) | Grype |
| T-A, T-B | Trivy (`rootfs`), mêmes deux conditions | Trivy |
| C-A, C-B | cve-bin-tool, mêmes deux conditions, base de vulnérabilités initialisée depuis le miroir JSON du NVD | cve-bin-tool |
| O | SBOM officiel d'OpenWrt (`*.bom.cdx.json`, à partir de 23.05.1 ; donc 23.05.6, 24.10.x et 25.12.6) | Grype |
| R | Réparation d'identité par règles appliquée au SBOM A | Grype |

La réparation R n'utilise que des règles, sans apprentissage automatique :
1. type générique ;
2. version amont sans suffixe de révision ;
3. CPE remplacé par le CPE déclaré par OpenWrt ;
4. puis filtrage des CVE corrigées par des correctifs rétroportés.

Les étapes 1 à 3 donnent la condition R0 (avant filtrage) ; l'étape 4 donne R.

**Versions figées :** Syft v1.57.2, Grype v0.122.1, Trivy v0.76.2, cve-bin-tool 3.4, et unsquashfs de la distribution du conteneur. Les dates de construction des bases de vulnérabilités de Grype, Trivy et cve-bin-tool sont enregistrées. L'instantané NVD de l'oracle est pris le même jour.

## 4. Oracle de vulnérabilités

Pour chaque paquet de la vérité terrain qui a un CPE déclaré et une version amont exploitable :
1. **Requête :** toutes les CVE du NVD dont une configuration cite le couple fournisseur:produit (API 2.0, `virtualMatchString`).
2. **Version :** une CVE est retenue si la version amont tombe dans une plage marquée vulnérable : version exacte, ou bornes `versionStart*` / `versionEnd*`. Les nœuds de plateforme (ET) sont ignorés, simplification déclarée.
3. **Rétroportages :** une CVE est retirée si son identifiant apparaît dans un fichier du dossier `patches/` du paquet source au commit de la version (nom du fichier ou contenu).
4. **Hors oracle, mais comptés et rapportés à part :**
   - le noyau et ses modules ;
   - les paquets sans CPE déclaré ;
   - les paquets dont la version amont est un instantané Git (par exemple `2024.09.15~5ace39b0`) et ne peut donc pas être comparée à des plages de versions.
5. **Audit :** environ 50 paires paquet-CVE, tirées au hasard dans l'oracle et parmi les fausses alertes, sont vérifiées à la main par l'auteur. Le taux d'accord est rapporté.

## 5. Mesures

- **Inventaire (QR1) :**
  - rappel et précision des paquets par nom normalisé ;
  - exactitude des versions ;
  - couverture par fichier : un composant trouvé dans un fichier du paquet P compte pour P.
- **Identité (QR2) :**
  - taux de purl et de CPE ;
  - CPE dont la version porte le suffixe de révision ;
  - doublons ;
  - versions inconnues ;
  - présence des éléments minimaux de BSI TR-03183-2 v2.1.0 et de CISA 2026 : nom, version, fournisseur, identifiant unique, empreinte, dépendances, licence, auteur et date du SBOM.
- **Détection (QR3) :**
  - rappel des CVE de l'oracle par chaîne et par condition ;
  - fausses alertes, ventilées en trois catégories : CVE corrigée par rétroportage, version hors plage, produit erroné ;
  - causes des manques : aiguillage, nommage, version, binaire seul. Les conditions A, A3 (retypage seul, comme dans le pilote) et R0 permettent d'attribuer la part de chaque cause.
- **Expérience naturelle (QR4) :** comparaison de 24.10.8 et 25.12.6 sur les mêmes plateformes.
- **Statistiques :** moyennes par version et par condition, avec intervalles à 95 % par bootstrap (2 000 tirages) en grappes par couple version × plateforme, car les images d'une même plateforme partagent leurs paquets. Pas de test de signification multiple ; les différences sont rapportées avec leur intervalle.

## 6. Hypothèses posées avant l'étude principale

- **H1.** Trivy ne produit aucun composant sur aucune image OpenWrt, quel que soit le format de la base.
- **H2.** Pour les versions opkg, le rappel des CVE de l'oracle par la chaîne A est inférieur à 20 %, et A et B diffèrent de moins de 5 points.
- **H3.** Le retypage seul (A3) augmente le rappel sans dépasser 50 %. La réparation complète R0 dépasse 80 %.
- **H4.** Le format apk (25.12.6) porte le taux de purl à plus de 95 % sans faire dépasser 50 % au rappel de la chaîne A.
- **H5.** Le SBOM officiel d'OpenWrt (O) obtient un rappel supérieur à celui de A, mais inférieur à 60 %.
- **H6.** Sans le filtre des rétroportages, au moins 10 % des CVE détectées par R0 sont des fausses alertes dues à des correctifs rétroportés.

Chaque hypothèse sera déclarée confirmée ou réfutée, quel que soit le résultat.

## 7. Modifications ultérieures

- **M1 (23 novembre 2026, avant la lecture de tout résultat de la campagne).** Normalisation des versions dans l'oracle : après le retrait du suffixe de révision d'OpenWrt, le suffixe « -stable » des versions amont est retiré (wolfSSL publie `5.5.3-stable`, le NVD écrit `5.5.3`). Sans cette règle, la comparaison place `5.5.3-stable` après `5.5.3` et sous-estime l'oracle pour wolfSSL. La condition R0 de la campagne, déjà lancée, n'applique pas cette règle ; si l'écart compte, une condition R (réparation complète, dont cette règle et le filtre des rétroportages) sera mesurée dans une passe complémentaire sur les SBOM R0 archivés.
- **M2 (23 novembre 2026, après la lecture des tranches 1 et 2, déclarée a posteriori).** Trois ajustements.
  - *Relevé NVD complété :* il porte sur tous les produits déclarés par les fichiers de contrôle des images (31 produits au lieu de 23), et non sur les seuls manifestes par défaut.
  - *Nouvelle classe d'alertes :* une alerte hors oracle sur un paquet de l'oracle, dont la CVE n'a aucune configuration NVD citant ce produit (par exemple, CVE « Deferred » ou « Awaiting Analysis »), est classée « non confirmable » et non « fausse alerte ».
  - *Passe complémentaire :* la base de cve-bin-tool ne s'étant pas remplie (miroir JSON vide), elle est mesurée par l'API NVD 2.0, avec la chaîne R (règle M1, puis filtre des rétroportages), sur le même corpus, avec la même archive de base Grype.
- **M3 (26 novembre 2026, déclarée a posteriori).** L'oracle fondé sur les seules configurations NVD s'est révélé incomplet. Exemple : pour CVE-2025-27809, le NVD ne cite que mbedTLS < 2.28.10, alors que la fiche CVE du CNA déclare aussi 3.0.0 ≤ v < 3.6.3 ; OpenWrt 24.10.0 embarque 3.6.2. L'oracle retient désormais une CVE si la configuration NVD **ou** les données « affected » du CNA et de l'ADP de la fiche CVE List v5 (API des services CVE) couvrent la version amont.
  - *Candidats examinés :* les CVE du relevé NVD du produit, plus toute CVE signalée sur le paquet par au moins une des chaînes mesurées. L'ensemble est identique pour toutes les chaînes, ce qui garde l'oracle indépendant de la chaîne évaluée.
  - *Source rapportée :* la provenance de chaque CVE de l'oracle (NVD seul, CNA seul, les deux).
  - *Limite déclarée :* une CVE qu'aucun scanner ne signale et que le NVD ne relie pas au produit reste hors oracle.
- **Constat d'étude (même date) :** OpenWrt ne déclare un CPE que pour environ 12 paquets non noyau sur 97 dans ses images par défaut (24.10.8 ; 13 sur 100 en 25.12.6). Dropbear, musl, nftables ou ca-bundle n'en ont pas. L'oracle ne couvre donc que les paquets à CPE déclaré, comme prévu au §4 ; la part exclue sera rapportée.
- **N1 (26 novembre 2026, contrainte de calcul, avant la lecture des résultats de la tranche 3).** À partir de la 24.10.8, chaque module noyau déclare le CPE du noyau ; un passage de Grype sur la variante R0 dure alors environ 25 minutes par image, et la tranche 3 aurait dépassé la limite de 12 heures de Kaggle.
  - *R0 :* les paquets noyau (kernel, kmod-*) ne reçoivent plus de CPE déclaré. Les CVE du noyau sont hors oracle ; le rappel de R0 n'en dépend pas. Sur les versions 21.02.7 à 24.10.0, aucun module noyau n'a de CPE déclaré : la règle ne change rien aux tranches 1 et 2.
  - *Condition O pour 24.10.8 et 25.12.6 :* reprise du passage « converted » du noyau fwsbom-oraw (même Grype, même archive de base, même conversion CPE 2.2 vers 2.3), au lieu d'un nouveau passage dans la tranche 3.
  - *Alertes noyau :* comptées sur les chaînes R (passe complémentaire) et O, qui gardent le CPE du noyau.
- **N2 (26 novembre 2026, correction de l'analyseur, trouvée en préparant la feuille d'audit).** Certaines fiches CNA écrivent la plage dans le champ « version » sous forme de texte (« < 2.41.4 », « >= 2.39, < 2.41.5 », « before 2.81 », « up to and including 2.78 », « 1.0.2 through 1.0.2h »). L'analyseur les lisait comme une version exacte. Il lit désormais les comparaisons simples et les plages à une seule clause ; les formulations à plusieurs branches (« before 1.3.22, before 2.1.10, and before 2.7.0 ») restent ignorées comme ambiguës. Effet rapporté avec les résultats.
- **N3 (26 novembre 2026, passe cve-bin-tool).** Diagnostic du 26 novembre : la voie « api2 » de cve-bin-tool 3.4 appelle un point de statistiques du NVD qui renvoie désormais du HTML, et la mise à jour par défaut s'interrompt sur une fiche de la GitLab Advisory Database qui contient plusieurs documents YAML. Une passe dédiée (fwsbom-cvebin-1 à 3, mêmes images) construit la base depuis le miroir JSON du NVD, sources GAD, OSV, Red Hat, EPSS, curl et RSD désactivées. Si la base reste vide, cve-bin-tool est déclaré inutilisable dans sa version figée et seul cet échec est rapporté.
  - *Résultat (26 novembre 2026, 20 h 39 UTC) :* le chemin « json-mirror » se termine en 20 secondes sans charger aucune fiche (CVEDataMissing, tables vides) sur les trois tranches. cve-bin-tool 3.4 est donc déclaré inutilisable dans sa version figée ; l'article rapporte les trois causes d'échec et ne mesure que Syft et Trivy.
- **Correction du constat d'étude (26 novembre 2026, corpus complet).** Dropbear porte un CPE-ID dans les fichiers de contrôle des images opkg (129 images sur 129), mais pas dans les images apk. Parmi les 53 paquets non noyau présents dans au moins 90 % des images, 47 n'ont de CPE déclaré dans aucune image (libc, ca-bundle, uhttpd, LuCI, procd, netifd, ubus, etc.) ; seuls busybox, dnsmasq, dropbear, libjson-c, ppp et ppp-mod-pppoe en ont un.
- **N4 (26 novembre 2026, base Grype du lot 3, signalé en relecture).** Le script principal exécutait `grype db update` au lieu d'importer l'archive figée, sans désactiver la mise à jour automatique au moment du scan. Les lots 1 et 2 (23 novembre) ont reçu l'archive figée du 23 novembre ; le lot 3, lancé le 26, a reçu celle du 25 novembre. Le script importe désormais l'archive figée (empreinte vérifiée) et désactive la mise à jour automatique ; le lot 3 est relancé (version 4 du noyau fwsbom-main-3) et seuls ses résultats sur l'archive figée sont utilisés.
  - *Résultat (26 novembre 2026, 22 h 41 UTC) :* le lot 3 relancé a importé l'archive figée (empreinte vérifiée, « manual import », construite le 23 novembre). Sur les 52 images, le nombre de CVE signalées par les chaînes A, A3, R0 et B est identique, image par image, à celui de la première exécution sur l'archive du 25 novembre. Les sorties de la première exécution sont conservées à part (kaggle_out_superseded/s3_db20261125) et ne sont plus utilisées.
- **N5 (27 novembre 2026, à la suite d'une relecture critique, avant l'audit).**
  - *Appariement des produits CNA/ADP :* nom exact ou alias déclaré seulement (l'appariement par sous-chaîne est retiré). Vérifié sur les données : aucune entrée de l'oracle ne dépendait d'une sous-chaîne, les chiffres sont inchangés.
  - *Sensibilité déclarée :* oracle dont les candidats viennent du seul instantané NVD (sans les CVE signalées par les chaînes). 53 des 108 entrées propres aux données des fiches CVE n'entrent que par les chaînes ; les rappels sans elles sont rapportés.
  - *Règle de décision :* le protocole n'en fixait pas ; les hypothèses sont jugées sur la moyenne poolée (choix fait après lecture des résultats) et aussi version par version. H2 est déclarée non tranchée.
  - *Intervalles :* en plus des grappes (version, cible), rééchantillonnage des versions pour les rappels poolés.
  - *Audit :* redessiné avant d'être fait. 60 paires en cinq strates de 12 (NVD ; fiche CVE seule, candidat NVD ; fiche CVE seule, candidat apporté par une chaîne ; manquées par R ; hors oracle), lignes mélangées, sans la décision ni les preuves de l'étude ; l'auteur répond à deux questions à partir des sources primaires ; accord par strate avec intervalles exacts ; la clé est conservée à part (audit/audit_key.csv).
- **N6 (27 novembre 2026, écart, avant la soumission).** L'audit manuel prévu au §4 et redessiné en N5 n'a pas été fait. Aucune réponse n'a été enregistrée et aucun accord n'a été calculé. L'article déclare l'écart et ne cite aucun résultat d'audit ; la justesse de l'oracle repose sur ses règles et sur les analyses de sensibilité rapportées (source de chaque CVE de l'oracle, oracle sans les candidats apportés par les chaînes, oracle NVD seul). Le cahier à l'aveugle (audit/audit_sheet.xlsx, sans réponse) et sa clé sont publiés pour qu'un auditeur indépendant puisse vérifier l'oracle.
