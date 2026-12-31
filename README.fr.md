<p align="center">
  <a href="assets/aph-logo.svg"><img src="https://cdn.jsdelivr.net/gh/ZimaBlueAI/APH@f62c6a0cb8313bce49580c9d03a1ccca9ad3ad7d/assets/aph-banner.svg" width="100%" alt="APH · Agent Privacy Hooks"></a>
</p>

<p align="center">
  <a href="README.md" lang="zh-CN">中文</a> &nbsp;·&nbsp; <a href="README.en.md" lang="en">English</a> &nbsp;·&nbsp; <strong>Français</strong>
</p>

# APH · Protéger vos données

**Quels assistants de code sont actifs ? Que se passe-t-il si l’un d’eux tente de lire une clé privée SSH ?** APH affiche leur activité locale, vérifie les appels d’outils selon vos règles et vous avertit quand des fichiers changent. Un seul exécutable Rust fonctionne sous Windows, macOS et Linux sans faire appel à un modèle de langage.

<p align="center">
  <a href="#démarrage-rapide">Début</a> &nbsp;·&nbsp; <a href="#suivre-lactivité">Activité</a> &nbsp;·&nbsp; <a href="#connecter-un-client">Hooks</a> &nbsp;·&nbsp; <a href="#surveiller-des-fichiers">Fichiers</a> &nbsp;·&nbsp; <a href="#documentation-hors-ligne">Guides</a>
</p>

<p align="center">
  <a href="assets/aph-architecture.fr.svg"><img src="https://cdn.jsdelivr.net/gh/ZimaBlueAI/APH@f62c6a0cb8313bce49580c9d03a1ccca9ad3ad7d/assets/aph-architecture.fr.svg" width="840" alt="Les processus et journaux donnent un relevé d’activité. APH évalue les appels d’outils et peut signaler les modifications de fichiers."></a>
</p>

**Pour consulter l’activité, lancez `aph session` après l’installation.** Pour bloquer un appel, le client doit interroger `aph check` avant l’exécution de l’outil et appliquer la décision reçue.

## Démarrage rapide

Une fois Rust et Cargo installés, lancez la commande adaptée à votre système depuis la racine du dépôt. Le script copie le programme, la configuration et les guides hors ligne dans `~/.aph/`, puis ajoute `~/.aph/bin` à votre variable `PATH`.

**Windows · PowerShell**

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

**macOS / Linux**

```sh
bash ./scripts/install.sh
```

Si vous disposez déjà d’un paquet précompilé, extrayez-le et lancez `.\deploy.ps1` ou `bash ./deploy.sh`. Ouvrez un nouveau terminal pour vérifier l’installation, consulter la politique active et examiner l’activité de sept assistants.

```sh
aph doctor
aph status
aph session --agent cursor,trae,qodor,orca,codewhale,deepseek-harness,opencode
```

La dernière commande affiche les processus correspondants et les fichiers journaux récents. Si rien ne s’affiche, vérifiez les noms des outils et les sources disponibles avec `aph session --list`.

## Suivre l’activité

Le catalogue de la version 0.3.0 comprend **79 assistants de programmation et outils en ligne de commande**. Pour 49 outils, APH vérifie les noms des processus et les dossiers susceptibles de contenir des journaux. Pour les 30 autres, il vérifie uniquement les noms des processus. Le catalogue recense les outils pris en charge, quelle que soit votre installation.

```sh
aph session --list
aph session --watch 5
```

Par défaut, APH recherche les fichiers modifiés au cours des 48 dernières heures. Avec `--watch 5`, il attend cinq secondes après chaque contrôle. Un terminal interactif affiche la progression et un compte à rebours. **Ctrl+C** arrête la surveillance et laisse les assistants en cours d’exécution. Utilisez `--no-color` ou définissez `NO_COLOR` pour un affichage en texte brut.

| Objectif | Commande |
| --- | --- |
| Suivre Cursor, TRAE et Qoder | `aph session --agent cursor,trae,qoder --watch 5` |
| Examiner les deux dernières heures des journaux d’Orca et d’OpenCode | `aph session --agent orca,opencode --hours 2` |
| Consulter les événements Goal et les quotas de Codex | `aph session --agent codex` |

APH regroupe les alias par outil. Vous pouvez utiliser `qodor` pour Qoder, `codew` ou `deepseek-tui` pour CodeWhale et `dsh` pour DeepSeek Harness.

### Filtrer par sous-module

Remplacez `./submodules` par le dossier parent des sous-modules locaux. Affichez les correspondances, puis recueillez trois relevés.

```sh
aph session --list --submodules "./submodules"
aph session --submodules "./submodules" --watch 5 --count 3 --format json
```

APH compare les noms des sous-dossiers directs au catalogue, qui inclut notamment Gemini CLI, Pi, ForgeCode, OpenHands et Hermes Agent. Il ne lit pas le code source des sous-modules et n’enregistre aucun hook. Chaque ligne JSON contient un relevé. Si `partial: true` apparaît, les données sont incomplètes. Un résultat vide ne permet alors pas d’exclure toute activité.

Les noms de processus et les modifications de journaux sont des indices. Les commandes brèves, les processus hébergés par un interpréteur et les tâches distantes peuvent passer inaperçus. Seul le suivi de Codex analyse aussi la fin des journaux récents pour repérer les événements Goal et les dépassements de quota.

## Connecter un client

Essayez cette requête fictive dans PowerShell ou Bash. Seul le chemin est transmis au moteur de règles. APH n’ouvre pas la clé privée dans cet exemple.

```sh
echo '{"tool_name":"Read","tool_input":{"file_path":"~/.ssh/id_rsa"}}' | aph check --agent cursor --format standard
```

Avec les politiques fournies, vous devriez obtenir `deny` dans le champ `decision` et `CRED-001` dans `rule_id`. Remplacez le chemin par `./README.md` pour tester une lecture autorisée. Consultez les décisions locales avec `aph audit --today`.

1. Lancez `aph install --agent cursor` pour prévisualiser l’intégration. L’option `--apply` consigne l’installation. Il reste à configurer le hook dans le client.
2. Avant chaque appel, transmettez l’événement JSON à APH sur l’entrée standard. Le client exécute l’outil si la réponse est `allow`, attend votre confirmation pour `ask` et annule l’appel pour `deny`.
3. Testez les trois cas avec des données fictives dans votre version du client. Vérifiez qu’une opération refusée ne s’exécute pas. Le protocole des hooks peut varier selon la version.

### Exemples d’adaptateurs

[Claude Code](adapters/claude-code/README.md) · [Antigravity](adapters/antigravity/README.md) · [Codex](adapters/codex/README.md) · [Grok Build](adapters/grok-build/README.md) · [OpenCode](adapters/opencode/README.md) · [CodeWhale](adapters/codewhale/README.md) · [TRAE, Qoder, DeepSeek Harness](adapters/domestic-agents/README.md)

<details>
<summary>Profils, masquage des secrets et contrôles complémentaires</summary>

Consultez la politique active avec `aph status` et choisissez le profil de recherche avec `aph profile use research`. Les profils disponibles sont `default`, `commercial`, `research` et `strict`. Par défaut, le journal d’audit omet les commandes et les données brutes.

| Étape | Utilisation |
| --- | --- |
| Avant l’appel | `aph check` examine les demandes d’identification, les accès aux secrets et aux fichiers sensibles, les opérations irréversibles, les modifications de règles et les requêtes réseau. |
| Au retour de l’outil | `aph sanitize --max-lines 80` lit l’entrée standard, masque les secrets et limite le nombre de lignes. |
| Avant la fin de la tâche | `aph gate-stop --verify-cmd "cargo test"` exécute le contrôle indiqué. Utilisez uniquement des commandes de confiance. |
| Contrôle de l’installation | `aph verify` affiche les empreintes des fichiers. `aph test --all` exécute dix catégories de tests. |
| Examen des règles et des extensions | `aph rules-audit` examine les consignes du projet. `aph skill-scan` signale les contenus suspects dans les extensions. |

Les règles de recherche couvrent les données biologiques et cliniques, la géomatique, la fabrication avancée, les simulations physiques, la chimie et les matériaux, les mathématiques et les algorithmes, ainsi que la défense et le contrôle des exportations. Comparez les politiques [de recherche](policies/research.toml) et [par défaut](policies/default.toml).

</details>

## Surveiller des fichiers

Remplacez `./data` par un dossier de test. Choisissez la première commande pour surveiller ce dossier seul ou la seconde pour lancer Codex en parallèle.

```sh
aph watch --guard ./data --mode alert
aph run --guard ./data --mode alert -- codex
```

Le mode `alert` signale les changements détectés sans les annuler. Avant d’essayer `rollback`, vérifiez sur une copie de test que vous disposez d’un état de référence et d’instantanés. Pour les données qui doivent rester sur place, utilisez l’isolation du système d’exploitation et l’inférence locale.

## Protection IP et géolocalisation (L1–L4)

Défense en Rust sûr (sans dépendance tierce, sans modification binaire et sans déchiffrement TLS) contre la collecte d’IP locale, le scan LAN, la géolocalisation OS, les fuites WebRTC/DNS et les requêtes GeoIP/télémétrie :

```sh
# L1 : masquer IPv4 locale/publique, MAC/BSSID et GPS (auto avec APH_PRIVACY_SHIELD=1)
echo 'ip=192.168.1.42 mac=aa:bb:cc:dd:ee:ff' | aph sanitize --redact-net-geo

# L2 + L4 : mode cloud (garde ChatGPT/Codex/Claude actifs ; bloque GeoIP/télémétrie/LAN)
aph launch cursor --privacy-shield --with-net-proxy --upstream socks5h://127.0.0.1:1080
aph launch codex --privacy-shield --with-net-proxy --upstream socks5h://127.0.0.1:1080

# Mode hors ligne local uniquement (bloque TOUT domaine externe, y compris chatgpt.com)
aph launch codex --privacy-shield --with-net-proxy --offline-local-only

# L3 : audit en lecture seule et scripts réversibles (localisation OS + coupe-circuit)
aph privacy audit
aph privacy harden --agent cursor --proxy-port 18080 --out aph-harden.ps1
aph privacy harden --revert --out aph-revert.ps1

# L4 : proxy local en liste blanche et bac à sable durci
aph net-proxy --bind 127.0.0.1:18080 --upstream socks5h://127.0.0.1:1080 --require-upstream
aph sandbox plan --workspace . --privacy-shield --proxy-port 18080
```

> **Limite TCP/IP :** Une API cloud voit toujours l’IP source de connexion. Pour masquer votre IP publique réelle, passez par `--upstream socks5h://...` avec `--require-upstream` et le coupe-circuit L3, ou utilisez des modèles locaux avec `--offline-local-only`.

## Examiner et gérer les journaux de session

La première commande affiche les cinq fichiers les plus volumineux sans rechercher de secrets. La seconde signale les fuites potentielles de gravité élevée ou critique.

```sh
aph session scan --no-secrets --top 5
aph session leaks --min-severity high
```

<details>
<summary>Simuler une sauvegarde, un nettoyage ou une restauration</summary>

Ces simulations sont indépendantes. Pour restaurer des fichiers, indiquez une sauvegarde existante. Vérifiez les chemins et la liste des fichiers avant d’ajouter `--apply` à la commande choisie.

```sh
aph session backup --to ./aph-backup --redact-backup
aph session clean --mode slim --min-size-mb 100 --keep-tail-mb 4
aph session restore --from ./aph-backup
```

Une sauvegarde expurgée ne permet pas de récupérer les secrets masqués. Les nouvelles sources en lecture seule sont exclues par défaut des sauvegardes et du nettoyage. Les sources définies dans `~/.aph/session-sources.toml` peuvent être incluses dans ces opérations. Limitez-les aux dossiers réservés aux journaux. Voir [session-sources.example.toml](policies/session-sources.example.toml).

</details>

## Documentation hors ligne

```sh
aph docs --lang fr --open
```

Cette commande ouvre les guides locaux dans le navigateur. La page d’accueil permet de composer une commande. En haut de chaque page, choisissez le français, le chinois ou l’anglais. Vous pouvez aussi ouvrir `docs/fr/index.html` depuis une copie locale du dépôt.

[Générateur de commandes](docs/fr/index.html) · [Guide d’utilisation](docs/fr/user-guide.html) · [Bonnes pratiques](docs/fr/best-practices.html) · [Guide de développement](docs/fr/developer-guide.html) · [Compilation](docs/fr/BUILD-MATRIX.md)

## Compiler et contribuer

L’espace de travail Rust interdit le code `unsafe` et ne dépend d’aucune crate tierce. Pour chaque nouvelle règle, testez un cas de détection et un cas autorisé. Utilisez des données fictives pour signaler les faux positifs ou les détections manquées. Consultez [CONTRIBUTING.md](CONTRIBUTING.md).

```sh
cargo test --workspace
cargo build --release --workspace
```

## Licence et citation

Le code source d’APH est disponible sous la licence `LicenseRef-APH-NC-NoClaude-1.0`. Les usages non commerciaux admissibles sont gratuits. La section 2B de la [licence](LICENSE) précise les exclusions relatives à Anthropic et Claude. La section 2B(d) autorise les utilisateurs indépendants à protéger localement leurs propres sessions Claude Code. Tout usage commercial nécessite une [autorisation écrite préalable](COMMERCIAL-LICENSE.md). Contactez [business@zimablueai.com](mailto:business@zimablueai.com).

[v0.3.0](https://github.com/ZimaBlueAI/APH/tree/v0.3.0) · [CI](https://github.com/ZimaBlueAI/APH/actions/workflows/ci.yml) · [CITATION.cff](CITATION.cff) · [robots.txt](robots.txt) · [TDM-RESERVATION.json](TDM-RESERVATION.json)
