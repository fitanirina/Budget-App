# Configuration de déploiement

L'application refuse de démarrer sans une clé de session `SECRET_KEY` d'au moins
32 caractères aléatoires. Générez-la avec
`python -c "import secrets; print(secrets.token_hex(32))"` et stockez-la dans
les variables secrètes de l'hébergeur, jamais dans le dépôt.

Au premier démarrage, définissez `INITIAL_ADMIN_PASSWORD` avec un mot de passe
long et unique. Il sert à créer l'administrateur initial et remplace également
le mot de passe historique `admin` du compte `admin` s'il est encore actif.
`INITIAL_ADMIN_USERNAME` est facultatif et vaut `admin` par défaut. Après cette
migration, `INITIAL_ADMIN_PASSWORD` peut être supprimé des variables de
déploiement.

Les cookies de session sont configurés pour HTTPS (`SESSION_COOKIE_SECURE=true`).
Pour un développement local en HTTP uniquement, définissez
`SESSION_COOKIE_SECURE=false`. En production, utilisez HTTPS derrière un serveur
WSGI et conservez le mode debug désactivé.
