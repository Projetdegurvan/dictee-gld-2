# Dictées GLD (classe 2)

Copie indépendante de l'application de la classe 1 : sa propre base de données, ses propres élèves et résultats.

Application de dictées interactives pour une classe de 31 élèves (CM1).

- `index.html` : l'application (élèves et enseignant), publiée avec GitHub Pages.
- `supabase/installation_complete.sql` : toute la base de données Supabase en un seul fichier (tables privées, fonctions, règles d'accès, 476 dictées), pour une base neuve.
- `supabase/*.sql` : les mêmes éléments, fichier par fichier.

Les élèves se connectent avec un identifiant `eleveGLD01` à `eleveGLD31` et le mot de passe donné par l'enseignant.
L'enseignant se connecte avec l'identifiant `enseignant`.

Aucune donnée personnelle n'est enregistrée : seulement des numéros d'élève, des niveaux et des résultats.
La clé Supabase présente dans `index.html` est la clé publique ("publishable") : elle ne donne accès qu'aux fonctions prévues, qui vérifient chacune la session.
