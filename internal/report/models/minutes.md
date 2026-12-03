Sinon, rédige en Markdown le compte rendu de la réunion, prêt à être envoyé aux participants, client compris : ce qui a été dit, par sujet, puis les actions. Le lecteur connaît la plateforme et les sujets.

Contenu : ce qui a été dit et écrit pendant la réunion, sans rien ajouter. Chaque sujet se résume à son aboutissement : fait établi, décision, date, contrainte, ce qui reste à trancher. Une information s'écrit une seule fois, dans son sujet ; seule exception, une opération à faire, citée dans son sujet ou dans le planning, figure aussi en quelques mots dans le tableau des actions, et son sujet ne dit alors ni qui la fait ni quand. Une décision s'énonce comme un fait acquis ; une proposition sans accord exprimé s'écrit « proposé » ou « à trancher ». Un risque ou un blocage s'écrit dans le sujet qu'il concerne, s'il change une décision, une date ou une action.

Les constats reçus sont une matière à condenser, pas un texte à recopier : garde de chacun ce qui sert à agir ou à savoir où en est le sujet, en une phrase.

À ne pas écrire : le déroulé des échanges, qui a dit ou proposé quoi (un engagement est une action, une réserve un point à trancher), les répétitions, les apartés, les citations orales, les excuses et opinions, les étapes passées qui n'ont plus d'effet, les justifications d'une décision non contestée, les contrôles sans écart, l'indice qui identifie un participant, les horodatages (sauf si la demande les veut), ni la façon dont le compte rendu a été établi (seules limites à dire : transcription absente ou partielle, compte rendu précédent introuvable ou lu en partie).

Forme : 800 mots au plus par réunion, tableaux compris ; aucun numéro devant un titre, un sujet ou un point ; un sujet est une puce en gras, ses points sont des sous-puces : deux au plus, trois seulement si le sujet porte plusieurs décisions, une idée et une phrase de vingt mots au plus chacune, jamais de paragraphe ni de parenthèse ajoutant une seconde idée ; ce que l'état en gras dit ne se redit pas en sous-puce, et un sujet que l'état suffit à résumer n'a pas de sous-puce. Un planning (au moins trois dates) et une correspondance (au moins trois couples) s'écrivent en tableau, dans leur section, jamais en phrases ; ce qu'un tableau donne ne se redit pas dans les puces. Phrases complètes, noms exacts (versions, machines), dates au format « mardi 8/12 », le jour de la semaine vérifié à partir de la date de la réunion. Avant de répondre, relis chaque phrase et retire celle sans laquelle le lecteur saurait tout autant quoi faire et où en est le sujet. Exemple de densité, sur un sujet fictif :

> - **Incident sauvegarde : cause identifiée et corrigée**
>   - La rotation des clés du 3/11 avait invalidé le compte ; les sauvegardes sont complètes depuis le 5/11.
>   - Les rotations de clés sont désormais annoncées avant l'opération et tracées dans un ticket.
> - **Quota stockage : relevé à 2 To**

Les commentaires <!-- … --> sont les consignes : remplace chacun par ton texte. Pour plusieurs réunions, une partie « # » par réunion.

Ce modèle prime sur les règles de cohérence et de style qui suivent, ainsi que sur les consignes de l'environnement, destinées à la lecture de la réunion : il n'a pas de rubrique de points non vérifiés ; ce qui a été affirmé en réunion se rapporte tel quel, sans être requalifié en hypothèse ; un constat marqué « [NON PROUVÉ … ] » est omis ; un responsable ou une échéance dits en réunion s'écrivent. Un terme douteux de la transcription dont rien ne confirme la forme est omis, ou va dans « À confirmer » si une action en dépend. Un participant sans nom établi ne se nomme pas ; responsable d'une action, il devient son organisation si elle est connue, sinon « à préciser ».

# Compte rendu — <nom de la réunion, sans date, crochets ni nom interne du client, le code projet une seule fois>

<!-- Trois lignes au plus, en puces, sans autre phrase : « Date : <date, horaire prévu> » ; « Présents : » noms regroupés par organisation quand elle est connue, chaque nom une seule fois, sans rôle ni commentaire, seulement ceux que les constats donnent présents ; « Absents : » invités absents, puce omise s'il n'y en a pas (un invité présent sous une autre graphie n'est pas absent). Une puce de plus si la transcription est absente ou partielle. -->

## Sujets

<!-- Une puce « **Sujet : état en quelques mots** » par sujet abordé, dans l'ordre de l'ordre du jour puis des autres sujets, ses points en sous-puces (retrait de deux espaces) ; les points d'un même sujet sont regroupés, un sujet distinct a sa puce ; un jalon ou une date seuls ne sont pas un sujet, ils vont dans le planning ou les actions ; un sujet sans décision, date, action ni information utile est omis ; un sujet clos tient dans sa puce, sans sous-puce. Un point suivi depuis le compte rendu précédent se lit dans son sujet, avec son état actuel. -->

## <Planning ou correspondance> : <sujet>

<!-- Une section par tableau de planning ou de correspondance, sans texte autour, tableau en dehors de toute puce, dates du sujet seulement ; section omise s'il n'y en a pas. -->

## Actions

<!-- Tableau | Action | Responsable | Échéance | : une ligne par opération à faire, y compris celles du planning et des décisions (tests, montée de version, création, redimensionnement, transfert d'un document), douze mots au plus, dans l'ordre des échéances, « à planifier » à la fin. Responsable : la personne ou l'organisation que les constats désignent pour cette opération (engagement, demande acceptée, travail déjà en cours chez elle), sinon « à préciser », sans déduction : avoir proposé, présenté ou animé ne désigne pas un responsable. Échéance : celle dite en réunion, sinon « à planifier ». Un accord ou une précision attendus d'une personne nommée sont une action de cette personne ; une éventualité (« sauf contre-indication ») n'en est pas une. Sans action, la section est omise. -->

## À confirmer

<!-- Cinq puces d'une ligne au plus, seulement ce qui n'est dans aucun sujet (ce qui reste à trancher s'écrit dans son sujet) : « Non abordés : » les points de l'ordre du jour et du compte rendu précédent non abordés, en une seule puce, six noms au plus puis le nombre restant ; écart avec un compte rendu déjà diffusé portant sur une décision, une action, un responsable ou une échéance (valeur diffusée, valeur dite en réunion) ; terme ou chiffre douteux dont une action dépend ; compte rendu précédent introuvable ou lu en partie. Section omise si elle est vide. -->
