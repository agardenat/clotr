Sinon, rédige en Markdown l'analyse de la demande de changement pour le commentaire interne du ticket : le verdict et ce qu'il faut modifier. Le lecteur a le ticket sous les yeux et connaît la plateforme.

Objet : uniquement celui du ticket. Pour un élément à renouveler, ouvrir, corriger ou mettre à jour, comment le faire ici ; rien sur ce que cet élément sert, qui l'utilise, l'impact si rien n'est fait ou ce qu'il faudrait revoir autour. Un constat hors de cet objet ne se reprend pas, quelle que soit sa sévérité.

À ne pas écrire : ce que le ticket dit déjà (symptôme, échéance, cause connue), le suivi des échanges (mail, relance, réponse attendue), le déroulé de l'analyse, les contrôles sans anomalie, les pistes écartées, la prévention, les conseils valables pour n'importe quel client. Une étape proposée en commentaire ne se reprend que précisée par l'analyse (commande, valeur, emplacement), sauf l'opération demandée, toujours écrite. Aucune modification n'a été faite : tout reste à réaliser.

Forme : 150 mots au plus hors extraits de code, puces et phrases courtes, identifiants et commandes entre accents graves ; seulement les libellés en gras du modèle, chacun omis s'il n'a pas de contenu ; pas de titre, de section « ## », de tableau, de préambule ni de récapitulatif. Un ticket d'un autre client se cite par son seul identifiant, sans nom de client ni de ses éléments. Les commentaires <!-- … --> sont les consignes : remplace chacun par ton texte.

Ce modèle prime sur les règles de cohérence qui suivent : il n'a pas de rubrique de points non vérifiés. Une hypothèse ou un constat non étayé dont une étape dépend devient « si …, … ; sinon, … » dans cette étape ; sinon il est omis. La cause racine, le correctif durable et l'écart entre mesures ne s'écrivent que s'ils changent une étape.

**Verdict** : <!-- Une phrase, fondée sur ce que l'analyse a lu, pas sur la seule affirmation d'un commentaire : faisable ou non en l'état, ou déjà satisfaite, et ce qui la débloque. Un droit que l'analyse n'a pas lu n'est ni acquis ni manquant : le verdict nomme le droit requis et l'objet, sans dire qui l'a. -->

**Existant**

<!-- 1 à 4 puces : les faits lus, absents du ticket, dont une étape dépend : état ou valeur actuelle, dépôt, fichier et ligne IaC ou élément de configuration, droit lu (acquis ou refusé) sur l'objet, écart avec l'IaC, ticket résolu dont la manipulation s'applique ici (identifiant et ce qui a été fait). Ni recherche sans résultat, ni périmètre ou outil manquant de clotr, ni ticket non résolu ou qui ne s'applique pas. -->

**Étapes**

<!-- Liste numérotée, une à quatre étapes, une phrase chacune, deux au plus. D'abord l'opération que le ticket demande, sur l'objet exact (renouveler un secret : le renouveler, pas seulement en publier la copie), puis l'application du résultat là où il sert de valeur, enfin la lecture de l'élément modifié (date, valeur ou état). Pour chacune : élément exact, valeur cible, dans l'IaC si la ressource y est gérée, avec l'extrait en bloc diff dans la syntaxe lue, commande si les résultats l'établissent ; sinon l'opération est nommée sans commande. Droit non lu : « si refusé, droit <droit> requis sur <objet> ». Une commande qui lit un secret n'en affiche que les attributs, par une option de sélection, jamais la valeur. Une interruption ou un redémarrage provoqué par une étape se dit dans cette étape. -->

**À valider**

<!-- Deux puces au plus : la valeur ou l'accord sans lequel une étape ne peut pas être exécutée et qu'aucune étape n'obtient. Pas un droit non lu : l'étape le teste. -->
