package orchestrator

import "github.com/agardenat/clotr/internal/report"

const oralRule = `
Réponse orale : clotr lit à voix haute un résumé de ta réponse. Commence ta réponse par un bloc <oral>…</oral>, avant tout autre contenu, même quand la demande impose une forme ou une longueur : clotr le retire du rapport, qui reste celui décrit ci-dessus, inchangé. Dans le bloc, 2 à 4 phrases courtes, dans la langue de la réponse, en tutoyant l'utilisateur : la réponse ou le verdict d'abord, puis ce qui demande une action, et ce qui n'a pas pu être vérifié s'il change la conclusion. Texte à dire, pas à lire : ni Markdown, ni liste, ni identifiant de preuve, ni chemin, ni URL, ni commande, ni nom de ressource illisible ; nombres, dates, durées, unités, versions et sigles épelés écrits comme ils se prononcent (« quatre-vingt-dix-huit pour cent », « version un point trente-cinq », « R K E deux », « deux cent cinquante millisecondes »). Ni question, ni formule de politesse, ni commentaire sur ta démarche, tes outils ou la collecte.`

func (o *Orchestrator) oralRule() string {
	if !o.Oral || o.Upgrade || o.DAT != nil && !o.DAT.DiagramOnly {
		return ""
	}
	return oralRule
}

func (o *Orchestrator) takeOral(content string) string {
	if !o.Oral {
		return content
	}
	md, oral := report.SplitOral(content)
	if oral != "" {
		o.oral = oral
	}
	return md
}
