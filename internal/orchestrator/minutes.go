package orchestrator

import (
	"github.com/agardenat/clotr/internal/ticket"
)

const minutesPlan = "Compte rendu de réunion : le run lit la ou les réunions désignées par la demande et en rédige le compte rendu ; il n'investigue pas l'infrastructure. Planifie une tâche par réunion à lire, avec les outils de réunions de l'instance du périmètre : retrouver l'occurrence (date, sujet) puis lire l'ordre du jour s'il existe, le dernier compte rendu reçu avant elle (dans les mails le plus souvent), sa transcription entière, ses participants et le chat de la réunion ; l'objectif de la tâche nomme ces lectures. Ajoute une tâche de vérification d'un fait technique cité en réunion (version, état, configuration) seulement si la demande le demande explicitement. Une réunion introuvable ou sans transcription ne se remplace par aucune autre source : elle va dans les points à confirmer. L'id " + ticket.TaskID + " est réservé: ne l'utilise pas."

const minutesRule = "\nMode compte rendu de réunion : lis la transcription entière ; une sortie tronquée se relit par plages avec evidence_read (offset, lines) jusqu'à la dernière ligne, avant de conclure. Lis toujours en entier, quelle que soit leur place dans la sortie, l'ordre du jour de la réunion s'il existe et le dernier compte rendu reçu avant elle : dans les mails le plus souvent, sinon dans l'invitation, le chat ou un document lié ; un constat donne la date, l'auteur et l'objet de chacun, ou dit qu'il est introuvable ou illisible (texte tronqué, seulement en pièce jointe). Tu ne cherches ni cause ni correctif : tes constats, tous en [INFO], reprennent ce qui a été dit, sans rien ajouter. Le responsable et l'échéance dits en réunion sont des faits à relever : cette règle prime sur celle du style. Un premier constat donne la réunion : sujet, date, organisateur, présents et absents parmi les invités. Un constat donne les points de l'ordre du jour et ceux qui n'ont pas été abordés. Ensuite, les constats d'un même sujet se suivent et commencent par « <sujet> — » : un par fait utile (état, cause donnée en réunion, contrainte, risque), un par décision, un par point à trancher, chacun avec sa preuve [Exxx] et l'horodatage du passage [hh:mm:ss] ; les redites et les apartés ne se relèvent pas. Une correspondance, un planning ou une liste de valeurs se relève en entier, valeur par valeur. Un constat « Action — » par action restant à faire : quoi, qui s'y est engagé, l'a acceptée ou la réalise déjà (proposer, présenter ou animer n'engage pas), échéance si elle est dite. Un constat « Suivi — » par action ou point ouvert du dernier compte rendu reçu qui a été abordé, avec son statut (traité, en cours, reporté) et le passage ; un seul constat liste ceux qui n'ont pas été abordés. Un compte rendu déjà diffusé après la réunion se recoupe avec la transcription : un constat « Écart — » par décision, action, responsable ou échéance absents ou différents, avec les deux valeurs et le passage qui fait foi, rien pour ce qui concorde ; il confirme aussi l'orthographe d'un nom ou d'une version entendus. Distingue ce qui est décidé de ce qui est seulement proposé ou envisagé. Un participant anonyme (@1, @2…) garde son alias dans tes constats, sauf indice cité qui permet de le nommer (il se présente, il est appelé par son nom, un message signé du chat reprend ses propos, un seul candidat possible) : donne alors le nom avec l'indice et son horodatage. Un terme technique douteux de la transcription automatique se signale comme tel, sans être corrigé par supposition."

func (o *Orchestrator) minutesRoles(p *Plan) {
	if !o.Minutes {
		return
	}
	role, err := o.strongRole()
	if err != nil {
		return
	}
	var changed []string
	for i := range p.Tasks {
		if p.Tasks[i].Role != role {
			p.Tasks[i].Role = role
			changed = append(changed, p.Tasks[i].ID)
		}
	}
	if len(changed) > 0 {
		o.Audit.Log("minutes_roles", map[string]any{"role": role, "tasks": changed})
	}
}

const minutesClientRule = "\nCe compte rendu est destiné aux participants, client compris : il ne dit pas comment il a été établi, ni outil, ni appel, ni recherche, ni tâche en échec, en dehors des limites que le modèle prévoit."

func (o *Orchestrator) citesEvidence() bool {
	if o.DAT != nil && !o.DAT.CitesEvidence() {
		return false
	}
	return o.CiteEvidence
}

const noEvidenceRule = "\nCe rapport ne cite aucune preuve : n'écris ni identifiant [Exxx], ni note (#N), ni identifiant de tâche, ni colonne, puce ou annexe « Preuves » ; les consignes ci-dessus qui demandent de citer les preuves ne s'appliquent pas à ce rapport. Les faits restent ceux que les preuves établissent."

func (o *Orchestrator) evidenceRule() string {
	if o.citesEvidence() {
		return ""
	}
	return noEvidenceRule
}

func (o *Orchestrator) minutesSynthRule() string {
	if o.CiteEvidence {
		return "\nLes preuves sont demandées : cite-les [Exxx] avec l'horodatage [hh:mm:ss] de chaque passage ; cette consigne prime sur celle du modèle qui écarte les horodatages."
	}
	return minutesClientRule
}
