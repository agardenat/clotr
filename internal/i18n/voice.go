package i18n

func init() {
	add(voiceMsgs)
	for k, v := range voiceReportMsgs {
		if _, dup := reportMsgs[k]; dup {
			panic("i18n: duplicate key " + k)
		}
		reportMsgs[k] = v
	}
}

var voiceMsgs = map[string]msg{
	"config.voice_language": {"voice.languages: %q is not a supported language (fr, en)", "voice.languages : %q n'est pas une langue prise en charge (fr, en)"},
	"cli.flag.speak":        {"speak a short spoken summary of each answer (section voice of the configuration)", "dire à voix haute un court résumé de chaque réponse (section voice de la configuration)"},
	"cli.voice.short":       {"Spoken answers", "Réponses à voix haute"},
	"cli.voice.check.use":   {"check [text]", "check [texte]"},
	"cli.voice.check.short": {"Start the speech server if needed and say a sentence", "Démarrer le serveur de voix si besoin et dire une phrase"},
	"cli.voice.check.long":  {"Checks the voice section of the configuration: starts the speech server with voice.tts.command when its address does not answer, says the text given (or a test sentence) and shows the delay before the first sound.", "Vérifie la section voice de la configuration : démarre le serveur de voix par voice.tts.command quand son adresse ne répond pas, dit le texte donné (ou une phrase de test) et affiche le délai avant le premier son."},
	"voice.check.server":    {"speech server: %s, %s", "serveur de voix : %s, %s"},
	"voice.check.started":   {"started by clotr in %s (log: %s)", "démarré par clotr en %s (journal : %s)"},
	"voice.check.say":       {"text said: %s", "texte dit : %s"},
	"voice.check.ok":        {"first sound after %s", "premier son après %s"},
	"voice.no_config":       {"--speak: no voice section in the configuration", "--speak : aucune section voice dans la configuration"},
	"voice.confidential":    {"--speak: confidential session, speech server %s is not on this computer", "--speak : session confidentielle, le serveur de voix %s n'est pas sur ce poste"},
	"voice.empty_line":      {"empty answer from the model", "réponse vide du modèle"},
	"chat.help.hush":        {"s silence", "s silence"},
	"config.voice_api":      {"%s.api: %q is invalid (%s)", "%s.api : %q invalide (%s)"},
	"config.voice_url":      {"%s.url: %q is invalid (http or https URL of the speech server)", "%s.url : %q invalide (URL http ou https du serveur de voix)"},
	"config.voice_ready":    {"%s.ready_timeout, idle_timeout: negative duration", "%s.ready_timeout, idle_timeout : durée négative"},
	"config.voice_command":  {"%s.command: empty program name", "%s.command : nom de programme vide"},
	"voice.unreachable":     {"speech server %s unreachable and no voice.tts.command to start it", "serveur de voix %s injoignable et aucune commande voice.tts.command pour le démarrer"},
	"voice.start":           {"speech server: cannot start %s: %v", "serveur de voix : impossible de démarrer %s : %v"},
	"voice.exited":          {"speech server %s stopped before being ready, see %s", "serveur de voix %s arrêté avant d'être prêt, voir %s"},
	"voice.not_ready":       {"speech server %s not ready after %s, see %s", "serveur de voix %s pas prêt après %s, voir %s"},
	"voice.http":            {"speech server %s: HTTP %d: %s", "serveur de voix %s : HTTP %d : %s"},
	"voice.player":          {"audio player %s: %s", "lecteur audio %s : %s"},
	"voice.no_output":       {"no audio player found (pw-play, aplay, paplay): set voice.output", "aucun lecteur audio trouvé (pw-play, aplay, paplay) : renseigner voice.output"},
}

var voiceReportMsgs = map[string]msg{
	"voice.check.text": {"Hello, I am clotr. The voice works.", "Bonjour, je suis clotr. La voix fonctionne."},
}
