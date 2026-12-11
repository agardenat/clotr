package i18n

func init() {
	add(winrmMsgs)
}

var winrmMsgs = map[string]msg{
	"winrm.unauthorized":     {"WinRM: authentication refused (HTTP 401)", "WinRM : authentification refusée (HTTP 401)"},
	"winrm.no_shell":         {"WinRM: shell identifier missing from the response", "WinRM : identifiant de shell absent de la réponse"},
	"winrm.no_command":       {"WinRM: command identifier missing from the response", "WinRM : identifiant de commande absent de la réponse"},
	"winrm.unreadable":       {"WinRM: unreadable response (HTTP %d): %v", "WinRM : réponse illisible (HTTP %d) : %v"},
	"winrm.status":           {"WinRM: HTTP %d", "WinRM : HTTP %d"},
	"winrm.fault":            {"WS-Man %d (%s): %s", "WS-Man %d (%s) : %s"},
	"winrm.fault_nocode":     {"WS-Man %d: %s", "WS-Man %d : %s"},
	"winrm.curl_exit":        {"WinRM %s via %s: curl exit %d: %s", "WinRM %s via %s : curl, code %d : %s"},
	"winrm.curl_output":      {"WinRM %s via %s: no HTTP status in the curl output: %s", "WinRM %s via %s : aucun statut HTTP dans la sortie de curl : %s"},
	"tpl.winrm.no_connector": {"template %s: no winrm connector", "template %s : aucun connecteur winrm"},
	"tpl.winrm.no_ssh":       {"connectors.%s: the winrm driver needs a ssh, shell or local connector to run curl", "connectors.%s : le driver winrm exige un connecteur ssh, shell ou local pour exécuter curl"},
	"tpl.winrm.option":       {"connectors.%s: option %q not supported by the winrm driver (%s)", "connectors.%s : option %q non prise en charge par le driver winrm (%s)"},
	"tpl.winrm.via":          {"connectors.%s: via required (host running curl, reached by the ssh or shell connector)", "connectors.%s : via requis (hôte qui exécute curl, joint par le connecteur ssh ou shell)"},
	"tpl.winrm.auth_scheme":  {"connectors.%s: auth_scheme %q: ntlm or negotiate", "connectors.%s : auth_scheme %q : ntlm ou negotiate"},
	"winrm.offered":          {" (sent: %s; schemes offered by the server: %s)", " (envoyé : %s ; schémas proposés par le serveur : %s)"},
	"tpl.winrm.scheme":       {"connectors.%s: scheme %q: http or https", "connectors.%s : scheme %q : http ou https"},
	"tpl.winrm.auth":         {"connectors.%s: auth required with auth_scheme ntlm (user_vault, password_vault…)", "connectors.%s : auth requis avec auth_scheme ntlm (user_vault, password_vault…)"},
	"tpl.winrm.creds":        {"winrm %s: credentials not resolved", "winrm %s : identifiants non résolus"},
	"tpl.test.winrm_mock":    {"winrm mock: text or dict {stdout, stderr, exit} expected", "mock winrm : texte ou dict {stdout, stderr, exit} attendu"},
}
