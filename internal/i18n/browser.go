package i18n

func init() {
	add(browserMsgs)
}

var browserMsgs = map[string]msg{
	"tpl.browser.option":       {"connectors.%s: option %q not supported by the browser driver (%s)", "connectors.%s : option %q non prise en charge par le driver browser (%s)"},
	"tpl.browser.login_option": {"connectors.%s: login option %q unknown (%s)", "connectors.%s : option de login %q inconnue (%s)"},
	"tpl.browser.allow":        {"connectors.%s: allow required (domains the browser may open, e.g. www.example.com or *.example.com)", "connectors.%s : allow requis (domaines que le navigateur peut ouvrir, ex. www.example.com ou *.example.com)"},
	"tpl.browser.timeout":      {"connectors.%s: invalid timeout %q", "connectors.%s : timeout %q invalide"},
	"tpl.browser.login":        {"connectors.%s: login needs url, user, password and submit (CSS selectors)", "connectors.%s : login exige url, user, password et submit (sélecteurs CSS)"},
	"tpl.browser.login_host":   {"connectors.%s: login url %s outside allow", "connectors.%s : url de login %s hors de allow"},
	"tpl.browser.auth":         {"connectors.%s: auth required with login (user_vault, password_vault…)", "connectors.%s : auth requis avec login (user_vault, password_vault…)"},
	"tpl.browser.no_connector": {"template %s: no browser connector", "template %s : aucun connecteur browser"},
	"tpl.browser.denied":       {"%s: outside the domains allowed for the browser (%s)", "%s : hors des domaines autorisés pour le navigateur (%s)"},
	"tpl.browser.redirected":   {"%s: redirected to %s, outside the allowed domains", "%s : redirigé vers %s, hors des domaines autorisés"},
	"tpl.browser.still_login":  {"%s: login form displayed again after signing in", "%s : formulaire de connexion de nouveau affiché après la connexion"},
	"tpl.browser.refused":      {"login %s refused for %s: %s", "connexion %s refusée pour %s : %s"},
	"tpl.browser.no_chrome":    {"browser connector: Chrome, Chromium or Edge not found (option chrome: path of the program)", "connecteur browser : Chrome, Chromium ou Edge introuvable (option chrome : chemin du programme)"},
	"tpl.test.browser_mock":    {"browser mock: text or dict {url, status, title, text, links} expected", "mock browser : texte ou dict {url, status, title, text, links} attendu"},
}
