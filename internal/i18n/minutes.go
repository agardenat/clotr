package i18n

func init() {
	add(minutesMsgs)
}

var minutesMsgs = map[string]msg{
	"cli.flag.minutes":      {"meeting minutes: the meeting named in the request is read from the meeting instances of the scope (transcript, attendees, meeting chat), then written up as short minutes by subject, followed by the actions with owner and due date; alias --cr", "compte rendu de réunion : la réunion désignée par la demande est lue par les instances de réunions du périmètre (transcription, participants, chat de la réunion), puis rédigée en compte rendu court par sujet, suivi des actions avec responsable et échéance ; alias --minutes"},
	"cli.err.minutes_modes": {"--minutes/--cr: incompatible with --incident, --panic, --change, --upgrade, --watch, --cve, --ticket, --dat, --diagram, --chat and --direct", "--minutes/--cr : incompatible avec --incident, --panic, --change, --upgrade, --watch, --cve, --ticket, --dat, --diagram, --chat et --direct"},
	"minutes.mode":          {"meeting minutes", "compte rendu de réunion"},
	"session.word.minutes":  {"minutes", "cr"},
}
