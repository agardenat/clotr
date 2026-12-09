package access

import (
	"strings"
	"testing"
)

func TestPowerShellReadOnly(t *testing.T) {
	ok := []string{
		`Get-HotFix`,
		`Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5 HotFixID,InstalledOn`,
		`Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' | Select-Object Release,Version`,
		`gci 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP' -Recurse | gp -Name Version -ErrorAction SilentlyContinue`,
		`Get-Service | Where-Object Status -eq Running | Format-Table -AutoSize`,
		`Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber`,
		`Get-WinEvent -FilterHashtable:x -MaxEvents 50`,
		`Get-Content 'C:\inetpub\logs\LogFiles\W3SVC1\u_ex251209.log' -Tail 100`,
		`reg query "HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP" /s`,
		`sc.exe query wuauserv`,
		`Test-NetConnection -ComputerName db.example.test -Port 443`,
		`Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 | ConvertTo-Json`,
		`Select-String -Path 'C:\app\logs\app.log' -Pattern 'ERROR' | Select-Object -Last 20`,
		`Get-ChildItem C:\app -Filter *.dll -Recurse -ErrorAction $null`,
	}
	for _, s := range ok {
		if err := PowerShellReadOnly(s, nil); err != nil {
			t.Errorf("%s : %v", s, err)
		}
	}
	refused := map[string]string{
		`Get-Process; Stop-Process -Name x`:                      ";",
		`Get-ChildItem C:\tmp | Remove-Item`:                     "Remove-Item",
		`Get-ChildItem C:\tmp | ForEach-Object Delete`:           "ForEach-Object",
		`Get-Service | Where-Object { $_.Status -eq 'Running' }`: "{",
		`Get-Content $env:TEMP\x`:                                "variable",
		`Get-Content "C:\$(whoami)"`:                             "expansion",
		`iex 'Get-Process'`:                                      "iex",
		`& 'C:\tools\x.exe'`:                                     "&",
		`. .\profile.ps1`:                                        "non reconnue",
		`Invoke-Command -ScriptBlock x`:                          "Invoke-Command",
		`Get-Process -ComputerName dc01`:                         "computername",
		`Get-Process -cn dc01`:                                   "autre ordinateur",
		`Get-Service -Comp dc01`:                                 "computername",
		`Get-WmiObject Win32_Service -Cred x`:                    "credential",
		`Get-Content C:\app\log.txt -Wait`:                       "wait",
		`Get-ADUser -Filter x`:                                   "comptes",
		`Get-LocalGroupMember Administrators`:                    "comptes",
		`Get-Credential`:                                         "comptes",
		`Get-CimInstance Win32_Product`:                          "Win32_Product",
		`Get-CimInstance -Query "SELECT * FROM Win32_Product"`:   "Win32_Product",
		`Get-Content C:\Windows\System32\config\SAM`:             "sensible",
		`Get-ChildItem Env:`:                                     "env:",
		`Get-Content \\fileserver\share\x.txt`:                   "réseau",
		`Get-Content C:\inetpub\wwwroot\web.config`:              "sensible",
		`Get-ChildItem C:\certs\*.pfx`:                           "sensible",
		`reg add HKLM\SOFTWARE\x /v y /d z`:                      "reg query",
		`sc config wuauserv start= disabled`:                     "non reconnue",
		`sc.exe stop wuauserv`:                                   "consultation",
		`whoami /priv`:                                           "non reconnue",
		`Get-Process > C:\out.txt`:                               ">",
		`Get-Process –ComputerName dc01`:                         "tiret",
		"Get-Process \u2018x\u2019":                              "guillemet",
		`Get-Process | `:                                         "incomplet",
		`Get-Process 'x`:                                         "non fermé",
		`'Get-Process'`:                                          "guillemets",
		`powershell -Command Get-Process`:                        "non reconnue",
		`Get-Process --% x`:                                      "non analysé",
		`Set-Content C:\x.txt y`:                                 "non reconnue",
		`Get-Process @params`:                                    "@",
		`[System.IO.File]::ReadAllText('C:\x')`:                  "[",
		`Get-Item (Get-Process)`:                                 "(",
	}
	for s, want := range refused {
		err := PowerShellReadOnly(s, nil)
		if err == nil {
			t.Errorf("%s : accepté", s)
			continue
		}
		if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(want)) {
			t.Errorf("%s : %v (attendu : %s)", s, err, want)
		}
	}
}

func TestPowerShellRules(t *testing.T) {
	rules, err := CompileCommands(Rules{Allow: []string{"Get-LocalUser **"}, Deny: []string{"Get-Process -IncludeUserName"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := PowerShellReadOnly(`Get-LocalUser | Select-Object Name,Enabled`, rules); err != nil {
		t.Fatal(err)
	}
	if err := PowerShellReadOnly(`Get-LocalUser | Remove-LocalUser`, rules); err == nil {
		t.Fatal("segment non autorisé accepté")
	}
	cases := map[string]Decision{
		`Get-LocalUser x`:                                Allowed,
		`Get-LocalUser x | Select-Object Name`:           Ask,
		`Get-Service | Get-Process -IncludeUserName`:     Denied,
		`Get-LocalUser x | Get-Process -IncludeUserName`: Denied,
		`Get-Process; x`:                                 Ask,
	}
	for s, want := range cases {
		if got := CheckPowerShell(s, rules); got != want {
			t.Errorf("%s : %v, attendu %v", s, got, want)
		}
	}
}
