package config

import (
	"testing"
)

func TestRefVars(t *testing.T) {
	t.Setenv("CLOTR_TEST_SET", "4242")
	t.Setenv("CLOTR_TEST_FIELD", "4242#pass")
	t.Setenv("CLOTR_TEST_BAD", "x/../y")
	t.Setenv("CLOTR_TEST_UNSET", "")
	path := writeTree(t, map[string]string{
		"config.yaml": "providers:\n  - name: a\n    base_url: http://a/v1\nparams:\n  token_vault: \"src:${CLOTR_TEST_UNSET}\"\n",
		"clients/acme.yaml": `name: acme
projects:
  - name: data
    params:
      key_vault: "kv/${CLOTR_TEST_BAD}"
    instances:
      - name: acme-vm
        template: ssh-host
        params:
          password_vault: "src:${CLOTR_TEST_SET}"
          user_vault: "src:${CLOTR_TEST_UNSET}"
          ssh_password_vault: "src:${CLOTR_TEST_FIELD}"
          note: "${CLOTR_TEST_SET}"
      - name: acme-other
        template: ssh-host
        shell:
          auth: {password_vault: "src:${CLOTR_TEST_UNSET}"}
`,
		"local/clients/acme.yaml": `instances:
  - name: acme-perso
    template: ssh-host
    params: {password_vault: "src:${CLOTR_TEST_FIELD}"}
`,
	})
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Instance{}
	for _, in := range c.Instances {
		got[in.Name] = in
	}
	vm := got["acme-vm"]
	if vm.Params["password_vault"] != "src:4242" || vm.Params["user_vault"] != "" || vm.Params["ssh_password_vault"] != "src:4242#pass" || vm.Params["note"] != "${CLOTR_TEST_SET}" {
		t.Fatalf("acme-vm: %+v", vm.Params)
	}
	if a := got["acme-other"].Shell.Auth; a == nil || a.PasswordVault != "" {
		t.Fatalf("acme-other: %+v", a)
	}
	if got["acme-perso"].Params["password_vault"] != "src:4242#pass" {
		t.Fatalf("acme-perso: %+v", got["acme-perso"].Params)
	}
	if c.Params["token_vault"] != "" {
		t.Fatalf("params: %+v", c.Params)
	}
	cl, _ := c.Client("acme")
	pr, _ := cl.Project("data")
	if pr.Params["key_vault"] != "" {
		t.Fatalf("projet: %+v", pr.Params)
	}
	vars := func(in Instance) map[string]bool {
		out := map[string]bool{}
		for _, r := range c.RefVarsFor(in) {
			out[r.Var+"/"+r.Key] = r.Invalid
		}
		return out
	}
	v := vars(vm)
	if len(v) != 3 || v["CLOTR_TEST_UNSET/user_vault"] || !v["CLOTR_TEST_BAD/key_vault"] || v["CLOTR_TEST_UNSET/token_vault"] {
		t.Fatalf("variables acme-vm: %v", v)
	}
	if o := vars(got["acme-other"]); len(o) != 3 || o["CLOTR_TEST_UNSET/password_vault"] || !o["CLOTR_TEST_BAD/key_vault"] {
		t.Fatalf("variables acme-other: %v", o)
	}
}

func TestRefVarsUntouched(t *testing.T) {
	data := []byte("params:\n  password_vault: \"kv/a#b\"\n  script: \"echo ${HOME}\"\n")
	out, refs, err := expandRefVars(data)
	if err != nil || string(out) != string(data) || len(refs) != 0 {
		t.Fatalf("%q %v %v", out, refs, err)
	}
}
