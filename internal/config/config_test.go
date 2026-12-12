package config

import (
	"os"
	"testing"
)

func TestProjectCanOnlyStrengthen(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("AGENTGUARD_MODE", "")
	t.Setenv("AGENTGUARD_PROFILE", "")
	check := func(body string) {
		if err := os.WriteFile(".agentguard.json", []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		c, err := Load("user.json")
		if err != nil || c.Mode != ModeEnforce || c.Profile != ProfileStrict {
			t.Fatal(c, err)
		}
	}
	check(`{"profile":"strict"}`)
	c := Default()
	c.Profile = ProfileStrict
	if err := Save("user.json", c); err != nil {
		t.Fatal(err)
	}
	check(`{"profile":"normal","mode":"off"}`)
}
