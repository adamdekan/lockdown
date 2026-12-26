package policy

import "testing"

func TestSurvey(t *testing.T) {
	d := &Doc{Groups: map[string][]string{"g": {"a@x.test"}}, Cedar: `
@id("cmd") permit (principal in Group::"g", action == Action::"ssh:exec", resource) when { context.command like "uptime*" && context.login == "ops" };
@id("open") permit (principal in Group::"g", action == Action::"ssh:shell", resource);
@id("no-night") forbid (principal, action == Action::"ssh:shell", resource) when { context.hour < 6 };
@id("tool") permit (principal is Agent, action == Action::"mcp:call", resource) when { context.task && ["search"].contains(context.tool) };
@id("tool-sponsor") permit (principal in Group::"g", action == Action::"mcp:call", resource);
@id("un") permit (principal in Group::"g", action == Action::"http:read", resource) unless { context.path like "/admin*" || !context.approved };
`}
	e, err := Compile(d)
	if err != nil {
		t.Fatal(err)
	}
	h := Principal{Kind: "human", User: "a@x.test"}
	bot := Principal{Kind: "agent", Name: "b", User: "a@x.test"}
	for _, c := range []struct {
		p       Principal
		action  string
		login   string
		out     Outcome
		limited bool
	}{
		{h, "ssh:exec", "ops", Allow, true},
		{h, "ssh:exec", "root", Deny, false}, // the login is known
		{h, "ssh:shell", "ops", Allow, true}, // not at night
		{h, "mcp:call", "", Allow, false},
		{bot, "mcp:call", "", NeedsTask, true},
		{bot, "ssh:shell", "", Deny, false},
		{h, "http:read", "", NeedsApproval, true},
		{Principal{Kind: "human", User: "z@x.test"}, "ssh:exec", "ops", Deny, false},
	} {
		v, lim, err := e.Survey(c.p, c.action, Target{Type: "Resource", Name: "r"}, Facts{Login: c.login})
		if err != nil || v.Outcome != c.out || lim != c.limited {
			t.Errorf("%s %s as %q: got %s limited=%v err=%v", c.p, c.action, c.login, v.Outcome, lim, err)
		}
	}
}
