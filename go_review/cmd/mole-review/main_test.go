package main

import (
	"context"
	"encoding/json"
	"testing"
)

func TestQuotedFieldToleratesCopyNoise(t *testing.T) {
	summary := `source=sysmon | type=process | time=2024-01-01T00:00:00 | Image=C:\Windows\System32\cmd.exe | CommandLine=cmd.exe /c "whoami /all"`
	cases := map[string]string{
		`CommandLine=cmd.exe /c "whoami /all"`: `CommandLine=cmd.exe /c "whoami /all"`,
		`commandline=CMD.EXE  /c whoami`:       `CommandLine=cmd.exe /c "whoami /all"`,
		`CommandLine=whoami /all`:              `CommandLine=cmd.exe /c "whoami /all"`,
		`Image=C:\\Windows\\System32\\cmd.exe`: `Image=C:\Windows\System32\cmd.exe`,
		`CommandLine=cmd.exe /c...`:            `CommandLine=cmd.exe /c "whoami /all"`,
		`Image`:                                `Image=C:\Windows\System32\cmd.exe`,
		`CommandLine=who`:                      "",
		`time=2024-01-01`:                      "",
		`source=sysmon`:                        "",
		`ParentImage=cmd.exe`:                  "",
		`CommandLine=powershell`:               "",
	}
	for quote, want := range cases {
		if got := quotedField(summary, quote); got != want {
			t.Errorf("quotedField(%q) = %q, want %q", quote, got, want)
		}
	}
}

func decode(t *testing.T, req *Request, content string) []Review {
	t.Helper()
	res, err := parseReviews(context.Background(), &gatewayReply{request: req, content: content})
	if err != nil || res.Status != "ok" {
		t.Fatalf("parseReviews status=%v err=%v", res.Status, err)
	}
	return res.Reviews
}

func TestStructuralRelationSatisfiesPeerRequirement(t *testing.T) {
	candidate := Candidate{CandidateID: "pr-1", PhysicalID: "pr-1", Summary: "source=ecar | type=process | CommandLine=nc -e /bin/sh",
		BelowThreshold: true, Context: &Evidence{PhysicalID: "pr-2", Summary: "source=ecar | type=network | DestinationIp=10.0.0.9"}}
	reply := `{"reviews":[{"i":1,"d":"support","q":"CommandLine=nc -e","t":["TA0002"],"r":"reverse shell"}]}`
	for relation, want := range map[string]string{"parent and child ProcessGuid": "support", "same host": "uncertain"} {
		c := candidate
		c.Relation = relation
		reviews := decode(t, &Request{Candidates: []Candidate{c}}, reply)
		if reviews[0].Decision != want {
			t.Errorf("relation %q: decision %q, want %q", relation, reviews[0].Decision, want)
		}
		if want == "support" && len(reviews[0].EvidenceIDs) != 2 {
			t.Errorf("structural link should cite the context record: %v", reviews[0].EvidenceIDs)
		}
	}
}

func TestTacticTaskNeedsQuoteAndTactic(t *testing.T) {
	req := &Request{Task: taskTactics, Candidates: []Candidate{
		{CandidateID: "a", PhysicalID: "a", Summary: "source=sysmon | type=process | CommandLine=schtasks /create /tn x"},
		{CandidateID: "b", PhysicalID: "b", Summary: "source=sysmon | type=process | CommandLine=whoami"},
		{CandidateID: "c", PhysicalID: "c", Summary: "source=sysmon | type=process | CommandLine=net user"},
	}}
	reply := `{"reviews":[{"i":1,"t":["TA0003","TA0002"],"q":"CommandLine=schtasks /create","r":"scheduled task"},{"i":2,"t":[],"q":"CommandLine=whoami","r":"nothing new"},{"i":3,"t":["TA0007"],"q":"CommandLine=ipconfig","r":"wrong quote"}]}`
	reviews := decode(t, req, reply)
	got := map[string]string{}
	for _, r := range reviews {
		got[r.CandidateID] = r.Decision
	}
	if got["a"] != "support" || got["b"] != "uncertain" || got["c"] != "uncertain" {
		t.Fatalf("unexpected tactic decisions: %v", got)
	}
	if len(reviews[0].Tactics) != 2 {
		t.Fatalf("tactics lost: %v", reviews[0].Tactics)
	}
}

func TestPromptCarriesSceneAndTask(t *testing.T) {
	req := &Request{Model: "m", Effort: "low", Task: taskTactics, Scene: json.RawMessage(`{"ips":["10.0.0.9"]}`),
		Candidates: []Candidate{{CandidateID: "a", PhysicalID: "a", EvidenceIDs: []string{"a"}, Summary: "x=y"}},
		Limits:     Limits{Input: 8000, Output: 100, Timeout: 1}}
	prompt, err := preparePrompt(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		Messages []struct{ Content string } `json:"messages"`
	}
	if err := json.Unmarshal(prompt.body, &body); err != nil {
		t.Fatal(err)
	}
	if body.Messages[0].Content != tacticsPrompt {
		t.Fatal("tactic task must use the tactic prompt")
	}
	var user struct {
		Scene      map[string][]string `json:"scene"`
		Candidates []map[string]any    `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(body.Messages[1].Content), &user); err != nil {
		t.Fatal(err)
	}
	if user.Scene["ips"][0] != "10.0.0.9" || len(user.Candidates) != 1 {
		t.Fatalf("unexpected user payload: %s", body.Messages[1].Content)
	}
	if _, leaked := user.Candidates[0]["candidate_id"]; leaked {
		t.Fatal("candidate IDs must not reach the model")
	}
	req.Task = "other"
	if _, err := preparePrompt(context.Background(), req); err == nil {
		t.Fatal("unknown task must be rejected")
	}
}
