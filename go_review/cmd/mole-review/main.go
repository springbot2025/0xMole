package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/cloudwego/eino/compose"
)

type Candidate struct {
	CandidateID    string            `json:"candidate_id"`
	PhysicalID     string            `json:"physical_id"`
	EvidenceIDs    []string          `json:"evidence_ids"`
	Tactics        []string          `json:"tactics"`
	Reasons        []string          `json:"reasons,omitempty"`
	Summary        string            `json:"summary"`
	Context        *Evidence         `json:"context,omitempty"`
	LocalReasons   []string          `json:"local_reasons,omitempty"`
	LinkedEvidence *Evidence         `json:"linked_evidence,omitempty"`
	Votes          []string          `json:"votes,omitempty"`
	VoteReasons    map[string]string `json:"vote_reasons,omitempty"`
}
type Evidence struct {
	PhysicalID string `json:"physical_id"`
	Summary    string `json:"summary"`
}

type Limits struct {
	Input   int `json:"max_input_tokens"`
	Output  int `json:"max_output_tokens"`
	Timeout int `json:"timeout_seconds"`
}
type Request struct {
	SchemaVersion   string      `json:"schema_version"`
	RequestID       string      `json:"request_id"`
	Mode            string      `json:"mode"`
	Model           string      `json:"model"`
	Effort          string      `json:"reasoning_effort"`
	ScenarioContext string      `json:"scenario_context,omitempty"`
	Candidates      []Candidate `json:"candidates"`
	Limits          Limits      `json:"limits"`
}
type Review struct {
	CandidateID string   `json:"candidate_id"`
	Decision    string   `json:"decision"`
	Tactics     []string `json:"tactics"`
	EvidenceIDs []string `json:"evidence_ids"`
	Reason      string   `json:"reason"`
}
type Usage struct {
	Input  int `json:"input_tokens"`
	Output int `json:"output_tokens"`
}
type Response struct {
	SchemaVersion string   `json:"schema_version"`
	RequestID     string   `json:"request_id"`
	Status        string   `json:"status"`
	Engine        string   `json:"engine"`
	Model         string   `json:"model"`
	Reviews       []Review `json:"reviews"`
	Usage         *Usage   `json:"usage"`
}

type gatewayRequest struct {
	request *Request
	body    []byte
}

type gatewayReply struct {
	request *Request
	content string
	usage   *Usage
}

func preparePrompt(_ context.Context, req *Request) (*gatewayRequest, error) {
	system := "You are a SOC analyst reviewing log records from one incident scenario. The pipeline has already correlated each candidate with other logs; treat local_reasons and linked_evidence as established facts, not guesses. Attackers routinely disguise tooling as maintenance scripts, health checks, updaters and service binaries, so a plausible name does NOT clear a record. Conversely, ordinary platform activity (system processes loading system DLLs, vendor updaters, AV scanning lsass, scheduled maintenance launched by systemd/cron) is not attacker activity unless it is linked to the suspected chain. Judge each candidate on whether it belongs to the suspected attack chain described in scenario_context. Return only a JSON object with a reviews array. Each review contains candidate_id, decision (support, exclude or uncertain), tactics (an array of TA identifiers such as TA0002), evidence_ids (an array of physical IDs), and a brief reason string. For support or exclude, cite the candidate's physical_id. Use uncertain when evidence is insufficient."
	candidates, err := json.Marshal(req.Candidates)
	if err != nil {
		return nil, err
	}
	// Rough token estimate: JSON log text averages ~3 bytes per token. Python owns the bound.
	if (len(candidates)+len(system)+512)/3 > req.Limits.Input {
		return nil, errors.New("context exceeds input bound")
	}
	user := string(candidates)
	if ctx := strings.TrimSpace(req.ScenarioContext); ctx != "" {
		user = "scenario_context: " + ctx + "\n\ncandidates: " + string(candidates)
	}
	body, err := json.Marshal(map[string]any{"model": req.Model, "reasoning_effort": req.Effort, "max_tokens": req.Limits.Output, "messages": []map[string]string{{"role": "system", "content": system}, {"role": "user", "content": user}}})
	return &gatewayRequest{req, body}, err
}

func invokeGateway(ctx context.Context, prompt *gatewayRequest) (*gatewayReply, error) {
	req := prompt.request
	if req.Mode == "mock" {
		reviews := make([]Review, 0, len(req.Candidates))
		for _, c := range req.Candidates {
			reviews = append(reviews, Review{c.CandidateID, "uncertain", c.Tactics, c.EvidenceIDs, "模拟响应"})
		}
		content, err := json.Marshal(map[string]any{"reviews": reviews})
		return &gatewayReply{req, string(content), &Usage{}}, err
	}
	base, key := strings.TrimRight(os.Getenv("OPENAI_BASE_URL"), "/"), os.Getenv("OPENAI_API_KEY")
	callCtx, cancel := context.WithTimeout(ctx, time.Duration(req.Limits.Timeout)*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(callCtx, "POST", base+"/chat/completions", bytes.NewReader(prompt.body))
	if err != nil {
		return nil, errors.New("invalid gateway URL")
	}
	httpReq.Header.Set("Authorization", "Bearer "+key)
	httpReq.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: time.Duration(req.Limits.Timeout) * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	httpRes, err := client.Do(httpReq)
	if err != nil {
		return nil, errors.New("gateway request failed")
	}
	defer httpRes.Body.Close()
	if httpRes.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("gateway HTTP status %d", httpRes.StatusCode)
	}
	var envelope struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage *struct {
			Input  *int `json:"prompt_tokens"`
			Output *int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if json.NewDecoder(io.LimitReader(httpRes.Body, 1<<20)).Decode(&envelope) != nil {
		return nil, errors.New("invalid gateway response")
	}
	reply := &gatewayReply{request: req}
	if envelope.Usage != nil && envelope.Usage.Input != nil && envelope.Usage.Output != nil && *envelope.Usage.Input >= 0 && *envelope.Usage.Output >= 0 {
		reply.usage = &Usage{*envelope.Usage.Input, *envelope.Usage.Output}
	}
	if len(envelope.Choices) == 1 {
		reply.content = envelope.Choices[0].Message.Content
		if strings.TrimSpace(reply.content) == "" {
			return nil, errors.New("empty content: reasoning exhausted max_tokens")
		}
	}
	return reply, nil
}

func parseReviews(_ context.Context, reply *gatewayReply) (*Response, error) {
	req := reply.request
	res := &Response{SchemaVersion: "1", RequestID: req.RequestID, Engine: "eino", Model: req.Model, Usage: reply.usage}
	var result struct {
		Reviews []Review `json:"reviews"`
	}
	content := strings.TrimSpace(reply.content)
	if strings.HasPrefix(content, "```") {
		content = strings.TrimPrefix(strings.TrimPrefix(content, "```json"), "```")
		content = strings.TrimSuffix(strings.TrimSpace(content), "```")
	}
	if json.Unmarshal([]byte(content), &result) != nil || result.Reviews == nil {
		res.Status = "invalid_result"
		return res, nil
	}
	res.Status, res.Reviews = "ok", result.Reviews
	if req.Mode == "mock" {
		res.Status = "mock"
	}
	return res, nil
}

func run() error {
	var req Request
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 1<<20))
	if decoder.Decode(&req) != nil {
		return errors.New("invalid request JSON")
	}
	chain := compose.NewChain[*Request, *Response]().
		AppendLambda(compose.InvokableLambda(preparePrompt)).
		AppendLambda(compose.InvokableLambda(invokeGateway)).
		AppendLambda(compose.InvokableLambda(parseReviews))
	runnable, err := chain.Compile(context.Background())
	if err != nil {
		return err
	}
	res, err := runnable.Invoke(context.Background(), &req)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(res)
}

func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, "review failed; retain local prediction")
		os.Exit(1)
	}
}
