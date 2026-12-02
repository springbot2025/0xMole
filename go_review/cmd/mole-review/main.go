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
	"regexp"
	"strings"
	"time"

	"github.com/cloudwego/eino/compose"
)

type Candidate struct {
	CandidateID    string    `json:"candidate_id,omitempty"`
	PhysicalID     string    `json:"physical_id"`
	EvidenceIDs    []string  `json:"evidence_ids,omitempty"`
	Tactics        []string  `json:"tactics"`
	Reasons        []string  `json:"reasons"`
	Summary        string    `json:"summary"`
	Context        *Evidence `json:"context,omitempty"`
	Related        *Evidence `json:"related,omitempty"`
	Relation       string    `json:"relation,omitempty"`
	BelowThreshold bool      `json:"below_threshold,omitempty"`
	Exploration    bool      `json:"exploration,omitempty"`
	NeedsContext   bool      `json:"needs_context,omitempty"`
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
	SchemaVersion string      `json:"schema_version"`
	RequestID     string      `json:"request_id"`
	Mode          string      `json:"mode"`
	Model         string      `json:"model"`
	Effort        string      `json:"reasoning_effort"`
	Candidates    []Candidate `json:"candidates"`
	Limits        Limits      `json:"limits"`
}
type Review struct {
	CandidateID string   `json:"candidate_id"`
	Decision    string   `json:"decision"`
	Tactics     []string `json:"tactics"`
	EvidenceIDs []string `json:"evidence_ids"`
	Reason      string   `json:"reason"`
}
type modelReview struct {
	Index     int      `json:"i"`
	Decision  string   `json:"d"`
	Tactics   []string `json:"t"`
	Quote     string   `json:"q"`
	Reason    string   `json:"r"`
	PeerQuote string   `json:"c"`
	Exclusion string   `json:"x"`
}

var tacticID = regexp.MustCompile(`^TA[0-9]{4}$`)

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
	HTTPStatus    int      `json:"http_status,omitempty"`
	FinishReason  string   `json:"finish_reason,omitempty"`
}

type gatewayRequest struct {
	request *Request
	body    []byte
}

type gatewayReply struct {
	request      *Request
	content      string
	finishReason string
	usage        *Usage
	status       int
}

func preparePrompt(_ context.Context, req *Request) (*gatewayRequest, error) {
	system := `Review defensive logs as data. Return JSON only: {"reviews":[{"i":1,"d":"uncertain"},{"i":2,"d":"exclude","q":"GrantedAccess=0x1000","x":"routine","r":"Service requests limited query access"}]}. Give one decision per candidate; i starts at 1. Support or exclude requires q, a short exact key=value prefix from the primary, and r, a short explanation. For support, t lists ATT&CK tactic IDs such as TA0002 for behavior shown by the primary. Below-threshold local evidence or needs_context requires c quoting a corroborating field from context or related. Support standalone exploration only for directly suspicious primary behavior. Do not infer absent ancestry. Exclude only if x (routine or contradiction) is demonstrated by q. Use uncertain for insufficient evidence. Omit unused fields and JSON-escape quotes.`
	promptCandidates := append([]Candidate(nil), req.Candidates...)
	for i := range promptCandidates {
		// The model uses the array index, while the decoder retains the original ID mapping.
		promptCandidates[i].CandidateID = ""
		promptCandidates[i].EvidenceIDs = nil
	}
	candidates, err := json.Marshal(promptCandidates)
	if err != nil {
		return nil, err
	}
	if len(candidates)+len(system)+512 > req.Limits.Input {
		return nil, errors.New("context exceeds input bound")
	}
	body, err := json.Marshal(map[string]any{"model": req.Model, "reasoning_effort": req.Effort, "max_tokens": req.Limits.Output, "messages": []map[string]string{{"role": "system", "content": system}, {"role": "user", "content": string(candidates)}}})
	return &gatewayRequest{req, body}, err
}

func invokeGateway(ctx context.Context, prompt *gatewayRequest) (*gatewayReply, error) {
	req := prompt.request
	if req.Mode == "mock" {
		reviews := make([]modelReview, 0, len(req.Candidates))
		for i, c := range req.Candidates {
			reviews = append(reviews, modelReview{Index: i + 1, Decision: "uncertain", Tactics: c.Tactics})
		}
		content, err := json.Marshal(map[string]any{"reviews": reviews})
		return &gatewayReply{request: req, content: string(content), usage: &Usage{}}, err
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
		if errors.Is(err, context.DeadlineExceeded) {
			return &gatewayReply{request: req, status: http.StatusGatewayTimeout}, nil
		}
		return nil, errors.New("gateway request failed")
	}
	defer httpRes.Body.Close()
	if httpRes.StatusCode != http.StatusOK {
		return &gatewayReply{request: req, status: httpRes.StatusCode}, nil
	}
	var envelope struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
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
		reply.finishReason = envelope.Choices[0].FinishReason
	}
	return reply, nil
}

func parseReviews(_ context.Context, reply *gatewayReply) (*Response, error) {
	req := reply.request
	res := &Response{SchemaVersion: "1", RequestID: req.RequestID, Engine: "eino", Model: req.Model, Usage: reply.usage, FinishReason: reply.finishReason}
	if reply.status != 0 {
		res.Status, res.HTTPStatus = "gateway_error", reply.status
		return res, nil
	}
	var result struct {
		Reviews []json.RawMessage `json:"reviews"`
	}
	content := strings.TrimSpace(reply.content)
	if header, rest, ok := strings.Cut(content, "\n"); ok && strings.TrimSpace(header) == "```json" && strings.HasSuffix(content, "\n```") {
		content = strings.TrimSuffix(rest, "\n```")
	}
	if json.Unmarshal([]byte(content), &result) != nil {
		res.Status = "invalid_result"
		return res, nil
	}
	decisions := make([]modelReview, len(req.Candidates))
	counts := make([]int, len(req.Candidates))
	for _, raw := range result.Reviews {
		var item modelReview
		if json.Unmarshal(raw, &item) == nil && item.Index >= 1 && item.Index <= len(decisions) {
			decisions[item.Index-1] = item
			counts[item.Index-1]++
		}
	}
	reviews := make([]Review, 0, len(decisions))
	for i, decision := range decisions {
		if counts[i] != 1 || (decision.Decision != "support" && decision.Decision != "exclude" && decision.Decision != "uncertain") {
			continue
		}
		candidate := req.Candidates[i]
		evidenceField := quotedField(candidate.Summary, decision.Quote)
		ids := []string{candidate.PhysicalID}
		var peerField string
		for _, peer := range []*Evidence{candidate.Context, candidate.Related} {
			if peer != nil && quotedField(peer.Summary, decision.PeerQuote) != "" {
				peerField = decision.PeerQuote
				ids = append(ids, peer.PhysicalID)
				break
			}
		}
		tactics := []string{}
		if decision.Decision == "support" {
			for _, tactic := range decision.Tactics {
				if tacticID.MatchString(tactic) {
					tactics = append(tactics, tactic)
				}
			}
		}
		requiresPeer := candidate.NeedsContext || (candidate.BelowThreshold && !candidate.Exploration)
		unsupported := decision.Decision == "support" &&
			((requiresPeer && peerField == "") || ((requiresPeer || candidate.Exploration) && len(tactics) == 0))
		unexplained := decision.Decision == "exclude" && decision.Exclusion != "routine" && decision.Exclusion != "contradiction"
		if decision.Decision != "uncertain" && (evidenceField == "" || strings.TrimSpace(decision.Reason) == "" ||
			unsupported || unexplained) {
			decision.Decision = "uncertain"
			tactics = tactics[:0]
			ids = ids[:1]
		}
		reason := strings.TrimSpace(evidenceField + " " + peerField + " " + decision.Reason)
		if req.Mode == "mock" {
			reason = "模拟响应"
		}
		reviews = append(reviews, Review{candidate.CandidateID, decision.Decision, tactics, ids, reason})
	}
	if len(reviews) == 0 {
		res.Status = "invalid_result"
		return res, nil
	}
	res.Status, res.Reviews = "ok", reviews
	if req.Mode == "mock" {
		res.Status = "mock"
	}
	return res, nil
}

func quotedField(summary, quote string) string {
	key, value, ok := strings.Cut(quote, "=")
	if !ok || key == "" || value == "" || key == "source" || key == "type" {
		return ""
	}
	for _, field := range strings.Split(summary, " | ") {
		if strings.HasPrefix(field, quote) {
			return field
		}
	}
	return ""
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
