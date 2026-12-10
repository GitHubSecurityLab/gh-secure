package github

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func fixtureChange() WorkflowChange {
	return WorkflowChange{
		BaseSHA: strings.Repeat("a", 40), Base: "main", Branch: "gh-secure/build-provenance-1",
		Files:   map[string]string{".github/workflows/release.yml": "jobs: {}\n"},
		Message: "add build provenance attestations", Title: "Add build provenance attestations", Body: "body",
	}
}

func TestProposeWorkflowChangeCommitsOnANewBranchAndOpensAPullRequest(t *testing.T) {
	var requests []string
	client := fixtureWriteClient(t, "github.com", func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.EscapedPath(), "/repos/owner/repo")
		requests = append(requests, r.Method+" "+path)
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + path {
		case "GET /git/commits/" + strings.Repeat("a", 40):
			fmt.Fprintf(w, `{"tree":{"sha":%q}}`, strings.Repeat("b", 40))
		case "POST /git/trees":
			assertRequestBody(t, r, `{"base_tree":"`+strings.Repeat("b", 40)+`","tree":[{"path":".github/workflows/release.yml","mode":"100644","type":"blob","content":"jobs: {}\n"}]}`)
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"sha":%q}`, strings.Repeat("c", 40))
		case "POST /git/commits":
			assertRequestBody(t, r, `{"message":"add build provenance attestations","tree":"`+strings.Repeat("c", 40)+`","parents":["`+strings.Repeat("a", 40)+`"]}`)
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"sha":%q}`, strings.Repeat("d", 40))
		case "POST /git/refs":
			assertRequestBody(t, r, `{"ref":"refs/heads/gh-secure/build-provenance-1","sha":"`+strings.Repeat("d", 40)+`"}`)
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, `{}`)
		case "POST /pulls":
			assertRequestBody(t, r, `{"title":"Add build provenance attestations","head":"gh-secure/build-provenance-1","base":"main","body":"body"}`)
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, `{"number":7,"html_url":"https://github.com/owner/repo/pull/7"}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, path)
			w.WriteHeader(http.StatusTeapot)
		}
	})
	pull, err := client.ProposeWorkflowChange(t.Context(), fixtureRepo().Target, fixtureChange())
	if err != nil || pull.Number != 7 || pull.URL != "https://github.com/owner/repo/pull/7" {
		t.Fatalf("pull %+v error %v", pull, err)
	}
	if len(requests) != 5 {
		t.Fatalf("requests %v", requests)
	}
}

func TestProposeWorkflowChangeReportsFailuresWithoutRetrying(t *testing.T) {
	for _, test := range []struct {
		name, failing string
		status        int
		branchCreated bool
		scopeHint     bool
	}{
		{name: "tree without workflow scope", failing: "POST /git/trees", status: http.StatusNotFound, scopeHint: true},
		{name: "ref without workflow scope", failing: "POST /git/refs", status: http.StatusForbidden, scopeHint: true},
		{name: "existing branch", failing: "POST /git/refs", status: http.StatusUnprocessableEntity},
		{name: "pull request", failing: "POST /pulls", status: http.StatusUnprocessableEntity, branchCreated: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := map[string]int{}
			client := fixtureWriteClient(t, "github.com", func(w http.ResponseWriter, r *http.Request) {
				request := r.Method + " " + strings.TrimPrefix(r.URL.EscapedPath(), "/repos/owner/repo")
				if strings.HasPrefix(request, "GET /git/commits/") {
					request = "GET /git/commits"
				}
				calls[request]++
				w.Header().Set("Content-Type", "application/json")
				if request == test.failing {
					w.WriteHeader(test.status)
					fmt.Fprint(w, `{"message":"fixture-secret"}`)
					return
				}
				if r.Method == http.MethodPost {
					w.WriteHeader(http.StatusCreated)
				}
				fmt.Fprintf(w, `{"sha":%q,"tree":{"sha":%q}}`, strings.Repeat("e", 40), strings.Repeat("e", 40))
			})
			_, err := client.ProposeWorkflowChange(t.Context(), fixtureRepo().Target, fixtureChange())
			if err == nil || calls[test.failing] != 1 {
				t.Fatalf("error %v calls %v", err, calls)
			}
			var created *BranchCreatedError
			if errors.As(err, &created) != test.branchCreated || errors.Is(err, ErrWorkflowScope) != test.scopeHint {
				t.Fatalf("error %v", err)
			}
			if strings.Contains(err.Error(), "fixture-secret") {
				t.Fatalf("error echoes response body: %v", err)
			}
		})
	}
}

func TestProposeWorkflowChangeRejectsInvalidChangesBeforeRequests(t *testing.T) {
	client := fixtureClient(t, "github.com", func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request %s", r.URL)
	})
	for name, change := range map[string]func(*WorkflowChange){
		"non-workflow path": func(c *WorkflowChange) { c.Files = map[string]string{"README.md": "x"} },
		"unsafe branch":     func(c *WorkflowChange) { c.Branch = "-x" },
		"abbreviated base":  func(c *WorkflowChange) { c.BaseSHA = "abc" },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := fixtureChange()
			change(&invalid)
			if _, err := client.ProposeWorkflowChange(t.Context(), fixtureRepo().Target, invalid); err == nil {
				t.Fatal("invalid change accepted")
			}
		})
	}
}
