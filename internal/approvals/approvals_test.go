package approvals

import (
	"context"
	"testing"
	"time"

	"github.com/shaznishiraz/minimcps/internal/state"
)

func project(t *testing.T) *state.Project {
	t.Helper()
	t.Setenv(state.HomeEnv, t.TempDir())
	p, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAskApproveAndDeny(t *testing.T) {
	q := New(project(t))
	q.poll = 10 * time.Millisecond
	for _, approve := range []bool{true, false} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				list, _ := q.Pending()
				if len(list) == 1 {
					if err := q.Decide(list[0].ID, approve, "because", "test"); err != nil {
						t.Error(err)
					}
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
		out, d, err := q.Ask(context.Background(), Request{Agent: "a", Tool: "pg_execute", Args: "{}"}, 5*time.Second)
		<-done
		if err != nil {
			t.Fatal(err)
		}
		want := Denied
		if approve {
			want = Approved
		}
		if out != want || d.Reason != "because" {
			t.Fatalf("got %s %+v, want %s", out, d, want)
		}
		if list, _ := q.Pending(); len(list) != 0 {
			t.Fatal("request left pending after decision")
		}
	}
}

func TestAskTimesOut(t *testing.T) {
	q := New(project(t))
	q.poll = 10 * time.Millisecond
	out, _, err := q.Ask(context.Background(), Request{Tool: "x"}, 50*time.Millisecond)
	if err != nil || out != TimedOut {
		t.Fatalf("got %s, %v", out, err)
	}
}

func TestDecideRejectsUnknownAndBadIDs(t *testing.T) {
	q := New(project(t))
	for _, id := range []string{"apr_0000000000000000", "../../etc/passwd", ""} {
		if err := q.Decide(id, true, "", "t"); err != ErrUnknown {
			t.Errorf("%q: got %v, want ErrUnknown", id, err)
		}
	}
}

func TestDecidedIsNotPending(t *testing.T) {
	q := New(project(t))
	q.poll = time.Hour // never pick up the decision
	go q.Ask(context.Background(), Request{Tool: "x"}, time.Minute)
	var id string
	for i := 0; i < 200 && id == ""; i++ {
		if list, _ := q.Pending(); len(list) == 1 {
			id = list[0].ID
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := q.Decide(id, false, "", "t"); err != nil {
		t.Fatal(err)
	}
	if list, _ := q.Pending(); len(list) != 0 {
		t.Fatal("decided request still listed as pending")
	}
}
