package server

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/sebastianmkk/artifex/agent"
	"github.com/sebastianmkk/artifex/guard"
	"github.com/sebastianmkk/artifex/locale"
)

// serverShutdownWait bounds how long Close waits for server-owned goroutines so a
// wedged agent or archive job cannot hang process exit.
const serverShutdownWait = 10 * time.Second

// Close releases process-scoped resources owned by Server. Foothold egress
// tunnels are ssh child processes: stop them explicitly so a shutdown never
// leaves a socks listener behind pointing at a target. Safe to call repeatedly.
//
// It first cancels the server context — which stops the scheduler, notifier,
// reconcile and chat loops from starting new work — then waits for the goroutines
// that write files under the data directory: the engine's planner/worker/deadline
// loops, the task archive worker and the side-question flusher. Waiting here is
// what makes teardown deterministic: once Close returns, no transcript, archive
// or side-question write can land in a directory the caller is about to remove.
func (s *Server) Close() {
	if s == nil {
		return
	}
	if s.cancel != nil {
		s.cancel()
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), serverShutdownWait)
	defer cancel()
	if s.engine != nil {
		if err := s.engine.Shutdown(waitCtx); err != nil {
			log.Printf(locale.Text(locale.ServerDefault(), "[engine] shutdown: %v"), err)
		}
	}
	if !waitGroupDone(waitCtx, &s.archiveWG) {
		log.Print(locale.Text(locale.ServerDefault(), "[task-archive] shutdown: worker did not stop in time"))
	}
	if s.side != nil {
		select {
		case <-s.side.done:
		case <-waitCtx.Done():
			log.Print(locale.Text(locale.ServerDefault(), "[btw] shutdown: flusher did not stop in time"))
		}
	}
	if s.footholdTunnels != nil {
		s.footholdTunnels.StopAll()
	}
	done := make(chan struct{})
	go func() {
		s.archiveWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(managerShutdownTimeout):
	}
	agent.SetFootholdStore(nil, nil)
	agent.SetFootholdPolicy(nil)
	agent.SetFootholdBrief(nil)
	guard.SetAutoApprove(nil)
}

// waitGroupDone waits for wg or ctx, whichever comes first.
func waitGroupDone(ctx context.Context, wg *sync.WaitGroup) bool {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-ctx.Done():
		return false
	}
}
