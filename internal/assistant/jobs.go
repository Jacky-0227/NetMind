package assistant

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

// JobSnapshot represents an async AI request job so LuCI / rpcd never blocks waiting
// for multi-second cloud model calls (Standalone Plan Section 3).
type JobSnapshot struct {
	JobID      string           `json:"job_id"`
	Endpoint   string           `json:"endpoint"`
	Status     string           `json:"status"` // "queued", "running", "completed", "failed"
	CreatedUTC int64            `json:"created_utc"`
	UpdatedUTC int64            `json:"updated_utc"`
	Error      string           `json:"error,omitempty"`
	Result     *AssistantResult `json:"result,omitempty"`
}

// JobManager enforces AI concurrency = 1 on R4S and retains bounded recent job snapshots in RAM.
type JobManager struct {
	svc     *Service
	sem     chan struct{}
	timeout time.Duration

	mu      sync.RWMutex
	jobs    map[string]*JobSnapshot
	order   []string
	maxJobs int
}

func NewJobManager(svc *Service, concurrency int, timeout time.Duration) *JobManager {
	if concurrency <= 0 {
		concurrency = 1
	}
	if timeout <= 0 {
		timeout = 35 * time.Second
	}
	return &JobManager{
		svc:     svc,
		sem:     make(chan struct{}, concurrency),
		timeout: timeout,
		jobs:    map[string]*JobSnapshot{},
		maxJobs: 32,
	}
}

func (m *JobManager) StartAsk(req AskRequest) JobSnapshot {
	if req.PreviousJob != "" {
		if j, err := m.Get(req.PreviousJob); err == nil && j.Status == "completed" && j.Result != nil && j.Result.DataOrigin == "live" && time.Now().Unix()-j.UpdatedUTC < 3600 {
			req.previous = j.Result
		}
	}
	return m.start("/api/v1/assistant/ask", func(ctx context.Context) (*AssistantResult, error) {
		return m.svc.Ask(ctx, req)
	})
}

func (m *JobManager) StartExplain(req ExplainRequest) JobSnapshot {
	return m.start("/api/v1/incidents/"+req.IncidentID+"/explain", func(ctx context.Context) (*AssistantResult, error) {
		return m.svc.ExplainIncident(ctx, req)
	})
}

func (m *JobManager) start(endpoint string, fn func(context.Context) (*AssistantResult, error)) JobSnapshot {
	now := time.Now().UTC().Unix()
	id := newJobID()
	snap := &JobSnapshot{
		JobID:      id,
		Endpoint:   endpoint,
		Status:     "queued",
		CreatedUTC: now,
		UpdatedUTC: now,
	}

	m.mu.Lock()
	// Bound queued work; never start a job that has already been evicted.
	if len(m.order) >= m.maxJobs {
		drop := -1
		for i, old := range m.order {
			if j := m.jobs[old]; j.Status == "failed" || j.Status == "completed" {
				drop = i
				break
			}
		}
		if drop < 0 {
			m.mu.Unlock()
			snap.JobID = ""
			snap.Status = "failed"
			snap.Error = "已有多条分析正在等待"
			return *snap
		}
		delete(m.jobs, m.order[drop])
		m.order = append(m.order[:drop], m.order[drop+1:]...)
	}
	m.jobs[id] = snap
	m.order = append(m.order, id)
	out := *snap
	m.mu.Unlock()

	go func() {
		// Retain the job even while another request is active: callers poll by ID.
		ctx, cancel := context.WithTimeout(context.Background(), m.timeout)
		defer cancel()
		select {
		case m.sem <- struct{}{}:
			defer func() { <-m.sem }()
		case <-ctx.Done():
			m.mu.Lock()
			snap.Status = "failed"
			snap.Error = "等待分析超时"
			snap.UpdatedUTC = time.Now().Unix()
			m.mu.Unlock()
			return
		}

		m.mu.Lock()
		if j, ok := m.jobs[id]; ok {
			j.Status = "running"
			j.UpdatedUTC = time.Now().UTC().Unix()
		}
		m.mu.Unlock()

		res, err := fn(ctx)

		m.mu.Lock()
		defer m.mu.Unlock()
		if j, ok := m.jobs[id]; ok {
			j.UpdatedUTC = time.Now().UTC().Unix()
			if err != nil {
				j.Status = "failed"
				j.Error = ScrubLogText(err.Error())
			} else {
				j.Status = "completed"
				j.Result = res
			}
		}
	}()

	return out
}

func (m *JobManager) Get(jobID string) (*JobSnapshot, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	j, ok := m.jobs[jobID]
	if !ok {
		return nil, errors.New("job not found or expired")
	}
	cp := *j
	return &cp, nil
}

func newJobID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "job-" + hex.EncodeToString(b[:])
}
