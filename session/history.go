package session

import "time"

type SwitchCause string

const (
	CauseTransport SwitchCause = "transport"
	CauseTimeout   SwitchCause = "unanswered_probes"
	CauseBlocked   SwitchCause = "blocked_writer"
	CauseFailback  SwitchCause = "failback"
)

// PathSwitch is published only after verified WELCOME and local attachment.
// Recovery measures from the first missed proof or observed transport error.
type PathSwitch struct {
	From, To string
	Epoch    uint64
	Cause    SwitchCause
	Recovery time.Duration
}

type RecoveryStats struct {
	Resumes, Switches, Failbacks               uint64
	Suspicions, AvertedSwitches, DroppedEvents uint64
	LastSwitch                                 PathSwitch
}

type PathHistory struct {
	Name                  string
	Attachments, Failures uint64
	ConsecutiveFailures   uint64
	LastRTT               time.Duration
}

// PathHistory is an in-memory snapshot in configured preference order.
func (c *Client) PathHistory() []PathHistory {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	return append([]PathHistory(nil), c.history...)
}

func (c *Client) clearHistory() {
	for i, p := range c.paths {
		c.history[i] = PathHistory{Name: p.Name}
	}
}

// NetworkChanged forgets failures learned on the previous network. It does
// not terminate a working session, change its keys or reset TLS budgets.
func (c *Client) NetworkChanged() {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	c.clearHistory()
	c.network++
}

func (c *Client) failed(idx int, connected time.Duration) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	h := &c.history[idx]
	if connected >= max(2*c.opts.FailbackDelay, 30*time.Second) {
		h.ConsecutiveFailures = 0
	}
	h.Failures++
	h.ConsecutiveFailures++
}

// Prefer an alternate over the path that just failed. Among alternatives
// try paths with fewer consecutive failures first, preserving order on ties.
func (c *Client) order() []int {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	n := len(c.paths)
	order := make([]int, n)
	for i := range order {
		order[i] = (i + c.next) % n
		if i == n-1 {
			break
		}
		for j := i; j > 0 && c.history[order[j]].ConsecutiveFailures < c.history[order[j-1]].ConsecutiveFailures; j-- {
			order[j-1], order[j] = order[j], order[j-1]
		}
	}
	return order
}

// Caller holds the session lock. Delivery is bounded and can never block IO.
func (c *Client) switched(l, old *link, returning bool) {
	h := &c.history[l.index]
	h.Attachments++
	h.LastRTT = l.rtt
	if old == nil {
		return
	}
	ev := PathSwitch{From: old.path, To: l.path, Epoch: l.epoch, Cause: old.cause}
	c.metrics.Resumes++
	if old.index != l.index {
		c.metrics.Switches++
	}
	if returning {
		ev.Cause = CauseFailback
		c.metrics.Failbacks++
	} else {
		ev.Recovery = time.Since(old.lostAt)
	}
	c.metrics.LastSwitch = ev
	if c.events != nil {
		select {
		case c.events <- ev:
		default:
			c.metrics.DroppedEvents++
		}
	}
}
