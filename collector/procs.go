package main

import (
	"encoding/json"
	"io"
	"sort"
	"sync"
	"time"
)

// RustNet looks up what started a program after it sees the program connect. A quick curl is gone by then, and with it
// the only link back to the agent. So this keeps its own list of what started what: names and process IDs, never arguments.

// How often to look. A process has to live about this long to be noticed.
const lookEvery = 40 * time.Millisecond

type process struct {
	PID   int       `json:"pid"`
	PPID  int       `json:"ppid"`
	Name  string    `json:"name"`
	Seen  time.Time `json:"seen"`
	Gone  time.Time `json:"gone"`
	Mark  int       `json:"strayagent_process"` // what the page knows this kind of line by
	birth int64     // tells a reused process ID from the same process
}

type family struct {
	mu    sync.Mutex
	alive map[int]*process
	all   []*process
	err   error
	stop  chan struct{}
	done  chan struct{}
}

func watchProcesses() *family {
	f := &family{alive: map[int]*process{}, stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(f.done)
		t := time.NewTicker(lookEvery)
		defer t.Stop()
		for {
			f.look(time.Now())
			select {
			case <-f.stop:
				return
			case <-t.C:
			}
		}
	}()
	return f
}

func (f *family) look(now time.Time) {
	list, err := listProcesses(f.alive, now)
	f.mu.Lock()
	defer f.mu.Unlock()
	if err != nil {
		f.err = err
		return
	}
	for _, p := range list {
		old := f.alive[p.PID]
		if old == nil || old.birth != p.birth {
			p.Seen, p.Gone, p.Mark = now, now, 1
			q := p
			f.alive[p.PID] = &q
			f.all = append(f.all, &q)
			continue
		}
		// The name changes when a shell turns into the program it runs. The parent is kept from the first look, because
		// a process whose parent has ended is handed to process 1.
		old.Gone, old.Name = now, p.Name
	}
	for pid, p := range f.alive {
		if p.Gone.Before(now) {
			delete(f.alive, pid)
		}
	}
}

func (f *family) finish() {
	close(f.stop)
	<-f.done
}

func (f *family) write(w io.Writer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	sort.SliceStable(f.all, func(i, j int) bool { return f.all[i].Seen.Before(f.all[j].Seen) })
	e := json.NewEncoder(w)
	for _, p := range f.all {
		if err := e.Encode(p); err != nil {
			return err
		}
	}
	return nil
}
