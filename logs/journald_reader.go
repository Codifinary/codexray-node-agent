// Copyright Codexray
// Derived from coroot/coroot-node-agent (https://github.com/coroot/coroot-node-agent).
// SPDX-License-Identifier: Apache-2.0

package logs

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/codifinary/logparser"
	"github.com/coreos/go-systemd/v22/sdjournal"
	"k8s.io/klog/v2"
)

const (
	journaldPollTimeout = 100 * time.Millisecond
)

type journaldSubscriber struct {
	ch   chan<- logparser.LogEntry
	done chan struct{}
}

type JournaldReader struct {
	journal     *sdjournal.Journal
	subscribers map[string]*journaldSubscriber
	until       chan time.Time
	lock        sync.Mutex
}

func NewJournaldReader(journalPaths ...string) (*JournaldReader, error) {
	r := &JournaldReader{
		until:       make(chan time.Time),
		subscribers: map[string]*journaldSubscriber{},
	}
	var err error
	var pathErrs []error
	skip := func(pathErr error) {
		klog.Errorln(pathErr)
		pathErrs = append(pathErrs, pathErr)
		if r.journal != nil {
			_ = r.journal.Close() // the journal is abandoned either way
			r.journal = nil
		}
	}
	for _, journalPath := range journalPaths {
		if r.journal, err = sdjournal.NewJournalFromDir(journalPath); err != nil {
			skip(fmt.Errorf("failed to get journal at %s: %w", journalPath, err))
			continue
		}
		usage, err := r.journal.GetUsage()
		if err != nil {
			skip(fmt.Errorf("failed to read journal disk space usage at %s: %w", journalPath, err))
			continue
		}
		if usage == 0 {
			skip(fmt.Errorf("journal at %s is empty", journalPath))
			continue
		}
		if err = r.journal.SeekRealtimeUsec(uint64(time.Now().Add(time.Millisecond).UnixNano() / 1000)); err != nil {
			return nil, err
		}
		//klog.Infof("systemd journal found in %s", journalPath)
		break
	}
	if r.journal == nil {
		return nil, fmt.Errorf("systemd journal not found in %s: %w", strings.Join(journalPaths, ","), errors.Join(pathErrs...))
	}
	go r.follow()
	return r, nil
}

func (r *JournaldReader) follow() {
	for {
		c, err := r.journal.Next()
		if err != nil {
			klog.Errorln("failed to read journal:", err)
			return
		}
		if c <= 0 {
			t := time.Now()
			ret := r.journal.Wait(journaldPollTimeout)
			if ret <= 0 && time.Since(t) < journaldPollTimeout { // inotify can't work due to system limits
				time.Sleep(journaldPollTimeout)
			}
			continue
		}
		e, err := r.journal.GetEntry()
		if err != nil {
			klog.Errorf("failed to read entry from journal")
			return
		}
		msg := e.Fields[sdjournal.SD_JOURNAL_FIELD_MESSAGE]
		if msg == "" {
			continue
		}
		le := logparser.LogEntry{
			Timestamp: time.UnixMicro(int64(e.RealtimeTimestamp)),
			Content:   msg,
			Level:     logparser.LevelByPriority(e.Fields[sdjournal.SD_JOURNAL_FIELD_PRIORITY]),
		}
		r.lock.Lock()
		sub, ok := r.subscribers[e.Fields[sdjournal.SD_JOURNAL_FIELD_SYSTEMD_CGROUP]]
		r.lock.Unlock()
		if !ok {
			continue
		}
		// A subscriber can be removed (its parser stopped) between the lookup and the send;
		// without the done case this goroutine, and with it every journald log, would block forever.
		select {
		case sub.ch <- le:
		case <-sub.done:
		}
	}
}

func (r *JournaldReader) Subscribe(cgroup string, ch chan<- logparser.LogEntry) error {
	r.lock.Lock()
	defer r.lock.Unlock()
	if _, ok := r.subscribers[cgroup]; ok {
		return fmt.Errorf(`duplicate subscriber for cgroup %s`, cgroup)
	}
	r.subscribers[cgroup] = &journaldSubscriber{ch: ch, done: make(chan struct{})}
	return nil
}

func (r *JournaldReader) Unsubscribe(cgroup string) {
	r.lock.Lock()
	defer r.lock.Unlock()
	sub, ok := r.subscribers[cgroup]
	if !ok {
		klog.Warning("unknown subscriber for cgroup", cgroup)
		return
	}
	close(sub.done)
	delete(r.subscribers, cgroup)
}

func (r *JournaldReader) Close() {
	_ = r.journal.Close()
}
