// Copyright Codexray
// SPDX-License-Identifier: Apache-2.0

package containers

import "time"

// cappedContainers remembers the containers turned away by
// --max-monitored-containers, so each counts once in
// node_agent_dropped_total{component="containers",reason="cap"} however often
// its processes are retried. Used from the registry goroutine only.
type cappedContainers struct {
	lastAttempt map[ContainerID]time.Time
}

// add records an attempt for id and reports whether id is newly capped.
func (c *cappedContainers) add(id ContainerID, now time.Time) bool {
	if c.lastAttempt == nil {
		c.lastAttempt = map[ContainerID]time.Time{}
	}
	_, seen := c.lastAttempt[id]
	c.lastAttempt[id] = now
	return !seen
}

// forget drops id once it is monitored: capped again later, it counts again.
func (c *cappedContainers) forget(id ContainerID) {
	delete(c.lastAttempt, id)
}

// prune drops containers with no attempt since before: gone, or idle long
// enough that a later attempt counts as a new drop.
func (c *cappedContainers) prune(before time.Time) {
	for id, t := range c.lastAttempt {
		if t.Before(before) {
			delete(c.lastAttempt, id)
		}
	}
}
