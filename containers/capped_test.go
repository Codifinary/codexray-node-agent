// Copyright Codexray
// SPDX-License-Identifier: Apache-2.0

package containers

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestCappedContainersCountOncePerContainer(t *testing.T) {
	var c cappedContainers
	now := time.Now()
	a, b := ContainerID("/k8s/ns/a/c"), ContainerID("/k8s/ns/b/c")

	assert.True(t, c.add(a, now))
	// Retries of a (other pids, or after IgnoredContainersCacheTTL) are not new drops.
	assert.False(t, c.add(a, now.Add(time.Second)))
	assert.False(t, c.add(a, now.Add(time.Minute)))
	assert.True(t, c.add(b, now))
	assert.Len(t, c.lastAttempt, 2)
}

func TestCappedContainersForget(t *testing.T) {
	var c cappedContainers
	id := ContainerID("/k8s/ns/a/c")
	c.add(id, time.Now())
	c.forget(id) // admitted once the cap had room
	assert.True(t, c.add(id, time.Now()), "capped again later counts again")
}

func TestCappedContainersPrune(t *testing.T) {
	var c cappedContainers
	now := time.Now()
	gone, retried := ContainerID("/k8s/ns/gone/c"), ContainerID("/k8s/ns/retried/c")
	c.add(gone, now.Add(-30*time.Minute))
	c.add(retried, now.Add(-30*time.Minute))
	c.add(retried, now.Add(-time.Minute)) // still being retried

	c.prune(now.Add(-2 * gcInterval))
	assert.NotContains(t, c.lastAttempt, gone)
	assert.Contains(t, c.lastAttempt, retried)
	assert.True(t, c.add(gone, now), "a pruned container counts again")
}
