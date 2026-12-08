// Package clock provides Tokyo timezone helpers and a Clock abstraction for production and testing.
package clock

import (
	"sync"
	"time"
	_ "time/tzdata" // Embed timezone database so Asia/Tokyo is available without OS tzdata.
)

var tokyoLoc = sync.OnceValue(func() *time.Location {
	loc, err := time.LoadLocation("Asia/Tokyo")
	if err != nil {
		return time.FixedZone("JST", 9*3600)
	}
	return loc
})

// Tokyo returns the Asia/Tokyo location, falling back to a fixed JST (+09:00) zone.
func Tokyo() *time.Location {
	return tokyoLoc()
}

// TokyoDate returns the YYYY-MM-DD calendar date of t in the Asia/Tokyo timezone.
func TokyoDate(t time.Time) string {
	return t.In(Tokyo()).Format(time.DateOnly)
}

// Clock provides the current time.
type Clock interface {
	Now() time.Time
}

// SystemClock implements Clock using the operating system wall clock.
type SystemClock struct{}

// Now returns the current system time.
func (SystemClock) Now() time.Time {
	return time.Now()
}

// FixedClock is a thread-safe Clock implementation that returns a controllable time for tests.
type FixedClock struct {
	mu  sync.RWMutex
	now time.Time
}

// NewFixed returns a FixedClock initialized to t.
func NewFixed(t time.Time) *FixedClock {
	return &FixedClock{now: t}
}

// Now returns the clock's current time.
func (c *FixedClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

// Set updates the clock's current time to t.
func (c *FixedClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

// Advance shifts the clock's current time forward by d.
func (c *FixedClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}
