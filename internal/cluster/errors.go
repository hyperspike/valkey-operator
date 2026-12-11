/*
Copyright 2024 Dan Molik.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package cluster

import (
	"errors"
	"fmt"
	"time"
)

// ErrNotReady signals a transient state (pods starting, gossip not yet
// converged, a migration or failover in flight). Callers requeue rather than
// fail.
var ErrNotReady = errors.New("valkey cluster not ready")

// notReady is an ErrNotReady that knows when to look again.
type notReady struct {
	error
	after time.Duration
}

func (e notReady) Unwrap() error { return e.error }

// NotReadyIn is NotReadyf for a state worth looking at again after d, rather
// than after the caller's default.
func NotReadyIn(d time.Duration, format string, args ...any) error {
	return notReady{error: NotReadyf(format, args...), after: d}
}

// RetryAfter returns when the state err reports is worth looking at again, or
// otherwise if it doesn't say.
func RetryAfter(err error, otherwise time.Duration) time.Duration {
	var n notReady
	if errors.As(err, &n) {
		return n.after
	}
	return otherwise
}

// NotReadyf returns an ErrNotReady that says what it is waiting for.
func NotReadyf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrNotReady, fmt.Sprintf(format, args...))
}
