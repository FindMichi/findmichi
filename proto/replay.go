// SPDX-License-Identifier: Apache-2.0
package proto

// ReplayWindow is a sliding-window anti-replay filter (RFC 6479 style) over 64-bit counters.
// It is not safe for concurrent use; callers hold the session lock.
type ReplayWindow struct {
	last   uint64
	bitmap [windowWords]uint64
	init   bool
}

const (
	windowWords = 32 // 2048 bits
	windowSize  = windowWords*64 - 64
)

// Check reports whether counter is acceptable and, if so, records it.
func (w *ReplayWindow) Check(counter uint64) bool {
	if counter >= RejectAfterMsgs {
		return false
	}
	if !w.init {
		w.init = true
		w.last = counter
		w.bitmap[(counter/64)%windowWords] |= 1 << (counter % 64)
		return true
	}
	if counter > w.last {
		cur, idx := w.last/64, counter/64
		diff := idx - cur
		if diff > windowWords {
			diff = windowWords
		}
		for i := uint64(1); i <= diff; i++ {
			w.bitmap[(cur+i)%windowWords] = 0
		}
		w.last = counter
	} else if w.last-counter > windowSize {
		return false
	}
	word, bit := (counter/64)%windowWords, uint64(1)<<(counter%64)
	if w.bitmap[word]&bit != 0 {
		return false
	}
	w.bitmap[word] |= bit
	return true
}
