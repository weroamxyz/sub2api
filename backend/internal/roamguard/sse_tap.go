package roamguard

import (
	"bytes"
	"io"
	"strings"
	"sync"
)

// Tap never edits or delays a frame until stream completion. Frames are parsed
// before the bytes are returned to the gateway, so NoReplay is set before any
// empty-response/failover decision. Oversize frames are skipped, never buffered
// without a bound.
type Tap struct {
	io.ReadCloser
	mu            sync.Mutex
	pending, data []byte
	stream        bool
	status        int
	emit          func(Signal)
	closed        bool
	discard       bool
}

func NewTap(body io.ReadCloser, contentType string, status int, emit func(Signal)) *Tap {
	return &Tap{ReadCloser: body, stream: strings.Contains(contentType, "text/event-stream"), status: status, emit: emit}
}

const maxTapBytes = 8 << 20

func (t *Tap) Read(p []byte) (int, error) {
	n, e := t.ReadCloser.Read(p)
	if n > 0 {
		t.Feed(p[:n])
	}
	if e != nil {
		t.Finish()
	}
	return n, e
}
func (t *Tap) Feed(p []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	if !t.stream {
		if len(t.pending)+len(p) <= maxTapBytes && !t.discard {
			t.pending = append(t.pending, p...)
		} else {
			t.discard = true
			t.pending = nil
		}
		return
	}
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			if len(t.pending)+len(p) <= maxTapBytes && !t.discard {
				t.pending = append(t.pending, p...)
			} else {
				t.discard = true
				t.pending = nil
			}
			break
		}
		part := p[:i]
		p = p[i+1:]
		if len(t.pending)+len(part) > maxTapBytes {
			t.discard = true
		}
		if !t.discard {
			t.pending = append(t.pending, part...)
			t.line(t.pending)
		} else if len(part) == 0 {
			t.data = nil
		}
		t.pending = nil
		t.discard = false
	}
}
func (t *Tap) line(line []byte) {
	line = bytes.TrimSuffix(line, []byte{'\r'})
	if len(line) == 0 {
		t.parse(t.data)
		t.data = nil
		return
	}
	if bytes.HasPrefix(line, []byte("data:")) {
		x := bytes.TrimPrefix(line, []byte("data:"))
		x = bytes.TrimPrefix(x, []byte(" "))
		if len(t.data)+len(x) < maxTapBytes {
			if len(t.data) > 0 {
				t.data = append(t.data, '\n')
			}
			t.data = append(t.data, x...)
		}
	}
}
func (t *Tap) parse(b []byte) {
	for _, s := range Decode(b, t.status) {
		t.emit(s)
	}
}
func (t *Tap) Finish() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	t.closed = true
	if !t.discard {
		if t.stream {
			if len(t.pending) > 0 {
				t.line(t.pending)
			}
			t.parse(t.data)
		} else {
			t.parse(t.pending)
		}
	}
	t.pending = nil
	t.data = nil
}
func (t *Tap) Close() error { t.Finish(); return t.ReadCloser.Close() }
