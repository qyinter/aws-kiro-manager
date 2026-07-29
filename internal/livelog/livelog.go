// Package livelog 把进程日志同时写入内存环形缓冲，供管理端实时控制台订阅。
package livelog

import (
	"log"
	"sync"
)

type LiveLog struct {
	mu      sync.RWMutex
	clients map[chan string]struct{}
	buffer  []string
}

var defaultLog = &LiveLog{
	clients: make(map[chan string]struct{}),
}

func (ll *LiveLog) Write(p []byte) (n int, err error) {
	msg := string(p)
	ll.mu.Lock()
	ll.buffer = append(ll.buffer, msg)
	if len(ll.buffer) > 200 {
		ll.buffer = ll.buffer[len(ll.buffer)-200:]
	}
	clients := make([]chan string, 0, len(ll.clients))
	for ch := range ll.clients {
		clients = append(clients, ch)
	}
	ll.mu.Unlock()

	for _, ch := range clients {
		select {
		case ch <- msg:
		default:
		}
	}
	return len(p), nil
}

// Subscribe 订阅实时日志流，返回消息通道与退订函数。
func Subscribe() (chan string, func()) { return defaultLog.subscribe() }

func (ll *LiveLog) subscribe() (chan string, func()) {
	// The retained history is at most 200 lines. Keep enough queue capacity for
	// all of it plus live bursts so a newly connected admin sees the newest
	// startup/integrity warnings instead of only the oldest 50 entries.
	ch := make(chan string, 250)
	ll.mu.Lock()
	ll.clients[ch] = struct{}{}
	history := make([]string, len(ll.buffer))
	copy(history, ll.buffer)
	ll.mu.Unlock()

	for _, h := range history {
		select {
		case ch <- h:
		default:
		}
	}

	return ch, func() {
		ll.mu.Lock()
		delete(ll.clients, ch)
		ll.mu.Unlock()
		close(ch)
	}
}

func Setup() {
	log.SetOutput(&multiWriter{writers: []interface{ Write([]byte) (int, error) }{
		log.Default().Writer(),
		defaultLog,
	}})
}

type multiWriter struct {
	writers []interface{ Write([]byte) (int, error) }
}

func (mw *multiWriter) Write(p []byte) (n int, err error) {
	for _, w := range mw.writers {
		w.Write(p)
	}
	return len(p), nil
}
