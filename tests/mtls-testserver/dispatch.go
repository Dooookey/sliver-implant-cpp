package main

// dispatch.go - one reader for every server-opened stream, routed by envelope id.
//
// Replies come back as *server-opened* yamux streams, so every reader that calls
// AcceptStream() competes with the others: two concurrent requests used to steal each
// other's reply and the session died with a yamux reset. This router owns AcceptStream for
// a scoped window and hands each frame to the waiter registered for its envelope id; frames
// nobody waits for (tunnel data pushed by the implant, the reply of a long command nobody
// reads) go to a bounded queue the caller can drain.

import (
	"fmt"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
)

const routerQueueDepth = 4096

type router struct {
	sess    *yamux.Session
	mu      sync.Mutex
	waiters map[uint64]chan []byte
	queue   chan []byte
	stop    chan struct{}
	once    sync.Once
}

func newRouter(sess *yamux.Session) *router {
	r := &router{
		sess:    sess,
		waiters: make(map[uint64]chan []byte),
		queue:   make(chan []byte, routerQueueDepth),
		stop:    make(chan struct{}),
	}
	go r.loop()
	return r
}

// Close stops the router. The accept goroutine below may stay blocked until the session
// ends; that is deliberate - it must not swallow a later stream on a live session.
func (r *router) Close() {
	r.once.Do(func() { close(r.stop) })
}

// Await returns the reply envelope whose id matches, or an error on timeout.
func (r *router) Await(id uint64, timeout time.Duration) ([]byte, error) {
	ch := make(chan []byte, 1)
	r.mu.Lock()
	r.waiters[id] = ch
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.waiters, id)
		r.mu.Unlock()
	}()
	select {
	case env := <-ch:
		return env, nil
	case <-time.After(timeout):
		return nil, fmt.Errorf("no reply for id %d within %v", id, timeout)
	}
}

// Next returns the next frame nobody was waiting for (tunnel data, stray replies).
func (r *router) Next(timeout time.Duration) ([]byte, error) {
	select {
	case env := <-r.queue:
		return env, nil
	case <-time.After(timeout):
		return nil, fmt.Errorf("no unsolicited frame within %v", timeout)
	}
}

func (r *router) loop() {
	for {
		streamCh := make(chan *yamux.Stream, 1)
		go func() {
			s, err := r.sess.AcceptStream()
			if err != nil {
				close(streamCh)
				return
			}
			streamCh <- s
		}()
		select {
		case s, ok := <-streamCh:
			if !ok {
				return
			}
			go r.handle(s)
		case <-r.stop:
			return
		}
	}
}

func (r *router) handle(s *yamux.Stream) {
	defer s.Close()
	_, env, err := readFrame(s)
	if err != nil {
		return
	}
	v, _ := envelopeFields(env)
	id := v[1]
	r.mu.Lock()
	ch, ok := r.waiters[id]
	r.mu.Unlock()
	if ok {
		select {
		case ch <- env:
		default: // a waiter that already timed out
		}
		return
	}
	select {
	case r.queue <- env:
	default: // queue full: dropping a stray frame is better than blocking the router
	}
}
