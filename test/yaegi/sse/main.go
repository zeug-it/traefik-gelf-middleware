// Command sse is the load test's streaming backend: it sends one event, flushes, and holds the
// response open, so a client only sees the event if every writer on the way passes the flush on.
package main

import (
	"log"
	"net/http"
	"time"
)

func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: flushed\n\n"))
		if err := http.NewResponseController(w).Flush(); err != nil {
			log.Print(err)
		}
		time.Sleep(30 * time.Second)
	})
	log.Fatal(http.ListenAndServe("127.0.0.1:8081", nil))
}
