package main

import (
	"compress/gzip"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func fixture(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	root := t.TempDir()
	for name, content := range map[string]string{
		"index.html": "<h1>Home</h1>", "briefs/example/index.html": "<h1>Brief</h1>",
		"feed.json": `{"type":"bundle","objects":[]}`, "site.css": "body{color:red}",
		"search.wasm": "wasm fixture", "empty.html": "",
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "no-index"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "no-index/secret.txt"), []byte("not a listing"), 0644); err != nil {
		t.Fatal(err)
	}
	handler, err := newStaticHandler(root)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(func() { server.Close(); handler.Close() })
	return server, root
}

func request(t *testing.T, server *httptest.Server, method, path string, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, server.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	client := &http.Client{Transport: &http.Transport{DisableCompression: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(client.CloseIdleConnections)
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { response.Body.Close() })
	return response
}

func TestStaticContentMIMEHeadersAndHealth(t *testing.T) {
	server, _ := fixture(t)
	for path, kind := range map[string]string{"/": "text/html", "/feed.json": "application/json", "/site.css": "text/css", "/search.wasm": "application/wasm"} {
		response := request(t, server, "GET", path, nil)
		if response.StatusCode != 200 || !strings.HasPrefix(response.Header.Get("Content-Type"), kind) {
			t.Fatalf("%s: %d %v", path, response.StatusCode, response.Header)
		}
		if response.Header.Get("Cache-Control") != "public, max-age=300" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("missing security/cache headers: %v", response.Header)
		}
	}
	response := request(t, server, "GET", "/_health", nil)
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != 200 || string(body) != "ok\n" {
		t.Fatalf("health: %d %s", response.StatusCode, body)
	}
}

func TestDirectoryAndIndexRedirectsPreserveQuery(t *testing.T) {
	server, _ := fixture(t)
	for path, location := range map[string]string{"/briefs/example?x=1": "/briefs/example/?x=1", "/briefs/example/index.html?x=1": "/briefs/example/?x=1", "/index.html?x=1": "/?x=1"} {
		response := request(t, server, "GET", path, nil)
		if response.StatusCode != 301 || response.Header.Get("Location") != location {
			t.Fatalf("%s: %d %q", path, response.StatusCode, response.Header.Get("Location"))
		}
	}
	response := request(t, server, "GET", "/briefs/example/", nil)
	body, _ := io.ReadAll(response.Body)
	if string(body) != "<h1>Brief</h1>" {
		t.Fatalf("index: %s", body)
	}
}

func TestHEADAndRangeServeOriginalBytes(t *testing.T) {
	server, _ := fixture(t)
	response := request(t, server, "HEAD", "/feed.json", nil)
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != 200 || len(body) != 0 || response.ContentLength <= 0 {
		t.Fatalf("HEAD: %d %q %d", response.StatusCode, body, response.ContentLength)
	}
	response = request(t, server, "GET", "/feed.json", map[string]string{"Range": "bytes=0-6", "Accept-Encoding": "gzip"})
	body, _ = io.ReadAll(response.Body)
	if response.StatusCode != 206 || string(body) != `{"type"` || response.Header.Get("Content-Encoding") != "" {
		t.Fatalf("range: %d %q %v", response.StatusCode, body, response.Header)
	}
}

func TestGzipNegotiationStreamingAndEmptyFile(t *testing.T) {
	server, _ := fixture(t)
	response := request(t, server, "GET", "/feed.json", map[string]string{"Accept-Encoding": "br, gzip;q=0.8"})
	if response.Header.Get("Content-Encoding") != "gzip" || response.Header.Get("Vary") != "Accept-Encoding" {
		t.Fatalf("gzip headers: %v", response.Header)
	}
	reader, err := gzip.NewReader(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(reader)
	if err != nil || string(body) != `{"type":"bundle","objects":[]}` {
		t.Fatalf("gzip body: %q %v", body, err)
	}
	reader.Close()
	for _, path := range []string{"/feed.json", "/empty.html"} {
		response = request(t, server, "GET", path, map[string]string{"Accept-Encoding": "gzip;q=0, *;q=1"})
		if response.Header.Get("Content-Encoding") != "" {
			t.Fatal("ignored explicit gzip exclusion")
		}
	}
	response = request(t, server, "HEAD", "/feed.json", map[string]string{"Accept-Encoding": "gzip"})
	body, _ = io.ReadAll(response.Body)
	if len(body) != 0 || response.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("gzip HEAD: %q %v", body, response.Header)
	}
}

func TestTraversalListingsSymlinksAndMethodsAreRejected(t *testing.T) {
	server, root := fixture(t)
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("outside secret"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/no-index/", "/../outside.txt", "/%2e%2e/outside.txt", "/escape", "/missing", "/%5c..%5coutside.txt", "//example.test/index.html"} {
		response := request(t, server, "GET", path, nil)
		body, _ := io.ReadAll(response.Body)
		if response.StatusCode != 404 || strings.Contains(string(body), "outside secret") || strings.Contains(string(body), "secret.txt") {
			t.Fatalf("unsafe path %s: %d %s", path, response.StatusCode, body)
		}
	}
	response := request(t, server, "POST", "/", nil)
	if response.StatusCode != 405 || response.Header.Get("Allow") != "GET, HEAD" {
		t.Fatalf("method: %d %v", response.StatusCode, response.Header)
	}
}

func TestProcessHandlesSIGTERM(t *testing.T) {
	if os.Getenv("STATIC_SITE_TEST_PROCESS") == "1" {
		main()
		os.Exit(0)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strings.TrimPrefix(listener.Addr().String(), "127.0.0.1:")
	listener.Close()
	command := exec.Command(os.Args[0], "-test.run=^TestProcessHandlesSIGTERM$")
	command.Env = append(os.Environ(), "STATIC_SITE_TEST_PROCESS=1", "PORT="+port, "SITE_ROOT="+t.TempDir())
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer command.Process.Kill()
	client := &http.Client{Timeout: 100 * time.Millisecond}
	ready := false
	for attempt := 0; attempt < 100; attempt++ {
		response, err := client.Get("http://127.0.0.1:" + port + "/_health")
		if err == nil {
			response.Body.Close()
			ready = response.StatusCode == 200
			if ready {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		t.Fatal("child server did not start")
	}
	if err := command.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("SIGTERM did not exit gracefully: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SIGTERM shutdown exceeded bounded wait")
	}
}
