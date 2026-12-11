package main

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"log"
	"mime"
	"net/http"
	"os"
	"os/signal"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type staticHandler struct{ root *os.Root }

func newStaticHandler(directory string) (*staticHandler, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	return &staticHandler{root: root}, nil
}

func (handler *staticHandler) Close() error { return handler.root.Close() }

func redirect(writer http.ResponseWriter, request *http.Request, target string) {
	location := *request.URL
	location.Path, location.RawPath = target, ""
	http.Redirect(writer, request, location.RequestURI(), http.StatusMovedPermanently)
}

func (handler *staticHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	if request.Method != http.MethodGet && request.Method != http.MethodHead {
		writer.Header().Set("Allow", "GET, HEAD")
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if request.URL.Path == "/_health" {
		writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("Content-Length", "3")
		if request.Method == http.MethodGet {
			_, _ = writer.Write([]byte("ok\n"))
		}
		return
	}
	name := request.URL.Path
	if !strings.HasPrefix(name, "/") || strings.HasPrefix(name, "//") || strings.ContainsAny(name, "\\\x00") {
		http.NotFound(writer, request)
		return
	}
	for _, component := range strings.Split(name, "/") {
		if component == "." || component == ".." {
			http.NotFound(writer, request)
			return
		}
	}
	if strings.HasSuffix(name, "/index.html") {
		redirect(writer, request, strings.TrimSuffix(name, "index.html"))
		return
	}
	relative := strings.TrimPrefix(name, "/")
	if relative == "" {
		relative = "."
	}
	file, err := handler.root.Open(relative)
	if err != nil {
		http.NotFound(writer, request)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		http.NotFound(writer, request)
		return
	}
	if info.IsDir() {
		if !strings.HasSuffix(name, "/") {
			redirect(writer, request, name+"/")
			return
		}
		index, err := handler.root.Open(path.Join(relative, "index.html"))
		if err != nil {
			http.NotFound(writer, request)
			return
		}
		defer index.Close()
		file = index
		info, err = file.Stat()
		if err != nil {
			http.NotFound(writer, request)
			return
		}
		name = path.Join(name, "index.html")
	}
	if !info.Mode().IsRegular() {
		http.NotFound(writer, request)
		return
	}
	kind := contentType(name)
	if kind != "" {
		writer.Header().Set("Content-Type", kind)
	}
	writer.Header().Set("Cache-Control", "public, max-age=300")
	compressible := strings.HasPrefix(kind, "text/") || strings.Contains(kind, "json") || strings.Contains(kind, "xml") || kind == "application/wasm"
	if compressible {
		writer.Header().Set("Vary", "Accept-Encoding")
	}
	if compressible && info.Size() > 0 && request.Header.Get("Range") == "" && acceptsGzip(strings.Join(request.Header.Values("Accept-Encoding"), ",")) {
		writer.Header().Set("Content-Encoding", "gzip")
		compressed := &gzipResponseWriter{ResponseWriter: writer}
		defer compressed.Close()
		http.ServeContent(compressed, request, info.Name(), info.ModTime(), file)
		return
	}
	http.ServeContent(writer, request, info.Name(), info.ModTime(), file)
}

func contentType(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".json":
		return "application/json"
	case ".xml":
		return "application/xml; charset=utf-8"
	case ".wasm":
		return "application/wasm"
	case ".woff2":
		return "font/woff2"
	case ".pf_fragment", ".pf_index", ".pf_filter":
		return "application/octet-stream"
	default:
		return mime.TypeByExtension(path.Ext(name))
	}
}

func acceptsGzip(value string) bool {
	wildcard := false
	for _, entry := range strings.Split(value, ",") {
		parts := strings.Split(entry, ";")
		encoding, quality := strings.ToLower(strings.TrimSpace(parts[0])), 1.0
		for _, parameter := range parts[1:] {
			key, value, ok := strings.Cut(strings.TrimSpace(parameter), "=")
			if ok && strings.EqualFold(key, "q") {
				parsed, err := strconv.ParseFloat(value, 64)
				if err != nil || parsed < 0 || parsed > 1 {
					quality = 0
				} else {
					quality = parsed
				}
			}
		}
		if encoding == "gzip" {
			return quality > 0
		}
		if encoding == "*" {
			wildcard = quality > 0
		}
	}
	return wildcard
}

type gzipResponseWriter struct {
	http.ResponseWriter
	writer *gzip.Writer
	status int
}

func (writer *gzipResponseWriter) WriteHeader(status int) {
	if writer.status != 0 {
		return
	}
	writer.status = status
	if status == http.StatusOK {
		writer.Header().Del("Content-Length")
	} else {
		writer.Header().Del("Content-Encoding")
	}
	writer.ResponseWriter.WriteHeader(status)
}

func (writer *gzipResponseWriter) Write(data []byte) (int, error) {
	if writer.status == 0 {
		writer.WriteHeader(http.StatusOK)
	}
	if writer.status != http.StatusOK {
		return writer.ResponseWriter.Write(data)
	}
	if writer.writer == nil {
		writer.writer = gzip.NewWriter(writer.ResponseWriter)
	}
	return writer.writer.Write(data)
}

func (writer *gzipResponseWriter) Close() {
	if writer.writer != nil {
		_ = writer.writer.Close()
	}
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	value, err := strconv.Atoi(port)
	if err != nil || value < 1 || value > 65535 {
		log.Fatal("PORT must be a valid TCP port")
	}
	directory := os.Getenv("SITE_ROOT")
	if directory == "" {
		directory = "/site"
	}
	handler, err := newStaticHandler(directory)
	if err != nil {
		log.Fatal(err)
	}
	defer handler.Close()
	server := &http.Server{Addr: ":" + port, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 120 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	shutdownComplete := make(chan struct{})
	go func() {
		defer close(shutdownComplete)
		<-ctx.Done()
		shutdown, stop := context.WithTimeout(context.Background(), 8*time.Second)
		defer stop()
		if err := server.Shutdown(shutdown); err != nil {
			log.Printf("graceful shutdown: %v", err)
			_ = server.Close()
		}
	}()
	log.Print(fmt.Sprintf("serving static site on :%s", port))
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	// ListenAndServe returns when Shutdown closes the listener, before active
	// requests finish. Keep the process alive until that drain completes.
	cancel()
	<-shutdownComplete
}
