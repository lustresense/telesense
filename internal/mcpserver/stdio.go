package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/lustresense/telesense/internal/hub"
)

// RuntimeInfo is the minimal runtime.json shape used by RunStdioProxy.
type RuntimeInfo struct {
	MCPAddr string `json:"mcp_addr"`
}

// RunStdioProxy reads line-delimited JSON-RPC 2.0 requests from stdin, forwards them
// to the local HTTP MCP server (/mcp or /mcp-ro), and writes JSON-RPC responses strictly
// to stdout (zero logs written to stdout).
func RunStdioProxy(ctx context.Context, runtimeJSONPath, token string, stdin io.Reader, stdout io.Writer) error {
	raw, err := os.ReadFile(runtimeJSONPath)
	if err != nil {
		return fmt.Errorf("read runtime json: %w", err)
	}
	var rt RuntimeInfo
	if err := json.Unmarshal(raw, &rt); err != nil {
		return fmt.Errorf("parse runtime json: %w", err)
	}
	mcpAddr := strings.TrimSpace(rt.MCPAddr)
	if mcpAddr == "" {
		return fmt.Errorf("runtime json missing mcp_addr")
	}
	host, _, err := net.SplitHostPort(mcpAddr)
	if err != nil {
		return fmt.Errorf("invalid mcp_addr %q: %w", mcpAddr, err)
	}
	if !isLoopbackHostName(host) {
		return fmt.Errorf("mcp_addr must be loopback, got %q", host)
	}

	workerTok := strings.TrimSpace(os.Getenv(hub.EnvWorkerToken))
	workerDepthStr := strings.TrimSpace(os.Getenv(hub.EnvWorkerDepth))
	workerDepth := 0
	invalidDepth := false
	if workerDepthStr != "" {
		n, err := strconv.Atoi(workerDepthStr)
		if err != nil || n < 0 {
			workerDepth = 1
			invalidDepth = true
		} else {
			workerDepth = n
		}
	}

	forceRO := workerTok != "" || invalidDepth || workerDepth >= 1
	effectiveToken := token
	if workerTok != "" {
		effectiveToken = workerTok
	}

	endpoint := "http://" + mcpAddr + "/mcp"
	if forceRO {
		endpoint = "http://" + mcpAddr + "/mcp-ro"
	}

	client := &http.Client{Timeout: 60 * time.Second}
	scanner := bufio.NewScanner(stdin)
	scanner.Buffer(make([]byte, 64*1024), 4<<20)

	for scanner.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(line))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+effectiveToken)
		if invalidDepth || workerDepth >= 1 {
			req.Header.Set(HeaderWorkerDepth, strconv.Itoa(workerDepth))
		}

		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			return readErr
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("mcp proxy http %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}

		outLine := bytes.TrimSpace(body)
		if _, err := stdout.Write(append(outLine, '\n')); err != nil {
			return err
		}
	}
	return scanner.Err()
}
