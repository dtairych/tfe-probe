// Package main implements the ephemeral probe agent binary.
//
// Supports two modes:
//
//   - pull (default, production): Probe registers with control plane, polls for
//     tasks, executes ICMP pings, pushes results back. Requires reachable
//     control plane URL.
//
//   - push (dev/test): Probe starts an HTTPS server on port 443. The control
//     plane pushes tasks to the probe's public IP. No outbound connectivity to
//     the control plane is required — only inbound HTTPS from the deployer.
//
// Lifecycle (pull mode):
//  1. Register with control plane (POST /api/v1/probes/register)
//  2. Pull measurement tasks (GET /api/v1/probes/:probe_id/tasks)
//  3. Execute ICMP ping for each task
//  4. Push results (POST /api/v1/probes/:probe_id/results)
//  5. Self-terminate after max-lifetime or when no tasks remain
//
// Lifecycle (push mode):
//  1. Generate self-signed TLS cert
//  2. Listen on :443 with Bearer token auth
//  3. Accept POST /api/v1/tasks — execute pings, return results inline
//  4. Respond to GET /api/v1/health
//  5. Self-terminate after max-lifetime
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	probeID := flag.String("probe-id", "", "Probe UUID assigned at creation")
	probeToken := flag.String("probe-token", "", "Probe authentication token")
	controlPlaneURL := flag.String("control-plane-url", "", "Control plane base URL (pull mode only)")
	maxLifetime := flag.Duration("max-lifetime", 2*time.Hour, "Maximum probe runtime before self-termination")
	pollInterval := flag.Duration("poll-interval", 30*time.Second, "Interval between task polls (pull mode only)")
	mode := flag.String("mode", "pull", "Operating mode: pull (default, production) or push (dev/test)")
	listenAddr := flag.String("listen-addr", ":443", "Listen address for push mode HTTPS server")
	flag.Parse()

	if *probeID == "" || *probeToken == "" {
		fmt.Fprintf(os.Stderr, "probe-agent: --probe-id and --probe-token are required\n")
		os.Exit(1)
	}

	if *mode == "pull" && *controlPlaneURL == "" {
		fmt.Fprintf(os.Stderr, "probe-agent: --control-plane-url is required in pull mode\n")
		os.Exit(1)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	logger.Info("probe-agent starting",
		"probe_id", *probeID,
		"mode", *mode,
		"max_lifetime", maxLifetime.String(),
	)

	// Context with max-lifetime deadline and signal handling.
	ctx, cancel := context.WithTimeout(context.Background(), *maxLifetime)
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		logger.Info("shutdown signal received", "signal", sig.String())
		cancel()
	}()

	switch *mode {
	case "push":
		runPushMode(ctx, *probeID, *probeToken, *listenAddr, logger)
	case "pull":
		runPullMode(ctx, *probeID, *probeToken, *controlPlaneURL, *pollInterval, logger)
	default:
		fmt.Fprintf(os.Stderr, "probe-agent: unknown mode %q (must be pull or push)\n", *mode)
		os.Exit(1)
	}
}

// --- Push mode: HTTPS server ---

func runPushMode(ctx context.Context, probeID, probeToken, listenAddr string, logger *slog.Logger) {
	tlsCert, err := generateSelfSignedCert()
	if err != nil {
		logger.Error("failed to generate TLS cert", "error", err)
		os.Exit(1)
	}

	mux := http.NewServeMux()

	// Health endpoint — no auth required.
	mux.HandleFunc("/api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"status":   "healthy",
			"probe_id": probeID,
			"mode":     "push",
		})
	})

	// Task execution endpoint — requires Bearer token.
	mux.HandleFunc("/api/v1/tasks", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		// Validate Bearer token.
		auth := r.Header.Get("Authorization")
		if auth == "" || !strings.HasPrefix(auth, "Bearer ") {
			http.Error(w, "missing or invalid Authorization header", http.StatusUnauthorized)
			return
		}
		if strings.TrimPrefix(auth, "Bearer ") != probeToken {
			http.Error(w, "invalid token", http.StatusForbidden)
			return
		}

		var req struct {
			Tasks []measurementTask `json:"tasks"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}

		logger.Info("push mode: received tasks", "count", len(req.Tasks))

		results := executeTasks(ctx, req.Tasks, logger)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"probe_id": probeID,
			"results":  results,
		})
	})

	srv := &http.Server{
		Addr:    listenAddr,
		Handler: mux,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			MinVersion:   tls.VersionTLS12,
		},
	}

	// Graceful shutdown on context cancel.
	go func() {
		<-ctx.Done()
		logger.Info("push mode: shutting down server")
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		srv.Shutdown(shutdownCtx)
	}()

	logger.Info("push mode: starting HTTPS server",
		"listen_addr", listenAddr,
		"probe_id", probeID,
	)

	if err := srv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
		logger.Error("push mode: server error", "error", err)
		os.Exit(1)
	}

	logger.Info("push mode: server stopped")
}

// generateSelfSignedCert creates an ephemeral self-signed TLS certificate.
// Valid for the probe's max lifetime. No CA needed — the control plane client
// skips verification for push-mode probes (dev/test only).
func generateSelfSignedCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generating key: %w", err)
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generating serial: %w", err)
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"FTE Probe Agent"},
			CommonName:   "probe-agent",
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		// Accept connections to any IP — the probe's public IP isn't known at cert gen time.
		IPAddresses: []net.IP{net.IPv4zero, net.IPv6zero},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("creating certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("marshaling key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return tls.X509KeyPair(certPEM, keyPEM)
}

// --- Pull mode: original behavior ---

func runPullMode(ctx context.Context, probeID, probeToken, controlPlaneURL string, pollInterval time.Duration, logger *slog.Logger) {
	client := &http.Client{Timeout: 30 * time.Second}
	baseURL := strings.TrimRight(controlPlaneURL, "/")

	logger.Info("pull mode: registering",
		"probe_id", probeID,
		"control_plane_url", controlPlaneURL,
	)

	// Step 1: Register with control plane.
	if err := register(ctx, client, baseURL, probeID, probeToken, logger); err != nil {
		logger.Error("registration failed", "error", err)
		os.Exit(1)
	}

	// Step 2-4: Poll for tasks, execute, push results.
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	consecutiveEmpty := 0
	for {
		tasks, err := pullTasks(ctx, client, baseURL, probeID, logger)
		if err != nil {
			logger.Warn("task pull failed", "error", err)
		}

		if len(tasks) > 0 {
			consecutiveEmpty = 0
			results := executeTasks(ctx, tasks, logger)
			if err := pushResults(ctx, client, baseURL, probeID, results, logger); err != nil {
				logger.Warn("result push failed", "error", err)
			}
		} else {
			consecutiveEmpty++
			if consecutiveEmpty >= 5 {
				logger.Info("no tasks after 5 polls — self-terminating")
				return
			}
		}

		select {
		case <-ctx.Done():
			logger.Info("probe-agent shutting down", "reason", ctx.Err().Error())
			return
		case <-ticker.C:
		}
	}
}

// --- Registration ---

type registerRequest struct {
	ProbeID string `json:"probe_id"`
	Token   string `json:"token"`
}

func register(ctx context.Context, client *http.Client, baseURL, probeID, token string, logger *slog.Logger) error {
	body, _ := json.Marshal(registerRequest{ProbeID: probeID, Token: token})

	url := baseURL + "/api/v1/probes/register"
	logger.Info("registering with control plane", "url", url)

	// Retry registration with backoff — control plane may not be ready immediately.
	var lastErr error
	for attempt := 1; attempt <= 10; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("creating request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			logger.Warn("registration attempt failed", "attempt", attempt, "error", err)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt*5) * time.Second):
			}
			continue
		}
		defer resp.Body.Close()

		if resp.StatusCode == http.StatusOK {
			logger.Info("registration successful", "probe_id", probeID)
			return nil
		}

		respBody, _ := io.ReadAll(resp.Body)
		lastErr = fmt.Errorf("status %d: %s", resp.StatusCode, string(respBody))
		resp.Body.Close()

		logger.Warn("registration attempt failed",
			"attempt", attempt,
			"status", resp.StatusCode,
			"body", string(respBody),
		)

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt*5) * time.Second):
		}
	}

	return fmt.Errorf("registration failed after 10 attempts: %w", lastErr)
}

// --- Task pulling ---

type taskResponse struct {
	ProbeID string            `json:"probe_id"`
	State   string            `json:"state"`
	Tasks   []measurementTask `json:"tasks"`
}

type measurementTask struct {
	TaskID      string `json:"task_id"`
	CycleID     string `json:"cycle_id"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	PathType    string `json:"path_type"`
	TargetIP    string `json:"target_ip"`
	PingCount   int    `json:"ping_count"`
	TimeoutSecs int    `json:"timeout_secs"`
}

func pullTasks(ctx context.Context, client *http.Client, baseURL, probeID string, logger *slog.Logger) ([]measurementTask, error) {
	url := fmt.Sprintf("%s/api/v1/probes/%s/tasks", baseURL, probeID)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("task pull request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("task pull status %d: %s", resp.StatusCode, string(body))
	}

	var taskResp taskResponse
	if err := json.NewDecoder(resp.Body).Decode(&taskResp); err != nil {
		return nil, fmt.Errorf("decoding task response: %w", err)
	}

	logger.Info("tasks pulled", "count", len(taskResp.Tasks), "state", taskResp.State)
	return taskResp.Tasks, nil
}

// --- Task execution ---

type measurementResult struct {
	TaskID      string   `json:"task_id"`
	CycleID     string   `json:"cycle_id"`
	Source      string   `json:"source"`
	Destination string   `json:"destination"`
	PathType    string   `json:"path_type"`
	TargetIP    string   `json:"target_ip"`
	RTTMS       *float64 `json:"rtt_ms"`
	PacketLoss  *float64 `json:"packet_loss"`
	JitterMS    *float64 `json:"jitter_ms"`
	ErrorMsg    string   `json:"error_msg,omitempty"`
	MeasuredAt  string   `json:"measured_at"`
}

func executeTasks(ctx context.Context, tasks []measurementTask, logger *slog.Logger) []measurementResult {
	results := make([]measurementResult, 0, len(tasks))

	for _, task := range tasks {
		if ctx.Err() != nil {
			break
		}

		result := executeOneTask(ctx, task, logger)
		results = append(results, result)
	}

	return results
}

func executeOneTask(ctx context.Context, task measurementTask, logger *slog.Logger) measurementResult {
	result := measurementResult{
		TaskID:      task.TaskID,
		CycleID:     task.CycleID,
		Source:      task.Source,
		Destination: task.Destination,
		PathType:    task.PathType,
		TargetIP:    task.TargetIP,
		MeasuredAt:  time.Now().UTC().Format(time.RFC3339),
	}

	if task.TargetIP == "" {
		result.ErrorMsg = "empty target IP"
		logger.Warn("skipping task — empty target IP", "task_id", task.TaskID)
		return result
	}

	pingCount := task.PingCount
	if pingCount <= 0 {
		pingCount = 4
	}
	timeoutSecs := task.TimeoutSecs
	if timeoutSecs <= 0 {
		timeoutSecs = 30
	}

	logger.Info("executing ping",
		"task_id", task.TaskID,
		"target_ip", task.TargetIP,
		"ping_count", pingCount,
	)

	rttMs, packetLoss, jitterMs, err := runPing(ctx, task.TargetIP, pingCount, timeoutSecs)
	if err != nil {
		result.ErrorMsg = err.Error()
		logger.Warn("ping failed", "task_id", task.TaskID, "error", err)
		return result
	}

	result.RTTMS = &rttMs
	result.PacketLoss = &packetLoss
	result.JitterMS = &jitterMs

	logger.Info("ping succeeded",
		"task_id", task.TaskID,
		"rtt_ms", rttMs,
		"packet_loss", packetLoss,
		"jitter_ms", jitterMs,
	)

	return result
}

// runPing executes an ICMP ping using the system ping command.
// Returns average RTT (ms), packet loss (%), and jitter (ms).
func runPing(ctx context.Context, targetIP string, count, timeoutSecs int) (rttMs, packetLoss, jitterMs float64, err error) {
	// Use system ping command — works on Alpine with iputils package.
	args := []string{
		"-c", strconv.Itoa(count),
		"-W", strconv.Itoa(timeoutSecs),
		"-q", // quiet — summary only
		targetIP,
	}

	cmd := exec.CommandContext(ctx, "ping", args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		// ping exits non-zero on packet loss; parse output anyway.
		if len(output) == 0 {
			return 0, 100, 0, fmt.Errorf("ping failed: %w", err)
		}
	}

	return parsePingOutput(string(output))
}

// parsePingOutput extracts RTT, packet loss, and jitter from ping -q output.
// Expected format (Linux/Alpine):
//
//	4 packets transmitted, 4 received, 0% packet loss, time 3003ms
//	rtt min/avg/max/mdev = 10.123/12.456/15.789/1.234 ms
func parsePingOutput(output string) (rttMs, packetLoss, jitterMs float64, err error) {
	lines := strings.Split(output, "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)

		// Parse packet loss line.
		if strings.Contains(line, "packet loss") {
			parts := strings.Fields(line)
			for i, p := range parts {
				if p == "packet" && i > 0 {
					lossStr := strings.TrimSuffix(parts[i-1], "%")
					lossStr = strings.TrimRight(lossStr, ",")
					if v, e := strconv.ParseFloat(lossStr, 64); e == nil {
						packetLoss = v
					}
				}
			}
		}

		// Parse RTT line: rtt min/avg/max/mdev = 10.123/12.456/15.789/1.234 ms
		if strings.HasPrefix(line, "rtt") || strings.HasPrefix(line, "round-trip") {
			eqIdx := strings.Index(line, "=")
			if eqIdx < 0 {
				continue
			}
			valPart := strings.TrimSpace(line[eqIdx+1:])
			valPart = strings.TrimSuffix(valPart, " ms")
			valPart = strings.TrimSpace(valPart)
			parts := strings.Split(valPart, "/")
			if len(parts) >= 4 {
				if v, e := strconv.ParseFloat(parts[1], 64); e == nil {
					rttMs = v // avg
				}
				if v, e := strconv.ParseFloat(parts[3], 64); e == nil {
					jitterMs = v // mdev
				}
			}
		}
	}

	if rttMs == 0 && packetLoss == 0 {
		return 0, 100, 0, fmt.Errorf("could not parse ping output: %s", output)
	}

	return rttMs, packetLoss, jitterMs, nil
}

// --- Result pushing ---

type resultsPayload struct {
	ProbeID string              `json:"probe_id"`
	Results []measurementResult `json:"results"`
}

func pushResults(ctx context.Context, client *http.Client, baseURL, probeID string, results []measurementResult, logger *slog.Logger) error {
	if len(results) == 0 {
		return nil
	}

	url := fmt.Sprintf("%s/api/v1/probes/%s/results", baseURL, probeID)
	payload := resultsPayload{ProbeID: probeID, Results: results}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshaling results: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("result push request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("result push status %d: %s", resp.StatusCode, string(respBody))
	}

	logger.Info("results pushed", "count", len(results))
	return nil
}
