// Package main implements the ephemeral probe agent binary.
//
// This binary is downloaded by cloud VMs at boot via bootstrap user-data scripts.
// It registers with the control plane, pulls measurement tasks, executes ICMP
// pings, pushes results back, and self-terminates after --max-lifetime.
//
// Lifecycle:
//  1. Register with control plane (POST /api/v1/probes/register)
//  2. Pull measurement tasks (GET /api/v1/probes/:probe_id/tasks)
//  3. Execute ICMP ping for each task
//  4. Push results (POST /api/v1/probes/:probe_id/results)
//  5. Self-terminate after max-lifetime or when no tasks remain
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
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
	controlPlaneURL := flag.String("control-plane-url", "", "Control plane base URL")
	maxLifetime := flag.Duration("max-lifetime", 2*time.Hour, "Maximum probe runtime before self-termination")
	pollInterval := flag.Duration("poll-interval", 30*time.Second, "Interval between task polls")
	flag.Parse()

	if *probeID == "" || *probeToken == "" || *controlPlaneURL == "" {
		fmt.Fprintf(os.Stderr, "probe-agent: --probe-id, --probe-token, and --control-plane-url are required\n")
		os.Exit(1)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	logger.Info("probe-agent starting",
		"probe_id", *probeID,
		"control_plane_url", *controlPlaneURL,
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

	client := &http.Client{Timeout: 30 * time.Second}
	baseURL := strings.TrimRight(*controlPlaneURL, "/")

	// Step 1: Register with control plane.
	if err := register(ctx, client, baseURL, *probeID, *probeToken, logger); err != nil {
		logger.Error("registration failed", "error", err)
		os.Exit(1)
	}

	// Step 2-4: Poll for tasks, execute, push results.
	ticker := time.NewTicker(*pollInterval)
	defer ticker.Stop()

	// Run immediately, then on ticker.
	consecutiveEmpty := 0
	for {
		tasks, err := pullTasks(ctx, client, baseURL, *probeID, logger)
		if err != nil {
			logger.Warn("task pull failed", "error", err)
		}

		if len(tasks) > 0 {
			consecutiveEmpty = 0
			results := executeTasks(ctx, tasks, logger)
			if err := pushResults(ctx, client, baseURL, *probeID, results, logger); err != nil {
				logger.Warn("result push failed", "error", err)
			}
		} else {
			consecutiveEmpty++
			// After 5 consecutive empty polls, terminate — no more work.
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
