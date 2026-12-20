package source

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"netmind/internal/store"
)

const (
	KindV2Cumulative = "v2_cumulative"
	KindV1Rate       = "v1_rate"
)

// ParseV2InterfacesCSV parses NetMind-interfaces-v2.csv:
// unix_s,uptime_s,boot_id,ifname,rx_bytes,tx_bytes
func ParseV2InterfacesCSV(r io.Reader, sourceName string, isSynthetic bool) ([]store.SampleRow, error) {
	recs, err := readCSVRecords(r)
	if err != nil {
		return nil, err
	}
	if len(recs) < 1 {
		return nil, errors.New("empty v2 interfaces CSV")
	}
	idx, err := mapHeader(recs[0], []string{"unix_s", "uptime_s", "boot_id", "ifname", "rx_bytes", "tx_bytes"})
	if err != nil {
		return nil, fmt.Errorf("v2 CSV header: %w", err)
	}
	out := make([]store.SampleRow, 0, len(recs)-1)
	for lineNo, rec := range recs[1:] {
		unixS, err := strconv.ParseInt(strings.TrimSpace(rec[idx["unix_s"]]), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("v2 CSV line %d unix_s: %w", lineNo+2, err)
		}
		uptimeS, err := strconv.ParseFloat(strings.TrimSpace(rec[idx["uptime_s"]]), 64)
		if err != nil {
			return nil, fmt.Errorf("v2 CSV line %d uptime_s: %w", lineNo+2, err)
		}
		bootID := strings.TrimSpace(rec[idx["boot_id"]])
		ifname := strings.TrimSpace(rec[idx["ifname"]])
		if bootID == "" || ifname == "" {
			return nil, fmt.Errorf("v2 CSV line %d missing boot_id or ifname", lineNo+2)
		}
		rx, err := strconv.ParseInt(strings.TrimSpace(rec[idx["rx_bytes"]]), 10, 64)
		if err != nil || rx < 0 {
			return nil, fmt.Errorf("v2 CSV line %d invalid rx_bytes: %q", lineNo+2, rec[idx["rx_bytes"]])
		}
		tx, err := strconv.ParseInt(strings.TrimSpace(rec[idx["tx_bytes"]]), 10, 64)
		if err != nil || tx < 0 {
			return nil, fmt.Errorf("v2 CSV line %d invalid tx_bytes: %q", lineNo+2, rec[idx["tx_bytes"]])
		}
		rxCopy, txCopy := rx, tx
		out = append(out, store.SampleRow{
			SourceName:  sourceName,
			SourceKind:  KindV2Cumulative,
			BootID:      bootID,
			Ifname:      ifname,
			UnixS:       unixS,
			UptimeS:     uptimeS,
			RxBytes:     &rxCopy,
			TxBytes:     &txCopy,
			IsSynthetic: isSynthetic,
		})
	}
	return out, nil
}

// ParseV1WANCSV parses NetMind-WAN-v1.csv (Section 4.1 legacy format):
// unix_s,down_mbps,up_mbps
// Stored strictly under source_kind='v1_rate' so it is never summed with v2 cumulative data.
func ParseV1WANCSV(r io.Reader, sourceName string, isSynthetic bool) ([]store.SampleRow, error) {
	recs, err := readCSVRecords(r)
	if err != nil {
		return nil, err
	}
	if len(recs) < 1 {
		return nil, errors.New("empty v1 WAN CSV")
	}
	idx, err := mapHeader(recs[0], []string{"unix_s", "down_mbps", "up_mbps"})
	if err != nil {
		return nil, fmt.Errorf("v1 CSV header: %w", err)
	}
	out := make([]store.SampleRow, 0, len(recs)-1)
	var prevUnix int64
	for lineNo, rec := range recs[1:] {
		unixS, err := strconv.ParseInt(strings.TrimSpace(rec[idx["unix_s"]]), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("v1 CSV line %d unix_s: %w", lineNo+2, err)
		}
		downRaw := strings.TrimSpace(rec[idx["down_mbps"]])
		upRaw := strings.TrimSpace(rec[idx["up_mbps"]])

		dt := 10.0
		if prevUnix > 0 {
			diff := float64(unixS - prevUnix)
			if diff > 0 && diff <= 30 {
				dt = diff
			}
		}

		row := store.SampleRow{
			SourceName:  sourceName,
			SourceKind:  KindV1Rate,
			BootID:      "v1-rate-only",
			Ifname:      "eth0",
			UnixS:       unixS,
			UptimeS:     float64(unixS),
			IsSynthetic: isSynthetic,
		}
		if prevUnix > 0 && unixS-prevUnix > 30 {
			row.Valid = false
			row.InvalidReason = "gap_gt_3_periods"
		} else if strings.EqualFold(downRaw, "NA") || strings.EqualFold(upRaw, "NA") || downRaw == "" || upRaw == "" {
			row.Valid = false
			row.InvalidReason = "v1_na"
		} else {
			downMbps, err1 := strconv.ParseFloat(downRaw, 64)
			upMbps, err2 := strconv.ParseFloat(upRaw, 64)
			if err1 != nil || err2 != nil || downMbps < 0 || upMbps < 0 {
				row.Valid = false
				row.InvalidReason = "v1_invalid_number"
			} else {
				dk := downMbps * 1000.0
				uk := upMbps * 1000.0
				dtCopy := dt
				dnBytes := int64(downMbps * 1_000_000.0 * dt / 8.0)
				upBytes := int64(upMbps * 1_000_000.0 * dt / 8.0)
				row.DownKbps = &dk
				row.UpKbps = &uk
				row.DeltaUptimeS = &dtCopy
				row.DownBytesDelta = &dnBytes
				row.UpBytesDelta = &upBytes
				row.Valid = true
			}
		}
		prevUnix = unixS
		out = append(out, row)
	}
	return out, nil
}

// ParseHealthCSV parses NetMind-health.csv:
// unix_s,uptime_s,cpu_busy_pct,mem_available_kib,cpu_millic
func ParseHealthCSV(r io.Reader, sourceName, bootID string, isSynthetic bool) ([]store.HealthRow, error) {
	if bootID == "" {
		bootID = "session-01"
	}
	recs, err := readCSVRecords(r)
	if err != nil {
		return nil, err
	}
	if len(recs) < 1 {
		return nil, errors.New("empty health CSV")
	}
	idx, err := mapHeader(recs[0], []string{"unix_s", "uptime_s", "cpu_busy_pct", "mem_available_kib", "cpu_millic"})
	if err != nil {
		return nil, fmt.Errorf("health CSV header: %w", err)
	}
	out := make([]store.HealthRow, 0, len(recs)-1)
	for lineNo, rec := range recs[1:] {
		unixS, err := strconv.ParseInt(strings.TrimSpace(rec[idx["unix_s"]]), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("health CSV line %d unix_s: %w", lineNo+2, err)
		}
		uptimeS, err := strconv.ParseFloat(strings.TrimSpace(rec[idx["uptime_s"]]), 64)
		if err != nil {
			return nil, fmt.Errorf("health CSV line %d uptime_s: %w", lineNo+2, err)
		}
		row := store.HealthRow{
			SourceName:  sourceName,
			BootID:      bootID,
			UnixS:       unixS,
			UptimeS:     uptimeS,
			IsSynthetic: isSynthetic,
		}
		if s := strings.TrimSpace(rec[idx["cpu_busy_pct"]]); s != "" && !strings.EqualFold(s, "NA") {
			v, err := strconv.ParseFloat(s, 64)
			if err != nil {
				return nil, fmt.Errorf("health CSV line %d cpu_busy_pct: %w", lineNo+2, err)
			}
			row.CPUBusyPct = &v
		}
		if s := strings.TrimSpace(rec[idx["mem_available_kib"]]); s != "" && !strings.EqualFold(s, "NA") {
			v, err := strconv.ParseInt(s, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("health CSV line %d mem_available_kib: %w", lineNo+2, err)
			}
			row.MemAvailableKiB = &v
		}
		if s := strings.TrimSpace(rec[idx["cpu_millic"]]); s != "" && !strings.EqualFold(s, "NA") {
			v, err := strconv.ParseInt(s, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("health CSV line %d cpu_millic: %w", lineNo+2, err)
			}
			row.CPUMilliC = &v
		}
		out = append(out, row)
	}
	return out, nil
}

// ParseQueuesCSV parses NetMind-queues.csv:
// unix_s,uptime_s,ct,ifname,handle,sent_bytes,dropped,overlimits,backlog_pkts
func ParseQueuesCSV(r io.Reader, sourceName, bootID string, isSynthetic bool) ([]store.QueueRow, error) {
	if bootID == "" {
		bootID = "session-01"
	}
	recs, err := readCSVRecords(r)
	if err != nil {
		return nil, err
	}
	if len(recs) < 1 {
		return nil, errors.New("empty queues CSV")
	}
	idx, err := mapHeader(recs[0], []string{"unix_s", "uptime_s", "ct", "ifname", "handle", "sent_bytes", "dropped", "overlimits", "backlog_pkts"})
	if err != nil {
		return nil, fmt.Errorf("queues CSV header: %w", err)
	}
	out := make([]store.QueueRow, 0, len(recs)-1)
	for lineNo, rec := range recs[1:] {
		unixS, err := strconv.ParseInt(strings.TrimSpace(rec[idx["unix_s"]]), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("queues CSV line %d unix_s: %w", lineNo+2, err)
		}
		uptimeS, err := strconv.ParseFloat(strings.TrimSpace(rec[idx["uptime_s"]]), 64)
		if err != nil {
			return nil, fmt.Errorf("queues CSV line %d uptime_s: %w", lineNo+2, err)
		}
		var ctPtr *int64
		if s := strings.TrimSpace(rec[idx["ct"]]); s != "" && !strings.EqualFold(s, "NA") {
			v, err := strconv.ParseInt(s, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("queues CSV line %d ct: %w", lineNo+2, err)
			}
			ctPtr = &v
		}
		ifname := strings.TrimSpace(rec[idx["ifname"]])
		handle := strings.TrimSpace(rec[idx["handle"]])
		sent, err := strconv.ParseInt(strings.TrimSpace(rec[idx["sent_bytes"]]), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("queues CSV line %d sent_bytes: %w", lineNo+2, err)
		}
		dropped, err := strconv.ParseInt(strings.TrimSpace(rec[idx["dropped"]]), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("queues CSV line %d dropped: %w", lineNo+2, err)
		}
		over, err := strconv.ParseInt(strings.TrimSpace(rec[idx["overlimits"]]), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("queues CSV line %d overlimits: %w", lineNo+2, err)
		}
		backlog, err := strconv.ParseInt(strings.TrimSpace(rec[idx["backlog_pkts"]]), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("queues CSV line %d backlog_pkts: %w", lineNo+2, err)
		}
		out = append(out, store.QueueRow{
			SourceName:  sourceName,
			BootID:      bootID,
			UnixS:       unixS,
			UptimeS:     uptimeS,
			CTCount:     ctPtr,
			Ifname:      ifname,
			Handle:      handle,
			SentBytes:   sent,
			Dropped:     dropped,
			Overlimits:  over,
			BacklogPkts: backlog,
			IsSynthetic: isSynthetic,
		})
	}
	return out, nil
}

type ZipBundle struct {
	V2Samples []store.SampleRow
	V1Samples []store.SampleRow
	Health    []store.HealthRow
	Queues    []store.QueueRow
	FilesRead []string
}

// ParseSamplesZip reads NetMind-samples.zip and extracts v2, v1, health, and queues CSVs cleanly.
func ParseSamplesZip(zipPath, sourceName string, isSynthetic bool) (*ZipBundle, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("open zip %s: %w", zipPath, err)
	}
	defer zr.Close()

	bundle := &ZipBundle{}
	detectedBootID := "session-01"

	// First pass: parse v2 to detect boot_id if available.
	for _, f := range zr.File {
		base := strings.ToLower(filepath.Base(f.Name))
		if strings.Contains(base, "interfaces-v2") && strings.HasSuffix(base, ".csv") {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			rows, err := ParseV2InterfacesCSV(rc, sourceName, isSynthetic)
			_ = rc.Close()
			if err != nil {
				return nil, fmt.Errorf("zip entry %s: %w", f.Name, err)
			}
			bundle.V2Samples = rows
			bundle.FilesRead = append(bundle.FilesRead, f.Name)
			if len(rows) > 0 {
				detectedBootID = rows[0].BootID
			}
		}
	}

	// Second pass: v1, health, queues.
	for _, f := range zr.File {
		base := strings.ToLower(filepath.Base(f.Name))
		if !strings.HasSuffix(base, ".csv") {
			continue
		}
		switch {
		case strings.Contains(base, "wan-v1"):
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			rows, err := ParseV1WANCSV(rc, sourceName, isSynthetic)
			_ = rc.Close()
			if err != nil {
				return nil, fmt.Errorf("zip entry %s: %w", f.Name, err)
			}
			bundle.V1Samples = rows
			bundle.FilesRead = append(bundle.FilesRead, f.Name)
		case strings.Contains(base, "health"):
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			rows, err := ParseHealthCSV(rc, sourceName, detectedBootID, isSynthetic)
			_ = rc.Close()
			if err != nil {
				return nil, fmt.Errorf("zip entry %s: %w", f.Name, err)
			}
			bundle.Health = rows
			bundle.FilesRead = append(bundle.FilesRead, f.Name)
		case strings.Contains(base, "queues"):
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			rows, err := ParseQueuesCSV(rc, sourceName, detectedBootID, isSynthetic)
			_ = rc.Close()
			if err != nil {
				return nil, fmt.Errorf("zip entry %s: %w", f.Name, err)
			}
			bundle.Queues = rows
			bundle.FilesRead = append(bundle.FilesRead, f.Name)
		}
	}

	if len(bundle.FilesRead) == 0 {
		return nil, fmt.Errorf("no recognized NetMind CSV files in %s", zipPath)
	}
	return bundle, nil
}

// T06FixtureRaw matches testdata/upload.json including test assertion fields.
type T06FixtureRaw struct {
	Device                  string   `json:"device"`
	WindowMin               int      `json:"window_min"`
	UploadMiB               float64  `json:"upload_mib"`
	BaselineMedianMiB       float64  `json:"baseline_median_mib"`
	ValidHistoryWindows     int      `json:"valid_history_windows"`
	Coverage                float64  `json:"coverage"`
	KnownBackup             bool     `json:"known_backup"`
	ConfirmedNewDestination bool     `json:"confirmed_new_destination"`
	DestinationBytesKnown   bool     `json:"destination_bytes_known"`
	ExpectedRules           []string `json:"expected_rules"`
	ExpectedNotifications   int      `json:"expected_notifications"`
	MalwareConfirmed        bool     `json:"malware_confirmed"`
}

// UploadObservation strips expected test outputs before entering the real rule evaluator
// (Plan Section 3.3: "后期规则测试去掉夹具中的预期输出再真实计算").
type UploadObservation struct {
	DeviceAlias             string  `json:"device_alias"`
	WindowMin               int     `json:"window_min"`
	UploadMiB               float64 `json:"upload_mib"`
	BaselineMedianMiB       float64 `json:"baseline_median_mib"`
	ValidHistoryWindows     int     `json:"valid_history_windows"`
	Coverage                float64 `json:"coverage"`
	KnownBackup             bool    `json:"known_backup"`
	ConfirmedNewDestination bool    `json:"confirmed_new_destination"`
	DestinationBytesKnown   bool    `json:"destination_bytes_known"`
}

func (f T06FixtureRaw) StripExpected() UploadObservation {
	return UploadObservation{
		DeviceAlias:             f.Device,
		WindowMin:               f.WindowMin,
		UploadMiB:               f.UploadMiB,
		BaselineMedianMiB:       f.BaselineMedianMiB,
		ValidHistoryWindows:     f.ValidHistoryWindows,
		Coverage:                f.Coverage,
		KnownBackup:             f.KnownBackup,
		ConfirmedNewDestination: f.ConfirmedNewDestination,
		DestinationBytesKnown:   f.DestinationBytesKnown,
	}
}

func ParseT06FixtureFile(path string) (T06FixtureRaw, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return T06FixtureRaw{}, err
	}
	var f T06FixtureRaw
	if err := json.Unmarshal(raw, &f); err != nil {
		return T06FixtureRaw{}, fmt.Errorf("parse T06 fixture %s: %w", path, err)
	}
	if f.WindowMin <= 0 || f.UploadMiB < 0 {
		return T06FixtureRaw{}, errors.New("invalid T06 fixture values")
	}
	return f, nil
}

func readCSVRecords(r io.Reader) ([][]string, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	// Strip UTF-8 BOM if present.
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	cr := csv.NewReader(bytes.NewReader(data))
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true
	raw, err := cr.ReadAll()
	if err != nil {
		return nil, err
	}
	out := make([][]string, 0, len(raw))
	for _, row := range raw {
		if len(row) == 0 || (len(row) == 1 && strings.TrimSpace(row[0]) == "") {
			continue
		}
		out = append(out, row)
	}
	return out, nil
}

func mapHeader(header []string, required []string) (map[string]int, error) {
	m := make(map[string]int, len(header))
	for i, col := range header {
		m[strings.ToLower(strings.TrimSpace(col))] = i
	}
	for _, req := range required {
		if _, ok := m[req]; !ok {
			return nil, fmt.Errorf("missing required column %q", req)
		}
	}
	return m, nil
}
