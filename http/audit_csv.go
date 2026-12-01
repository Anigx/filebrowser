package fbhttp

import (
	"encoding/csv"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/filebrowser/filebrowser/v2/audit"
)

// csvFlushInterval bounds how much of an export is buffered before it is
// pushed to the client. A completed export is never assembled in memory.
const csvFlushInterval = 128

// auditCSVHeader describes the exported columns. The time column is always
// UTC ISO 8601 and is written in that order so spreadsheets sort naturally.
var auditCSVHeader = []string{
	"time",
	"action",
	"user",
	"user id",
	"path",
	"destination",
	"size",
	"ip",
	"user agent",
	"method",
	"request path",
	"success",
	"share id",
}

// auditExportHandler streams the entries matching the current filters as CSV.
// It accepts the same query parameters as the list endpoint but ignores paging,
// so the download always contains the whole filtered result (bounded by the
// store's entry cap).
var auditExportHandler = withAdmin(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	if d.store.Audit == nil {
		return http.StatusInternalServerError, nil
	}

	filter, ok := parseAuditFilter(r)
	if !ok {
		return http.StatusBadRequest, nil
	}

	filename := "audit-log-" + time.Now().UTC().Format("2006-01-02-1504") + ".csv"
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	// The UTF-8 BOM makes Excel detect the encoding instead of guessing the
	// platform code page.
	if _, err := w.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
		return 0, err
	}

	writer := csv.NewWriter(w)
	if err := writer.Write(auditCSVHeader); err != nil {
		return 0, err
	}

	rows := 0
	err := d.store.Audit.ForEach(filter, func(entry *audit.Entry) error {
		if err := writer.Write(auditCSVRow(entry)); err != nil {
			return err
		}
		rows++
		if rows%csvFlushInterval == 0 {
			writer.Flush()
			return writer.Error()
		}
		return nil
	})
	writer.Flush()
	if flushErr := writer.Error(); err == nil {
		err = flushErr
	}
	if err != nil {
		// Headers and part of the body are already on the wire, so the status
		// cannot change anymore. Log it for the operator and end the download.
		log.Printf("WARN: audit CSV export failed after %d rows: %v", rows, err)
	}
	return 0, nil
})

// auditCSVRow renders one entry. String fields pass through the CSV formula
// neutraliser and then the standard RFC 4180 quoting done by encoding/csv.
func auditCSVRow(entry *audit.Entry) []string {
	size := ""
	if entry.Size != nil {
		size = strconv.FormatInt(*entry.Size, 10)
	}

	return []string{
		entry.Time.UTC().Format(time.RFC3339),
		neutralizeCSVFormula(entry.Action),
		neutralizeCSVFormula(entry.Username),
		strconv.FormatUint(uint64(entry.UserID), 10),
		neutralizeCSVFormula(entry.Path),
		neutralizeCSVFormula(entry.Destination),
		size,
		neutralizeCSVFormula(entry.IP),
		neutralizeCSVFormula(entry.UserAgent),
		neutralizeCSVFormula(entry.Method),
		neutralizeCSVFormula(entry.RequestPath),
		strconv.FormatBool(entry.Success),
		neutralizeCSVFormula(entry.ShareID),
	}
}

// neutralizeCSVFormula prefixes fields that a spreadsheet would interpret as a
// formula. The check happens before quoting, so a crafted file name, path,
// User-Agent or share id cannot execute when the export is opened.
func neutralizeCSVFormula(value string) string {
	if value == "" {
		return value
	}

	switch value[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + value
	default:
		return value
	}
}
