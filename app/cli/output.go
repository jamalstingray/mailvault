package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
	"unicode/utf8"
)

// printer renders command results.
//
// Everything a machine consumes goes to out; every note, prompt, warning and
// error goes to err. That split is what makes --output json safe to pipe:
// stdout carries exactly one JSON value and nothing else.
type printer struct {
	out  io.Writer
	err  io.Writer
	json bool
}

// JSON writes v as the command's single stdout value.
func (p *printer) JSON(v any) error {
	enc := json.NewEncoder(p.out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// OK writes the payload for a command that succeeded but has nothing to
// return, so a JSON consumer still gets a value to parse.
func (p *printer) OK() error {
	return p.JSON(map[string]string{"status": "ok"})
}

// safeText makes s safe to write to a terminal: every rune that is not
// printable, and every byte that is not UTF-8, is replaced by its Go escape
// (\x1b, \n, \u202e). Some of what is printed is chosen by strangers - a
// catch-all's local part, a message's headers - and must not be able to move
// the cursor, forge a line or reorder the text around it.
func safeText(s string) string {
	var b strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		switch {
		case r == utf8.RuneError && size == 1:
			_, _ = fmt.Fprintf(&b, `\x%02x`, s[0])
		case unicode.IsPrint(r):
			b.WriteRune(r)
		default:
			quoted := strconv.QuoteRune(r)
			b.WriteString(quoted[1 : len(quoted)-1])
		}
		s = s[size:]
	}
	return b.String()
}

// safeLine joins cells into one tab-separated row, each made safe first, so
// that a cell cannot add a column or a row of its own.
func safeLine(cells []string) string {
	safe := make([]string, len(cells))
	for i, c := range cells {
		safe[i] = safeText(c)
	}
	return strings.Join(safe, "\t")
}

// Table writes an aligned table. Callers pass only text-mode data: in JSON
// mode a command encodes its typed value instead.
func (p *printer) Table(headers []string, rows [][]string) {
	tw := tabwriter.NewWriter(p.out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, safeLine(headers))
	for _, r := range rows {
		_, _ = fmt.Fprintln(tw, safeLine(r))
	}
	_ = tw.Flush()
}

// Fields writes label/value pairs, one per line, aligned. pairs must have an
// even length: label, value, label, value.
func (p *printer) Fields(pairs ...string) {
	tw := tabwriter.NewWriter(p.out, 0, 0, 2, ' ', 0)
	for i := 0; i+1 < len(pairs); i += 2 {
		_, _ = fmt.Fprintf(tw, "%s\t%s\n", pairs[i], safeText(pairs[i+1]))
	}
	_ = tw.Flush()
}

// Notef writes a human-facing line to stderr. The whole formatted message is
// made safe, so one call is one line.
func (p *printer) Notef(format string, a ...any) {
	_, _ = fmt.Fprintln(p.err, safeText(fmt.Sprintf(format, a...)))
}

// formatTime renders a timestamp for text output. RFC3339 is unambiguous
// about the zone, which a table of mail configuration should be.
func formatTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

// formatTimePtr renders an optional timestamp; nil means "never".
func formatTimePtr(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return formatTime(*t)
}
