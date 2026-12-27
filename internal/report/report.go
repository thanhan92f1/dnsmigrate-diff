// Package report renders a comparison report as text, JSON or Markdown.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/thanhan92f1/dnsmigrate-diff/internal/compare"
)

// Format names.
const (
	FormatText     = "text"
	FormatJSON     = "json"
	FormatMarkdown = "markdown"
)

// Write renders rep in the given format.
func Write(w io.Writer, rep *compare.Report, format string) error {
	switch format {
	case FormatText, "":
		return Text(w, rep)
	case FormatJSON:
		return JSON(w, rep)
	case FormatMarkdown, "md":
		return Markdown(w, rep)
	}
	return fmt.Errorf("unknown format %q (want text, json or markdown)", format)
}

// JSON writes the report as indented JSON.
func JSON(w io.Writer, rep *compare.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// diffLines merges baseline and values into diff lines: "-" only at baseline,
// "+" only in the compared group, " " in both.
func diffLines(baseline, values []string) []string {
	inB := map[string]bool{}
	inV := map[string]bool{}
	for _, v := range baseline {
		inB[v] = true
	}
	for _, v := range values {
		inV[v] = true
	}
	all := map[string]bool{}
	for v := range inB {
		all[v] = true
	}
	for v := range inV {
		all[v] = true
	}
	keys := make([]string, 0, len(all))
	for v := range all {
		keys = append(keys, v)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, v := range keys {
		switch {
		case inB[v] && inV[v]:
			out = append(out, "  "+v)
		case inB[v]:
			out = append(out, "- "+v)
		default:
			out = append(out, "+ "+v)
		}
	}
	return out
}

func subject(f compare.Finding) string {
	var parts []string
	if f.Name != "" {
		s := f.Name
		if f.Type != "" {
			s += " " + f.Type
		}
		parts = append(parts, s)
	}
	if f.Group != "" {
		parts = append(parts, "["+f.Group+"]")
	}
	if f.Server != "" {
		parts = append(parts, f.Server)
	}
	if len(parts) == 0 {
		return "(zone)"
	}
	return strings.Join(parts, " ")
}

func verdict(rep *compare.Report) string {
	s := rep.Summary
	if s.Equivalent {
		if s.Warning > 0 {
			return fmt.Sprintf("EQUIVALENT (with %d warning(s))", s.Warning)
		}
		return "EQUIVALENT"
	}
	return fmt.Sprintf("DIFFERENT: %d critical, %d difference(s), %d warning(s)", s.Critical, s.Difference, s.Warning)
}

// Text writes a human readable report.
func Text(w io.Writer, rep *compare.Report) error {
	b := &strings.Builder{}
	fmt.Fprintf(b, "Zone %s: %s\n", rep.Zone, verdict(rep))
	fmt.Fprintf(b, "Checked %d names with %d queries. Parent DS: %s\n\n", rep.NamesChecked, rep.Queries, rep.ParentDS)
	for i, g := range rep.Groups {
		role := ""
		if i == 0 {
			role = " (baseline)"
		}
		fmt.Fprintf(b, "Group %s%s: DNSSEC %s\n", g.Name, role, g.DNSSEC)
		if len(g.NS) > 0 {
			fmt.Fprintf(b, "  apex NS: %s\n", strings.Join(g.NS, " "))
		}
		for _, s := range g.Servers {
			state := fmt.Sprintf("serial %d", s.Serial)
			if s.Lame {
				state = "LAME: " + s.Error
			}
			label := s.Address
			if s.Host != "" && !strings.HasPrefix(s.Address, s.Host) {
				label = s.Host + " (" + s.Address + ")"
			}
			fmt.Fprintf(b, "  %s  %s\n", label, state)
		}
	}
	if len(rep.Findings) > 0 {
		b.WriteString("\nFindings:\n")
	}
	for _, f := range rep.Findings {
		fmt.Fprintf(b, "\n%-10s %-18s %s\n", strings.ToUpper(string(f.Severity)), f.Kind, subject(f))
		fmt.Fprintf(b, "           %s\n", f.Message)
		if len(f.Baseline) > 0 || len(f.Values) > 0 {
			for _, l := range diffLines(f.Baseline, f.Values) {
				fmt.Fprintf(b, "             %s\n", l)
			}
		}
		for _, d := range f.Details {
			fmt.Fprintf(b, "             %s\n", d)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func mdEscape(s string) string {
	r := strings.NewReplacer("|", `\|`, "\n", " ", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

// Markdown writes a report suitable for a pull request, ticket or change record.
func Markdown(w io.Writer, rep *compare.Report) error {
	b := &strings.Builder{}
	fmt.Fprintf(b, "# DNS migration diff: `%s`\n\n", rep.Zone)
	fmt.Fprintf(b, "**Result:** %s\n\n", verdict(rep))
	fmt.Fprintf(b, "Checked %d names with %d queries. Parent DS: %s.\n\n", rep.NamesChecked, rep.Queries, mdEscape(rep.ParentDS))
	b.WriteString("## Nameserver groups\n\n| Group | Server | SOA serial | Status |\n|---|---|---|---|\n")
	for i, g := range rep.Groups {
		name := g.Name
		if i == 0 {
			name += " (baseline)"
		}
		for _, s := range g.Servers {
			status := "ok"
			if s.Lame {
				status = "lame: " + s.Error
			}
			fmt.Fprintf(b, "| %s | %s %s | %d | %s |\n", mdEscape(name), mdEscape(s.Host), mdEscape(s.Address), s.Serial, mdEscape(status))
		}
	}
	b.WriteString("\n| Group | Apex NS | DNSSEC |\n|---|---|---|\n")
	for _, g := range rep.Groups {
		fmt.Fprintf(b, "| %s | %s | %s |\n", mdEscape(g.Name), mdEscape(strings.Join(g.NS, " ")), mdEscape(g.DNSSEC))
	}
	b.WriteString("\n## Findings\n\n")
	if len(rep.Findings) == 0 {
		b.WriteString("No differences found.\n")
	} else {
		b.WriteString("| Severity | Kind | Name | Type | Group | Detail |\n|---|---|---|---|---|---|\n")
		for _, f := range rep.Findings {
			detail := mdEscape(f.Message)
			if f.Server != "" {
				detail = mdEscape(f.Server) + ": " + detail
			}
			var extra []string
			if len(f.Baseline) > 0 || len(f.Values) > 0 {
				for _, l := range diffLines(f.Baseline, f.Values) {
					extra = append(extra, "`"+strings.ReplaceAll(mdEscape(l), "`", "'")+"`")
				}
			}
			for _, d := range f.Details {
				extra = append(extra, mdEscape(d))
			}
			if len(extra) > 0 {
				detail += "<br>" + strings.Join(extra, "<br>")
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s |\n", f.Severity, f.Kind, mdEscape(f.Name), f.Type, mdEscape(f.Group), detail)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
