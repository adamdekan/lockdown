package gateway

import (
	"slices"
	"strings"
)

// Databases tell how much a statement changed, and a task's limit counts that.
// Some statements change something and don't say so. The words of a statement
// are enough to notice these. What functions and triggers do inside the
// database isn't seen here.

// sqlWords splits a text into statements and these into words in lower case
// and single other characters. Text begins with ' and a quoted name with ".
// Comments are left out.
func sqlWords(q string, mysql bool) [][]string {
	all, _ := sqlRead(q, mysql)
	return all
}

// sqlRead also tells whether there is a comment that MySQL or MariaDB may run,
// depending on their version.
func sqlRead(q string, mysql bool) (all [][]string, maybe bool) {
	var cur []string
	end := func() {
		if len(cur) > 0 {
			all = append(all, cur)
			cur = nil
		}
	}
	word := func(c byte) bool {
		return c == '_' || c == '$' || c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'z' || c >= 0x80
	}
	for i := 0; i < len(q); {
		c, rest := q[i], q[i:]
		until := func(s string, from int) {
			if n := strings.Index(rest[from:], s); n < 0 {
				i = len(q)
			} else {
				i += from + n + len(s)
			}
		}
		switch {
		case strings.HasPrefix(rest, "--") && (!mysql || len(rest) == 2 || rest[2] <= ' ' || rest[2] == 0x7f), mysql && c == '#':
			until("\n", 1)
		case mysql && (strings.HasPrefix(rest, "/*!") || strings.HasPrefix(rest, "/*M!")):
			// This one runs. A version number may follow.
			maybe = true
			for i += strings.IndexByte(rest, '!') + 1; i < len(q) && q[i] >= '0' && q[i] <= '9'; i++ {
			}
		case strings.HasPrefix(rest, "/*") && mysql:
			until("*/", 2)
		case strings.HasPrefix(rest, "/*"): // PostgreSQL nests them
			depth := 0
			for ; i < len(q); i++ {
				if strings.HasPrefix(q[i:], "/*") {
					depth++
					i++
				} else if strings.HasPrefix(q[i:], "*/") {
					i++
					if depth--; depth == 0 {
						i++
						break
					}
				}
			}
		case c == '\'' || c == '"' || c == '`':
			escapes := mysql && c != '`'
			if !mysql && c == '\'' && len(cur) > 0 && i > 0 && q[i-1]|0x20 == 'e' {
				x := cur[len(cur)-1] // 1E'' is a number and a text for older versions
				escapes = x == "e" || x[0] >= '0' && x[0] <= '9'
			}
			from := i + 1
			for {
				for i++; i < len(q) && q[i] != c; i++ {
					if escapes && q[i] == '\\' {
						i++
					}
				}
				i++
				next := 0
				if !mysql && c == '\'' && i < len(q) {
					next = continued(q[i:])
				}
				if next == 0 {
					break
				}
				i += next
			}
			text := q[min(from, len(q)):max(min(i-1, len(q)), min(from, len(q)))]
			if c == '\'' || mysql && c == '"' {
				cur = append(cur, "'"+text)
			} else {
				cur = append(cur, `"`+strings.ToLower(text))
			}
		case c == '$' && !mysql:
			n := strings.IndexByte(rest[1:], '$')
			if n < 0 || strings.IndexFunc(rest[1:1+n], func(r rune) bool { return r < 0x80 && !word(byte(r)) }) >= 0 || n > 0 && rest[1] >= '0' && rest[1] <= '9' {
				i++ // a parameter
				continue
			}
			until(rest[:n+2], n+2)
			cur = append(cur, "'")
		case c == ';':
			end()
			i++
		case word(c):
			n := 1
			for n < len(rest) && word(rest[n]) {
				n++
			}
			cur = append(cur, strings.ToLower(rest[:n]))
			i += n
		case c <= ' ':
			i++
		default:
			cur = append(cur, rest[:1])
			i++
		}
	}
	end()
	return all, maybe
}

// continued tells how far away the next part of a text is. In PostgreSQL a text
// goes on after a line break.
func continued(q string) int {
	line := false
	for i := 0; i < len(q); i++ {
		switch c := q[i]; {
		case c == '\n' || c == '\r':
			line = true
		case c == ' ' || c == '\t' || c == '\f' || c == '\v':
		case strings.HasPrefix(q[i:], "--"):
			n := strings.IndexAny(q[i:], "\r\n")
			if n < 0 {
				return 0
			}
			i += n - 1
		case c == '\'' && line:
			return i
		default:
			return 0
		}
	}
	return 0
}

// executes stands before the text of a prepared statement in recordings.
const executes = "execute: "

var writeWords = []string{"insert", "update", "delete", "merge", "replace"}

// hidesChanges tells whether a statement can change rows without a count in the
// answer: a change inside a WITH, and one that is explained while it runs.
func hidesChanges(w []string, mysql bool) bool {
	first := []string{""} // the word that every open bracket begins with
	explained := slices.Contains([]string{"explain", "analyze", "analyse", "describe", "desc"}, w[0]) &&
		slices.ContainsFunc(w, func(x string) bool { x = bare(x); return x == "analyze" || x == "analyse" })
	if explained && slices.Contains(w, "execute") {
		return true
	}
	for i, x := range w {
		switch x {
		case "(":
			first = append(first, "")
			continue
		case ")":
			if len(first) > 1 {
				first = first[:len(first)-1]
			}
			continue
		}
		top := &first[len(first)-1]
		start := *top == ""
		if start {
			*top = x
		}
		if !slices.Contains(writeWords, x) || x == "replace" && !mysql {
			continue
		}
		if i > 0 && slices.Contains([]string{"for", "do", "key", "on", "or"}, w[i-1]) { // FOR UPDATE, DO UPDATE, ON DELETE
			continue
		}
		if i+1 < len(w) && w[i+1] == "(" { // the functions insert() and replace()
			continue
		}
		if len(first) > 1 && (start || *top == "with") || explained {
			return true
		}
	}
	return false
}

// myDefines counts statements that change what the database consists of. MySQL
// reports no changed rows for them.
func myDefines(q string) int64 {
	for _, w := range sqlWords(strings.TrimPrefix(q, executes), true) {
		if slices.Contains([]string{"create", "drop", "alter", "truncate", "rename", "grant", "revoke"}, w[0]) {
			return 1
		}
	}
	return 0
}

// myReturning tells whether the rows of an answer are rows that were changed.
func myReturning(q string) bool {
	for _, w := range sqlWords(strings.TrimPrefix(q, executes), true) {
		if slices.Contains(writeWords, w[0]) && slices.Contains(w, "returning") {
			return true
		}
	}
	return false
}

func bare(x string) string { return strings.TrimPrefix(x, `"`) }

// Only what begins like this can be counted. The rest runs other statements
// that aren't seen here, or nobody has thought about it.
var countableWords = strings.Fields("select insert update delete with table values set show begin start commit end rollback savepoint release " +
	"create drop alter truncate grant revoke comment explain analyze analyse describe desc lock reset")
var pgWords = strings.Fields("merge abort prepare execute deallocate copy fetch move declare close listen unlisten notify discard vacuum reindex refresh cluster checkpoint")
var myWords = strings.Fields("replace use rename load handler unlock check checksum optimize repair flush kill help xa")

// uncountable tells whether a statement could run changes that nobody counts,
// or make the database read later ones differently than they are read here.
func uncountable(w []string, mysql bool) bool {
	first := 0
	for first < len(w)-1 && w[first] == "(" {
		first++
	}
	more := pgWords
	if mysql {
		more = myWords
	}
	if x := w[first]; !slices.Contains(countableWords, x) && !slices.Contains(more, x) {
		return true
	}
	then := ""
	if len(w) > 1 {
		then = w[1]
	}
	switch w[0] {
	case "begin": // BEGIN NOT ATOMIC
		return mysql && then != "" && then != "work"
	case "set": // SET STATEMENT ... FOR
		return mysql && then == "statement" || !sameReading(w, mysql)
	case "create", "alter": // what runs by itself, or later without its text
		for _, x := range w {
			if slices.Contains([]string{"table", "index", "view", "schema", "database", "sequence", "user", "role", "type", "(", "as"}, x) {
				break // what comes now is a name
			}
			if slices.Contains([]string{"function", "procedure", "trigger", "event", "rule", "routine", "package", "extension", "language"}, x) {
				return true
			}
		}
	}
	for i, x := range w {
		if mysql {
			break
		}
		switch x = bare(x); {
		case x == "u" && i+2 < len(w) && w[i+1] == "&" && w[i+2][0] == '"': // a name with codes for letters
			return true
		case x == "pg_settings" && w[first] != "select":
			return true
		case x == "set_config":
			// Many programs set a search path or a variable of their own with it.
			if i+2 >= len(w) || w[i+1] != "(" || w[i+2][0] != '\'' || i+3 >= len(w) || w[i+3] != "," {
				return true
			}
			if n := strings.ToLower(w[i+2][1:]); n == "standard_conforming_strings" || n == "client_encoding" {
				return true
			}
		}
	}
	return hidesChanges(w, mysql)
}

// sameReading tells whether a SET leaves alone how the database reads text.
// Otherwise a statement could look like a text here and run there.
func sameReading(w []string, mysql bool) bool {
	safe := strings.Fields("utf8 utf-8 unicode utf8mb3 utf8mb4 latin1 ascii sql_ascii binary default")
	for i := 1; i < len(w); i++ {
		ok := safe
		switch x := bare(w[i]); {
		case x == "names" || x == "charset" || x == "client_encoding" || strings.HasPrefix(x, "character_set_"):
		case x == "character" && i+1 < len(w) && w[i+1] == "set":
			i++
		case x == "standard_conforming_strings":
			ok = []string{"on", "true", "yes", "1", "default"}
		case x == "sql_mode":
			ok = nil
		default:
			continue
		}
		for i++; i < len(w) && (w[i] == ":" || w[i] == "=" || w[i] == "to"); i++ {
		}
		if i == len(w) || i+1 < len(w) && w[i+1] != "," && w[i+1] != "collate" {
			return false
		}
		v := strings.ToLower(w[i])
		if ok != nil {
			if !slices.Contains(ok, strings.TrimLeft(v, `'"`)) {
				return false
			}
			continue
		}
		if v[0] != '\'' && v != "default" {
			return false
		}
		for _, m := range strings.Split(strings.TrimPrefix(v, "'"), ",") {
			m = strings.TrimSpace(m)
			if m == "no_backslash_escapes" || m == "ansi_quotes" || slices.Contains([]string{"ansi", "db2", "maxdb", "mssql", "oracle", "postgresql"}, m) || strings.Trim(m, "abcdefghijklmnopqrstuvwxyz_") != "" {
				return false
			}
		}
	}
	return true
}

// countable refuses what would slip past a limit on changes, before it runs.
func (s *Session) countable(q string, mysql bool) error {
	if !s.counts() {
		return nil
	}
	all, maybe := sqlRead(q, mysql)
	if maybe || slices.ContainsFunc(all, func(w []string) bool { return uncountable(w, mysql) }) {
		return errHidden
	}
	return nil
}

// uncounted refuses a statement like countable does, before an approval for it
// is used up.
func (g *Gateway) uncounted(a *Access, q string, mysql bool) error {
	z, err := g.authorize(a)
	if err != nil {
		return nil // open says why
	}
	return (&Session{task: z.task}).countable(q, mysql)
}

// pgDefines counts what makes a table and only reports how many rows it holds.
func pgDefines(q string) (n int64) {
	for _, w := range sqlWords(q, false) {
		if w[0] == "create" && slices.Contains(w, "as") && (slices.Contains(w, "table") || slices.Contains(w, "materialized")) || w[0] == "select" && slices.Contains(w, "into") {
			n++
		}
	}
	return n
}

func (s *Session) counts() bool { return s.task != nil && s.task.Limit("changes") > 0 }

type hiddenError struct{}

func (hiddenError) Error() string {
	return "the task has a limit on changes, and nobody could tell how much this statement changes. Run changes as plain statements of their own, not inside WITH, EXPLAIN ANALYZE, a block, a procedure or a comment"
}

var errHidden error = hiddenError{}
