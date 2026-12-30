// Command lockdown is the whole product in one binary: control server, relay,
// gateway, node daemon, admin tool and agent interface.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/adamdekan/lockdown"
	"github.com/adamdekan/lockdown/internal/cage"
	"github.com/adamdekan/lockdown/internal/mesh"
	"golang.org/x/term"
)

type command struct {
	usage string
	help  string
	run   func(ctx context.Context, args []string) error
}

var commands map[string]command

func init() {
	commands = map[string]command{
		"init":       {"init --name NAME --url https://HOST:PORT", "create a new network and its first admin", cmdInit},
		"control":    {"control --dir DIR", "run a control server (and relay)", cmdControl},
		"backup":     {"backup --out FILE", "save everything the control servers hold, encrypted, while they run", cmdBackup},
		"restore":    {"restore --from FILE --identity KEY [--check]", "bring a control server back from a backup, or check one", cmdRestore},
		"relay":      {"relay --token TOKEN --url URL", "run a standalone relay", cmdRelay},
		"up":         {"up [--token TOKEN]", "join and run this node", cmdUp},
		"admin":      {"admin policy|invite|revoke|secret|nodes|authority|cosign|resign|kube-setup|store-setup|breakglass", "administer the network with an admin key", cmdAdmin},
		"keygen":     {"keygen --out FILE", "create an auditor key", cmdKeygen},
		"status":     {"status", "show this node, its peers and paths", cmdStatus},
		"ls":         {"ls", "list resources and what you may do", cmdLs},
		"login":      {"login", "single sign-on for this device", cmdLogin},
		"request":    {"request RESOURCE ACTION --reason TEXT", "ask for access", cmdRequest},
		"plan":       {"plan FILE", "ask for one approval of several exact calls", cmdPlan},
		"requests":   {"requests", "list access requests", cmdRequests},
		"approve":    {"approve REQUEST", "approve a request (needs your passphrase)", cmdApprove},
		"deny":       {"deny REQUEST", "refuse a request (needs your passphrase)", cmdDeny},
		"task":       {"task AGENT --purpose TEXT --resources A,B", "give your agent a time-bound mandate", cmdTask},
		"kill":       {"kill agent|node|task|user NAME", "withdraw trust immediately", cmdKill},
		"ssh":        {"ssh LOGIN@RESOURCE [COMMAND]", "open SSH through the gateway", cmdSSH},
		"psql":       {"psql RESOURCE --profile NAME", "open psql through the gateway", cmdSQL("postgres")},
		"mysql":      {"mysql RESOURCE --profile NAME", "open the mysql or mariadb client through the gateway", cmdSQL("mysql")},
		"kubectl":    {"kubectl RESOURCE -- ARGUMENTS", "run kubectl through the gateway", cmdKubectl},
		"kubeconfig": {"kubeconfig RESOURCE", "print a kubeconfig without credentials for other Kubernetes tools", cmdKubeconfig},
		"rdp":        {"rdp RESOURCE [--view]", "open a Windows desktop in an RDP client through the gateway", cmdDesktop("rdp")},
		"vnc":        {"vnc RESOURCE [--view]", "open a desktop in a VNC viewer through the gateway", cmdDesktop("vnc")},
		"forward":    {"forward RESOURCE:PORT --listen ADDR", "forward a local port", cmdForward},
		"nc":         {"nc HOST PORT", "connect stdin and stdout to a mesh address", cmdNC},
		"run":        {"run -- COMMAND", "run a program with mesh access through the local proxy", cmdRun},
		"agent":      {"agent run [--project DIR] -- COMMAND | agent serve --config FILE", "run an AI agent so that it can use only its own access, or serve an address for hosted assistants", cmdAgent},
		"workload":   {"workload serve --config FILE", "let jobs in Kubernetes and CI join with the identity of their platform", cmdWorkload},
		"secret":     {"secret reveal|rotate NAME", "use the vault", cmdSecret},
		"mcp":        {"mcp", "serve agent tools over MCP on stdio", cmdMCP},
		"tools":      {"tools RESOURCE [--yaml]", "compare the tools of an MCP server with those that were accepted", cmdTools},
		"audit":      {"audit verify|tail|forward", "check and read the audit log, or hand it to a SIEM", cmdAudit},
		"evidence":   {"evidence TASK --out FILE [--identity FILE] [--whole-log]", "write all that proves what an agent did for a task, checkable with lockdown-verify", cmdEvidence},
		"replay":     {"replay SESSION --identity FILE", "decrypt a session recording", cmdReplay},
		"console":    {"console", "open the local web console", cmdConsole},
		"app":        {"app", "run the node and the console for one person, without a terminal", cmdApp},
		"licenses": {"licenses", "print the license of this program and of the software in it", func(context.Context, []string) error {
			_, err := fmt.Println(lockdown.Notice + "\n" + lockdown.License + "\n" + lockdown.ThirdParty)
			return err
		}},
		"version": {"version", "print the version", func(context.Context, []string) error { fmt.Println(mesh.Version); return nil }},
	}
}

func main() {
	// The icon on a desktop starts the program under this name.
	if n := strings.TrimSuffix(strings.ToLower(filepath.Base(os.Args[0])), ".exe"); n == "lockdown-app" {
		os.Args = append([]string{os.Args[0], "app"}, os.Args[1:]...)
	}
	if len(os.Args) > 1 && (os.Args[1] == "cage-setup" || os.Args[1] == "cage-init") { // steps of "agent run", never typed by hand
		f := cage.Setup
		if os.Args[1] == "cage-init" {
			f = cage.Init
		}
		if err := f(); err != nil {
			fmt.Fprintln(os.Stderr, "lockdown:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 2 || os.Args[1] == "help" || os.Args[1] == "-h" || os.Args[1] == "--help" {
		names := make([]string, 0, len(commands))
		for n := range commands {
			names = append(names, n)
		}
		sort.Strings(names)
		fmt.Println("lockdown: private network and privileged access for humans and agents")
		fmt.Println()
		for _, n := range names {
			fmt.Printf("  %-10s %s\n", n, commands[n].help)
		}
		return
	}
	c, ok := commands[os.Args[1]]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown command %q, see lockdown help\n", os.Args[1])
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := c.run(ctx, os.Args[2:]); err != nil {
		var ec exitCode
		if errors.As(err, &ec) {
			os.Exit(int(ec))
		}
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "lockdown:", err)
		}
		os.Exit(1)
	}
}

type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

// flags parses options that may appear before or after positional arguments.
type flags struct {
	*flag.FlagSet
	pos []string
}

func newFlags(cmd string) *flags {
	f := &flags{FlagSet: flag.NewFlagSet(cmd, flag.ContinueOnError)}
	f.Usage = func() {
		if c, ok := commands[cmd]; ok {
			fmt.Fprintln(f.Output(), "usage: lockdown", c.usage)
		}
		f.PrintDefaults()
	}
	return f
}

func (f *flags) parse(args []string) error {
	for {
		if err := f.Parse(args); err != nil {
			return err
		}
		rest := f.Args()
		if len(rest) == 0 {
			return nil
		}
		if n := len(args) - len(rest); n > 0 && args[n-1] == "--" {
			f.pos = append(f.pos, rest...)
			return nil
		}
		f.pos = append(f.pos, rest[0])
		args = rest[1:]
	}
}

func (f *flags) arg(i int) string {
	if i < len(f.pos) {
		return f.pos[i]
	}
	return ""
}

func defaultDir(sub string) string {
	if d := os.Getenv("LOCKDOWN_DIR"); d != "" && sub == "" {
		return d
	}
	if os.Geteuid() == 0 && sub == "" {
		return "/var/lib/lockdown"
	}
	h, err := os.UserConfigDir()
	if err != nil {
		h = "."
	}
	return filepath.Join(h, "lockdown"+sub)
}

func (f *flags) dir() *string { return f.String("dir", defaultDir(""), "state directory of this node") }

func logger(debug bool) *slog.Logger {
	l := slog.LevelInfo
	if debug {
		l = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

// passphrase reads from a file when given, otherwise from the terminal itself,
// never from standard input, so that no other program can answer the prompt.
func passphrase(file, prompt string, confirm bool) (string, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		return strings.TrimRight(string(b), "\r\n"), err
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("a passphrase is needed: run this in a terminal or use --passphrase-file")
	}
	defer tty.Close()
	fmt.Fprint(tty, prompt+": ")
	a, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	if err != nil {
		return "", err
	}
	if confirm {
		fmt.Fprint(tty, "Repeat: ")
		b, err := term.ReadPassword(int(tty.Fd()))
		fmt.Fprintln(tty)
		if err != nil {
			return "", err
		}
		if !bytes.Equal(a, b) {
			return "", errors.New("the passphrases differ")
		}
	}
	return string(a), nil
}
