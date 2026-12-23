package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/andornaut/mrs/cmd/vaultcmd"
	"github.com/andornaut/mrs/internal/cli"
	"github.com/andornaut/mrs/internal/crypto"
	"github.com/andornaut/mrs/internal/prompt"
	"github.com/andornaut/mrs/internal/secret"
	"github.com/andornaut/mrs/internal/vault"
)

// Cmd implements the root ./mrs command
var Cmd = &cobra.Command{
	Use:     "mrs",
	Example: "  mrs vault add personal\n  mrs edit\n  mrs search secret stuff",
	Short:   "Mr. Secretary",
	Long:    "Mr. Secretary - Organise and secure your secrets",
	// Cobra reports an unknown command from its own argument validator, which
	// this replaces so that the failure is marked as a wrong invocation and
	// exits 2. Without a RunE the root would never validate its arguments at
	// all: it would print help and report success for a mistyped command.
	Args: cli.NeedsCommand,
	// Never reached, since the arguments never validate, but a command cobra
	// does not consider runnable has its arguments ignored altogether.
	RunE: func(c *cobra.Command, args []string) error { return nil },
	// Runs once the arguments have been accepted and before any command does
	// its work, which is where a failure stops being a wrong invocation worth
	// printing usage for.
	PersistentPreRunE: func(c *cobra.Command, args []string) error {
		c.SilenceUsage = true
		return nil
	},
}

// errNoMatch reports that a search ran and matched nothing. Finding nothing is
// not a failure, so the command that returns it silences cobra's own reporting
// first; ExitCode turns it into a status of its own.
var errNoMatch = errors.New("no secrets matched")

// Exit codes. 2 is kept for a wrong invocation so that a script can tell a
// command it typed wrong from one that ran and failed, and 3 for a search that
// matched nothing, which is neither. A run cut short by a signal exits
// 128+signum, which cannot collide with any of these.
const (
	exitFailed  = 1
	exitUsage   = 2
	exitNoMatch = 3
	// exitSignal is what a signal's number is added to, and the status for a
	// signal that carries no number, which os.Interrupt does not on every
	// platform.
	exitSignal = 128
)

// Signals are the signals mrs catches to remove decrypted secrets before it
// exits, reporting 128+signum as a shell does for a command a signal killed.
var Signals = []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}

// ExitCode returns the status that mrs should exit with for the given error,
// and 0 for no error.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	if errors.Is(err, errNoMatch) {
		return exitNoMatch
	}
	// A terminal sends Ctrl-C to its whole foreground process group, so the
	// signal that interrupts mrs can kill the editor first, and the editor's
	// failure reach here before mrs's own handler exits. The status is the
	// same either way, rather than whichever of the two gets there first.
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() && slices.Contains(Signals, os.Signal(ws.Signal())) {
			return SignalExitCode(ws.Signal())
		}
	}
	if _, ok := errors.AsType[cli.UsageError](err); ok {
		return exitUsage
	}
	return exitFailed
}

// SignalExitCode returns the status for a run that s cut short: 128+signum, as
// a shell reports a command its signal killed. mrs gives 1, 2 and 3 meanings
// of its own, so a run cut short must not exit with any of them: an interrupted
// search did not finish looking, and is neither a failure nor a search that
// matched nothing.
func SignalExitCode(s os.Signal) int {
	if sig, ok := s.(syscall.Signal); ok {
		return exitSignal + int(sig)
	}
	return exitSignal
}

// noEditorArgs refuses positional arguments for add and edit. cli.NoArgs says
// only that the command takes none, which is true but unhelpful for
// `mrs add "my key"`: that is a user expecting to name a secret, and the answer
// is where secrets are typed.
func noEditorArgs(c *cobra.Command, args []string) error {
	if len(args) > 0 {
		return cli.Usagef("%s takes no arguments, but got %q. Secrets are typed in your editor, not on the command line",
			c.CommandPath(), args[0])
	}
	return nil
}

type rootOptions struct {
	assumeYes     bool
	repairLock    bool
	includeValues bool
	namePrefix    string
	file          string
	passwordFile  string
}

// vaultArgs wraps a command's argument validator with the check that the
// command was given one way of naming a vault rather than both. It is checked
// alongside the arguments, because cobra validates those before usage is
// silenced: two flags that contradict each other are a wrong invocation, and
// are answered with the usage and the status that says so.
func (o *rootOptions) vaultArgs(args cobra.PositionalArgs) cobra.PositionalArgs {
	return func(c *cobra.Command, a []string) error {
		if err := args(c, a); err != nil {
			return err
		}
		vaultGiven, fileGiven := c.Flags().Changed("vault"), c.Flags().Changed("file")
		if vaultGiven && fileGiven {
			return cli.Usagef("--vault and --file both name a vault; use one")
		}
		// An empty value is refused rather than read as the flag being absent,
		// which would fall back to the default vault: `--file "$UNSET"` in a
		// script must not act on a vault it did not name.
		if vaultGiven && o.namePrefix == "" {
			return cli.Usagef("--vault requires a vault name")
		}
		if fileGiven && o.file == "" {
			return cli.Usagef("--file requires a path")
		}
		return nil
	}
}

// vault returns the vault the command was told to work in: the one --file
// names, the one --vault names by prefix, or the default vault.
func (o *rootOptions) vault() (vault.Vault, error) {
	if o.file != "" {
		return vault.AtPath(o.file)
	}
	return vault.Named(o.namePrefix)
}

// withUnlocked asks for the user's password, unlocks v with it and hands the
// result to fn, wiping the password once fn returns. It is not named unlock,
// which in this codebase means releasing a vault's file lock.
func (o *rootOptions) withUnlocked(v vault.Vault, fn func(vault.UnlockedVault) error) error {
	password, err := prompt.GivenOrPromptPassword(o.passwordFile)
	if err != nil {
		return err
	}
	uv := v.Unlocked(password)
	defer uv.Wipe()
	return fn(uv)
}

// readUnlocked resolves the vault and unlocks it without taking the lock, for
// the commands that only read. Reads need no lock, because every write is
// atomic.
func (o *rootOptions) readUnlocked(fn func(vault.UnlockedVault) error) error {
	v, err := o.vault()
	if err != nil {
		return err
	}
	return o.withUnlocked(v, fn)
}

// unlocked resolves the vault, takes its exclusive lock and unlocks it with the
// user's password, then hands it to fn. The order is the point: the lock is
// taken before the password is asked for, so that a user does not type one for
// a vault another process is already writing.
func (o *rootOptions) unlocked(fn func(vault.UnlockedVault) error) error {
	v, err := o.vault()
	if err != nil {
		return err
	}
	unlock, err := v.ExclusiveLockRepair(o.repairLock)
	if err != nil {
		return err
	}
	defer unlock()
	return o.withUnlocked(v, fn)
}

// editorHelp and secretFormatHelp state how the editor is chosen and what the
// secret format is once for both editor commands, so that add and edit cannot
// come to describe either differently.
const (
	editorHelp       = "Use an editor ($VISUAL, $EDITOR, or the first of vim, vi and nano on PATH) to "
	secretFormatHelp = "Secrets are separated by blank lines. The first line of each secret\n" +
		"is its key; the rest is its value."
)

func init() {
	opts := &rootOptions{}

	add := &cobra.Command{
		Use:   "add",
		Short: "Add secrets to a vault",
		Long: editorHelp + "add secrets to a vault.\n" +
			secretFormatHelp,
		Example:               "  mrs add\n  mrs add -v work",
		Args:                  opts.vaultArgs(noEditorArgs),
		DisableFlagsInUseLine: true,
		RunE: func(c *cobra.Command, args []string) error {
			return opts.unlocked(func(uv vault.UnlockedVault) error {
				n, err := secret.Add(uv)
				if err != nil {
					return err
				}
				if n == 0 {
					fmt.Fprintf(os.Stderr, "No secrets added to vault %s\n", uv.Vault)
				} else {
					fmt.Fprintf(os.Stderr, "%s added to vault %s\n", secret.Count(n), uv.Vault)
				}
				return nil
			})
		},
	}

	edit := &cobra.Command{
		Use:   "edit",
		Short: "Edit secrets in a vault",
		Long: editorHelp + "edit the secrets in a vault.\n" +
			secretFormatHelp,
		Example:               "  mrs edit\n  mrs edit -v work",
		Args:                  opts.vaultArgs(noEditorArgs),
		DisableFlagsInUseLine: true,
		RunE: func(c *cobra.Command, args []string) error {
			return opts.unlocked(func(uv vault.UnlockedVault) error {
				outcome, err := secret.Edit(opts.assumeYes, uv)
				if err != nil {
					return err
				}
				switch outcome {
				case secret.Cancelled:
					fmt.Fprintln(os.Stderr, "Cancelled")
				case secret.Unchanged:
					fmt.Fprintf(os.Stderr, "No changes to vault %s\n", uv.Vault)
				default:
					fmt.Fprintf(os.Stderr, "Saved changes to vault %s\n", uv.Vault)
				}
				return nil
			})
		},
	}

	search := &cobra.Command{
		Use:   "search <regular expression>...",
		Short: "Search for secrets in a vault",
		Long: "Search a vault for secrets whose key matches a regular expression.\n" +
			"Several arguments are joined, so \"mrs search aws key\" matches \"aws key\"\n" +
			"with any amount of whitespace between the words.",
		Example: "  mrs search aws\n  mrs search -f bank account",
		Args: opts.vaultArgs(func(c *cobra.Command, args []string) error {
			if len(args) == 0 {
				return cli.Usagef("%s requires a regular expression, as in \"%s aws\"", c.CommandPath(), c.CommandPath())
			}
			return nil
		}),
		DisableFlagsInUseLine: true,
		RunE:                  opts.runSearch,
	}

	export := &cobra.Command{
		Use:                   "export",
		Short:                 "Print every secret in a vault",
		Long:                  "Print a vault's secrets to stdout, in the shape a vault is written in.",
		Example:               "  mrs export\n  mrs export -v work > work.txt",
		Args:                  opts.vaultArgs(cli.NoArgs),
		DisableFlagsInUseLine: true,
		RunE: func(c *cobra.Command, args []string) error {
			// Reading, so it takes a prefix and falls back to the default
			// vault, as search does. The two differ only in what they print.
			return opts.readUnlocked(func(uv vault.UnlockedVault) error {
				secrets, err := uv.Decrypt()
				if err != nil {
					return err
				}
				defer crypto.Wipe(secrets)
				_, err = os.Stdout.Write(secrets)
				return err
			})
		},
	}

	// Every command here reads or writes secrets in a vault it does not create,
	// destroy or move, so each takes the same flags with the same meaning.
	// The vault may be named by a prefix, which has to fit exactly one vault.
	for _, c := range []*cobra.Command{add, edit, search, export} {
		c.Flags().StringVarP(&opts.namePrefix, "vault", "v", "", "name of a vault, or the start of one")
		// --file names a vault file wherever it is kept, so it has no short
		// form: -p is the password file on every command that takes one, and -f
		// is --full on search. It completes as a filename, which is cobra's
		// default for a flag with no completion of its own.
		c.Flags().StringVar(&opts.file, "file", "", "path to a vault file, instead of naming one in the vault directory")
		cli.AddPasswordFileFlag(c, &opts.passwordFile)
		// None of these takes an operand that is a filename: three take no
		// operand at all and search takes a regular expression. Without this
		// cobra completes the operand as a path, which names nothing any of
		// them accepts.
		c.ValidArgsFunction = cobra.NoFileCompletions
		// The only error this returns is a flag that was not registered, which
		// the StringVarP for --vault above just registered.
		_ = c.RegisterFlagCompletionFunc("vault", cli.CompleteVaultNames)
	}
	for _, c := range []*cobra.Command{add, edit} {
		cli.AddForceFlag(c, &opts.repairLock)
	}
	cli.AddYesFlag(edit, &opts.assumeYes, "the confirmation before emptying the vault")
	search.Flags().BoolVarP(&opts.includeValues, "full", "f", false, "search the full contents, instead of the first line of each secret")
	// Registered here so that cobra does not add it with a "-v" shorthand of
	// its own, which would make -v mean --version on `mrs` and --vault on
	// every command under it.
	Cmd.Flags().Bool("version", false, "version for mrs")
	// A flag cobra could not parse is a wrong invocation, and exits 2 like one.
	Cmd.SetFlagErrorFunc(func(c *cobra.Command, err error) error { return cli.Usage(err) })
	// The generated completion command is noise in the listing of a program
	// with this few commands, and still works when it is not listed.
	Cmd.CompletionOptions.HiddenDefaultCmd = true
	Cmd.AddCommand(add, edit, export, search, vaultcmd.Cmd)
}

// runSearch compiles the query, reads the vault, and reports what matched.
func (o *rootOptions) runSearch(c *cobra.Command, args []string) error {
	// The shell split the query into arguments, so they are rejoined to match
	// any amount of whitespace between the words; quoting one argument keeps
	// its whitespace exact. Each is grouped, so that an alternation in one
	// argument does not swallow the others. (?i) makes the match
	// case-insensitive, and (?m) lets ^ and $ match at each line of a --full
	// search.
	groups := make([]string, len(args))
	for i, a := range args {
		// Compiled alone first, so that an error names the argument the user
		// typed rather than the pattern built from it.
		if _, err := regexp.Compile(a); err != nil {
			return fmt.Errorf("invalid regular expression %q: %w", a, err)
		}
		groups[i] = "(?:" + a + ")"
		// A \Q that the argument never closes would quote the group's closing
		// parenthesis too. \E closes it, and is added only then, because a \E
		// with no \Q open is an error.
		if _, err := regexp.Compile(groups[i]); err != nil {
			groups[i] = "(?:" + a + `\E)`
		}
	}
	// What the user typed, for reporting back.
	query := strings.Join(args, " ")
	r, err := regexp.Compile("(?im)" + strings.Join(groups, `\s+`))
	if err != nil {
		return fmt.Errorf("invalid regular expression %q: %w", query, err)
	}
	return o.readUnlocked(func(uv vault.UnlockedVault) error {
		secrets, n, err := secret.Search(r, o.includeValues, uv)
		if err != nil {
			return err
		}
		defer crypto.Wipe(secrets)
		// The report goes to stderr and the secrets to stdout, so that
		// `mrs search aws > keys` and `mrs search aws | less` carry the secrets
		// alone, as `mrs export` already does.
		if n == 0 {
			fmt.Fprintf(os.Stderr, "No secrets matched %q in vault %s\n", query, uv.Vault)
			// Matching nothing is a result, not a failure, so the error that
			// carries the exit status is not printed as one.
			c.SilenceErrors = true
			return errNoMatch
		}
		fmt.Fprintf(os.Stderr, "%s matched %q in vault %s\n\n", secret.Count(n), query, uv.Vault)
		_, err = os.Stdout.Write(secrets)
		return err
	})
}
