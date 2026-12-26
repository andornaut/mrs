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

// Cmd is the root command.
var Cmd = &cobra.Command{
	Use:     "mrs",
	Example: "  mrs vault add personal\n  mrs edit\n  mrs search secret stuff",
	Short:   "Mr. Secretary",
	Long:    "Mr. Secretary - Organise and secure your secrets",
	// Marks a missing or unknown command as a wrong invocation, which exits 2.
	Args: cli.NeedsCommand,
	// Never reached, but without it cobra would skip Args, print help and exit
	// 0 for a mistyped command.
	RunE: func(c *cobra.Command, args []string) error { return nil },
	// Runs once the arguments are accepted, after which a failure is not a
	// wrong invocation and usage would not help.
	PersistentPreRunE: func(c *cobra.Command, args []string) error {
		c.SilenceUsage = true
		return nil
	},
}

// errNoMatch reports that a search ran and matched nothing. It carries an exit
// status and is never printed.
var errNoMatch = errors.New("no secrets matched")

// Exit codes, which let a script tell a wrong invocation, a failure and a
// search that matched nothing apart.
const (
	exitFailed  = 1
	exitUsage   = 2
	exitNoMatch = 3
	// exitSignal is added to a signal's number, as a shell does.
	exitSignal = 128
)

// Signals are the signals mrs catches to remove decrypted secrets before it
// exits.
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
	// An editor killed by a signal ends mrs with that signal's status. The
	// signal handler leaves Ctrl-C and Ctrl-\ to the editor, and a signal sent
	// to both processes can end the editor before the handler exits.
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

// SignalExitCode returns the status for a run that s cut short, 128+signum.
func SignalExitCode(s os.Signal) int {
	if sig, ok := s.(syscall.Signal); ok {
		return exitSignal + int(sig)
	}
	return exitSignal
}

// noEditorArgs refuses positional arguments for add and edit. Unlike
// cli.NoArgs, it tells a user who typed `mrs add "my key"` where secrets go.
func noEditorArgs(c *cobra.Command, args []string) error {
	if len(args) > 0 {
		return cli.Usagef("%s takes no arguments, but got %q. Secrets are typed in your editor, not on the command line",
			c.CommandPath(), args[0])
	}
	return nil
}

type rootOptions struct {
	assumeYes     bool
	includeValues bool
	namePrefix    string
	file          string
	passwordFile  string
}

// vaultArgs wraps a command's argument validator with a check of --vault and
// --file. They are checked with the arguments, before usage is silenced, so
// that a wrong combination is reported as a wrong invocation.
func (o *rootOptions) vaultArgs(args cobra.PositionalArgs) cobra.PositionalArgs {
	return func(c *cobra.Command, a []string) error {
		if err := args(c, a); err != nil {
			return err
		}
		vaultGiven, fileGiven := c.Flags().Changed("vault"), c.Flags().Changed("file")
		if vaultGiven && fileGiven {
			return cli.Usagef("--vault and --file both name a vault; use one")
		}
		// An empty value is not an absent flag: `--file "$UNSET"` in a script
		// must not fall back to the default vault.
		if vaultGiven && o.namePrefix == "" {
			return cli.Usagef("--vault requires a vault name")
		}
		if fileGiven && o.file == "" {
			return cli.Usagef("--file requires a path")
		}
		return nil
	}
}

func (o *rootOptions) vault() (vault.Vault, error) {
	if o.file != "" {
		return vault.AtPath(o.file)
	}
	return vault.Named(o.namePrefix)
}

// withUnlocked reads the vault's password, hands v and it to fn, and wipes the
// password once fn returns. In this package "unlocked" is about the password
// and "unlock" releases a vault's file lock.
func (o *rootOptions) withUnlocked(v vault.Vault, fn func(vault.UnlockedVault) error) error {
	password, err := prompt.GivenOrPromptPassword(v.String(), o.passwordFile)
	if err != nil {
		return err
	}
	uv := v.Unlocked(password)
	defer uv.Wipe()
	return fn(uv)
}

// readUnlocked is unlocked for the commands that only read. It takes no file
// lock, because every write is atomic.
func (o *rootOptions) readUnlocked(fn func(vault.UnlockedVault) error) error {
	v, err := o.vault()
	if err != nil {
		return err
	}
	return o.withUnlocked(v, fn)
}

// unlocked resolves the vault, takes its file lock and calls withUnlocked. The
// lock comes before the password, so that nobody types one for a vault another
// process is writing.
func (o *rootOptions) unlocked(fn func(vault.UnlockedVault) error) error {
	v, err := o.vault()
	if err != nil {
		return err
	}
	unlock, err := v.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	return o.withUnlocked(v, fn)
}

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
		Use:   "export",
		Short: "Print every secret in a vault",
		Long: "Print every secret in a vault to stdout, in the format that\n" +
			"\"mrs vault add --import-file\" reads.",
		Example:               "  mrs export\n  mrs export -v work > work.txt",
		Args:                  opts.vaultArgs(cli.NoArgs),
		DisableFlagsInUseLine: true,
		RunE: func(c *cobra.Command, args []string) error {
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

	for _, c := range []*cobra.Command{add, edit, search, export} {
		c.Flags().StringVarP(&opts.namePrefix, "vault", "v", "", "name of a vault, or the start of one")
		// No short form, because -f is --full on search.
		c.Flags().StringVar(&opts.file, "file", "", "path to a vault file, named <name>.<salt>, instead of a vault's name")
		cli.AddPasswordFileFlag(c, &opts.passwordFile)
		// Cobra would otherwise complete operands as filenames, which none of
		// these commands accepts.
		c.ValidArgsFunction = cobra.NoFileCompletions
		// Fails only for an unregistered flag or one registered twice.
		_ = c.RegisterFlagCompletionFunc("vault", cli.CompleteVaultNames)
	}
	cli.AddYesFlag(edit, &opts.assumeYes, "the confirmation before emptying the vault")
	search.Flags().BoolVarP(&opts.includeValues, "full", "f", false, "match values as well as keys")
	// Registered here because cobra would give it the shorthand -v, which is
	// --vault on the commands under mrs.
	Cmd.Flags().Bool("version", false, "version for mrs")
	Cmd.SetFlagErrorFunc(func(c *cobra.Command, err error) error { return cli.Usage(err) })
	// Hidden from the listing, but still usable.
	Cmd.CompletionOptions.HiddenDefaultCmd = true
	Cmd.AddCommand(add, edit, export, search, vaultcmd.Cmd)
}

func (o *rootOptions) runSearch(c *cobra.Command, args []string) error {
	// Arguments are joined to match any whitespace between them, and each is
	// grouped, so that an alternation in one does not swallow the others. (?m)
	// lets ^ and $ match at each line of a --full search.
	groups := make([]string, len(args))
	for i, a := range args {
		// Compiled alone first, so that an error names what the user typed.
		if _, err := regexp.Compile(a); err != nil {
			return fmt.Errorf("invalid regular expression %q: %w", a, err)
		}
		groups[i] = "(?:" + a + ")"
		// An unclosed \Q would quote the group's closing parenthesis too. \E
		// closes it, but is an error when no \Q is open.
		if _, err := regexp.Compile(groups[i]); err != nil {
			groups[i] = "(?:" + a + `\E)`
		}
	}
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
		// Reports go to stderr, so that stdout carries secrets alone.
		if n == 0 {
			fmt.Fprintf(os.Stderr, "No secrets matched %q in vault %s\n", query, uv.Vault)
			c.SilenceErrors = true
			return errNoMatch
		}
		fmt.Fprintf(os.Stderr, "%s matched %q in vault %s\n\n", secret.Count(n), query, uv.Vault)
		_, err = os.Stdout.Write(secrets)
		return err
	})
}
